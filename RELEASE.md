# Bounded, recoverable release strategy for external source maps

This checkout adds an opt-in **release strategy** for production builds that
emit external source maps. It addresses three failure modes of the historical
direct write path:

- a process killed (or a cancellation racing the write phase) could leave a
  code file without its `.map`, a map without its code, or a half-written
  file;
- a plugin failure or restart had no durable record of which code/map pairs
  were already published;
- large graphs retained all generated outputs and journal state without a
  bound.

The strategy is **opt-in**. Without the `release` option (or the `--release`
flag) esbuild uses its original write path and emits no release-specific
metadata, so existing Build, Context, rebuild, plugin-error and metafile
behavior is unchanged.

## What the strategy guarantees

1. **Complete pairs only.** Each JavaScript/CSS output `x.js` is grouped with
   its external map `x.js.map`. Files are staged in the same directory as the
   destination (so `rename(2)` is atomic), then committed with the map renamed
   before the code. Readers never observe a partially written file; a pair is
   recorded as committed only after both renames succeed and a unit marker is
   written.
2. **Checkpoint and recovery.** A small state directory
   (`<outdir>/.esbuild-release` by default) holds `checkpoint.json`,
   `gens/<generation>/plan.json` and per-unit commit markers, plus an advisory
   `lock` file. At the start of every release build the manager reconciles
   generations left incomplete by cancellation, plugin failure or process death:
   durable staging files are renamed into place (forward recovery), or the
   interrupted generation is abandoned and its staging files removed while the
   last committed pair stays visible. The explicit recovery entry point is
   `esbuild --release-recover`.
3. **Bounded state.** After a successful commit the checkpoint points at the
   current generation. Generation records are retained per
   `keepGenerations` (default 1) and an optional `maxStateBytes` cap prunes
   the oldest records. The manager does not retain output contents beyond the
   build's own output slices; it writes and drops them.
4. **Sensitive sources stay out of maps.** A deterministic classifier flags
   sources by path regular expressions, content regular expressions and/or
   built-in high-confidence credential patterns. For flagged sources the
   `sourcesContent` entry is replaced with JSON `null` (default) or a marker
   string. The `sources` array, `mappings`, `names`, source indices and line
   numbers are untouched, so decoded mapping coordinates are identical to a
   cold build that does not apply redaction.
5. **Parity.** The generated code bytes and all map coordinates are exactly
   those of a normal cold build with the same options. The only map difference
   is the redacted `sourcesContent` of classified sources. The metafile keeps
   its existing `inputs`/`outputs` fields and gains one additive top-level
   `release` object (strategy, pairs and the sensitive decisions). The
   JavaScript API parses the metafile to an object (as in this revision); the
   Go API still returns the metafile as a JSON string.

## JavaScript / TypeScript API

```js
const esbuild = require('esbuild') // or the bundled lib in this checkout

const result = await esbuild.build({
  entryPoints: ['src/app.js'],
  outdir: 'dist',
  bundle: true,
  sourcemap: 'external',
  metafile: true,
  release: {
    // dir: 'dist/.esbuild-release',   // checkpoint directory
    // resume: true,                   // reconcile interrupted gens on start
    // keepGenerations: 1,
    // maxStateBytes: 0,
    sensitive: {
      builtinSecrets: true,           // cloud keys, tokens, live API keys...
      pathPatterns: ['secret/'],      // matched against map "sources" URLs
      contentPatterns: ['GATE_CUSTOM_[A-Z0-9_]+'],
      redaction: 'null',              // or 'marker'
      marker: '[REDACTED]',           // used when redaction: 'marker'
    },
  },
})

result.release
// { strategy, stateDir, generation, publishedFiles, skippedFiles,
//   deletedFiles, bytesPublished, durationMillis, canceled,
//   pairs: [{ codePath, mapPath, state, codeHash, mapHash }],
//   files: [{ path, role, hash, skipped, bytes }],
//   recovery: { checkpointLoaded, reconciledGenerations, completedUnits,
//               abandonedGenerations, removedTempFiles } }

result.metafile.release
// { strategy, pairs: [{ code, map }],
//   sensitive: { enabled, builtinSecrets, redaction, totalSources,
//                sensitiveCount, pathPatterns, contentPatterns,
//                sources: [{ output, source, reasons[], action }] } }
```

`release` is accepted by both `esbuild.build` and `esbuild.context`;
`context.rebuild()` reports the same `release` report through the build
result. Cancellation through `context.cancel()` still produces the standard
`The build was canceled` failure and never reaches the publication phase, so
the last committed pair remains on disk.

## Go API

```go
import "github.com/evanw/esbuild/pkg/api"

result := api.Build(api.BuildOptions{
    EntryPoints: []string{"src/app.js"},
    Outdir:      "dist",
    Bundle:      true,
    Write:       true, // the Go API defaults Write to false (in-memory results)
    Sourcemap:   api.SourceMapLinked,
    Metafile:    true,
    Release: &api.ReleaseOptions{
        Sensitive: &api.SensitiveOptions{
            BuiltinSecrets: true,
            PathPatterns:   []string{`secret/`},
            ContentPatterns: []string{`GATE_CUSTOM_[A-Z0-9_]+`},
            Redaction:      "null",
        },
    },
})
_ = result.Release // *api.ReleaseReport

// Explicit restart recovery without a build:
report, messages := api.RecoverRelease(api.BuildOptions{
    Outdir:  "dist",
    Release: &api.ReleaseOptions{Dir: "dist/.esbuild-release"},
})
```

Invalid regular expressions in `pathPatterns`/`contentPatterns` are reported
as ordinary build errors, consistent with `mangleProps` validation.

## Command line

```sh
esbuild src/app.js --bundle --outdir=dist --sourcemap=external --metafile=meta.json \
  --release \
  --release-dir=dist/.esbuild-release \
  --release-resume=true \
  --release-keep-generations=2 \
  --release-max-state-bytes=67108864 \
  --sensitive-builtin-secrets \
  --sensitive-path='secret/' \
  --sensitive-content='AKIA[0-9A-Z]{16}' \
  --sensitive-redaction=marker --sensitive-marker='[REDACTED]'

# Reconcile a crashed/canceled publication and print the recovery report as JSON:
esbuild --release-recover --outdir=dist --release-dir=dist/.esbuild-release
```

Repeatable flags: `--sensitive-path` and `--sensitive-content`. Boolean flags
accept `=true`/`=false`.

## State directory layout

```
<stateDir>/
  lock                         # advisory flock (Unix); no-op elsewhere
  checkpoint.json             # latest committed generation + file hashes
  gens/
    gen-<unix-nano>-<rand>/
      plan.json                # units, destinations, staging temps, sha256
      marks/u000000.json ...   # per-unit commit markers
      complete                 # present after the generation is committed
```

Staging files live next to their destinations with names like
`.app.js.esb-tmp-<gen>-code`; they are renamed into place and swept by
recovery if a process dies. The state directory contains no published
`.js`/`.map` artifacts.

## Acceptance gate

`scripts/release-gate.js` is a dependency-free end-to-end gate that builds the
Go binary from this checkout (or reuses `$ESBUILD_BINARY_PATH`/`./esbuild`),
bundles the JS API from `lib/npm/node.ts`, and checks all four acceptance
gates:

```sh
node scripts/release-gate.js          # exit 0 only when every gate passes
node scripts/release-gate.js --keep-work
```

It prints timings/sizes and writes `artifacts/release-gate-result.json`. On the
fixed WSL Linux host (16 cores) the 2200-module dense-virtual-module scenario
has run at a median of about 2.2–2.4 s across three builds with code+map of
about 40.6 MiB (limits: 4 s median, 64 MiB). The same script verifies byte
parity with an independent cold build, VLQ mapping coordinate parity, the
independent sensitivity oracle, plugin-failure and `context.cancel()`
lifecycle invariants, a SIGKILL mid-publication followed by
`--release-recover` and byte-identical restart parity (240 entry pairs / 480
files), plus plain Build/Context-rebuild/plugin-error/Transform compatibility.

The Go state machine has unit tests in `internal/release/release_test.go`
(classification, pair grouping, commit/checkpoint, unchanged skip and stale
deletion, forward recovery, abandonment, retention and metafile rendering).
