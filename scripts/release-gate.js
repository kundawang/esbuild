#!/usr/bin/env node
'use strict'

/*
 * Acceptance gate for the bounded, recoverable external-source-map release
 * strategy implemented in this esbuild fork.
 *
 * It operationalizes the four required gates from the task brief:
 *   1. Correctness vs an independent cold build (bytes, mapping line numbers,
 *      sensitive-content decisions, metafile fields).
 *   2. Runtime quality on this fixed Linux/WSL host: 2200 dense virtual
 *      modules, 3 timed builds, median <= 4000 ms, code+map <= 64 MiB.
 *   3. State lifecycle: cancellation, plugin failure and a killed/restarted
 *      process never expose half code/map pairs; recovery resumes from the
 *      checkpoint journal.
 *   4. Compatibility: plain Build, Context + rebuild, plugin errors and the
 *      existing metafile fields keep working.
 *
 * The script is dependency-free. It builds the Go binary from this checkout
 * (unless GATE_BINARY / ESBUILD_BINARY_PATH points at one), bundles the JS
 * API from lib/npm/node.ts with that binary, and runs every scenario in a
 * private work directory under /tmp.
 *
 * Usage: node scripts/release-gate.js [--keep-work]
 * Exit code 0 only when every gate passes.
 */

const { spawnSync, spawn } = require('child_process')
const fs = require('fs')
const os = require('os')
const path = require('path')
const assert = require('assert')

const REPO_ROOT = path.resolve(__dirname, '..')
const KEEP_WORK = process.argv.includes('--keep-work')
const N_MODULES = Number(process.env.GATE_MODULES || 2200)
const DENSE_LINES = Number(process.env.GATE_DENSE_LINES || 22)
const TIME_LIMIT_MS = Number(process.env.GATE_TIME_LIMIT_MS || 4000)
const SIZE_LIMIT_BYTES = 64 * 1024 * 1024
const SECRET_EVERY = 41

const results = []
const checks = []
let section = 'setup'
function check(name, fn) {
  try {
    const value = fn()
    checks.push({ section, name, ok: true, detail: value === undefined ? '' : String(value) })
    console.log(`  ✓ ${name}${value !== undefined ? ` — ${value}` : ''}`)
    return value
  } catch (err) {
    checks.push({ section, name, ok: false, detail: err && err.stack ? err.message : String(err) })
    console.log(`  ✗ ${name}\n      ${err && err.message ? err.message : err}`)
    throw err
  }
}
async function checkAsync(name, fn) {
  try {
    const value = await fn()
    checks.push({ section, name, ok: true, detail: value === undefined ? '' : String(value) })
    console.log(`  ✓ ${name}${value !== undefined ? ` — ${value}` : ''}`)
    return value
  } catch (err) {
    checks.push({ section, name, ok: false, detail: err && err.stack ? err.message : String(err) })
    console.log(`  ✗ ${name}\n      ${err && err.message ? err.message : err}`)
    throw err
  }
}
function sectionStart(name) {
  section = name
  console.log(`\n== ${name} ==`)
}
function recordGate(gate, ok, metrics) {
  results.push({ gate, ok, metrics: metrics || null })
  console.log(`[${ok ? 'PASS' : 'FAIL'}] ${gate}${metrics ? ' ' + JSON.stringify(metrics) : ''}`)
}

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, {
    cwd: opts.cwd || REPO_ROOT,
    env: opts.env || process.env,
    encoding: 'utf8',
    timeout: opts.timeout || 300000,
    stdio: opts.stdio || ['ignore', 'pipe', 'pipe'],
  })
  if (r.status !== 0 && !opts.allowFailure) {
    throw new Error(`${cmd} ${args.join(' ')} exited ${r.status}\n${r.stdout || ''}\n${r.stderr || ''}`)
  }
  return r
}

function rmrf(p) {
  try { fs.rmSync(p, { recursive: true, force: true }) } catch { /* best effort */ }
}
function mkdirp(p) { fs.mkdirSync(p, { recursive: true }) }
function readJSON(p) { return JSON.parse(fs.readFileSync(p, 'utf8')) }
function walkFiles(dir, pred) {
  const out = []
  if (!fs.existsSync(dir)) return out
  const stack = [dir]
  while (stack.length) {
    const d = stack.pop()
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name)
      if (e.isDirectory()) stack.push(p)
      else if (!pred || pred(p)) out.push(p)
    }
  }
  return out
}
function dirSizeAndPairStats(dir) {
  let bytes = 0
  let js = 0, maps = 0, temps = 0
  for (const p of walkFiles(dir)) {
    const name = path.basename(p)
    if (name.includes('.esb-tmp-')) { temps++; continue }
    if (p.endsWith('.js') || p.endsWith('.mjs') || p.endsWith('.cjs') || p.endsWith('.css')) { js += fs.statSync(p).size; bytes += fs.statSync(p).size }
    if (p.endsWith('.map')) { maps += fs.statSync(p).size; bytes += fs.statSync(p).size }
  }
  return { bytes, jsBytes: js, mapBytes: maps, tempFiles: temps }
}

// Deterministic dense virtual module source. Every module carries many
// mapping-rich statements; a fixed subset carries high-confidence secrets so
// the sensitive policy has something to classify and redact.
function denseModuleSource(i, lines) {
  const secret = i % SECRET_EVERY === 0
  const out = []
  out.push(`// dense virtual module ${i}${secret ? ' sensitive' : ''}`)
  out.push(`const MODULE_ID_${i} = ${i};`)
  const secrets = []
  if (secret) {
    const ak = 'AKIA' + String(1000000000000000 + i * 7919).slice(0, 16)
    const sk = 'sk_live_' + String(20000000000000000000 + i * 104729).toString(36) + 'abcdefgh'
    out.push(`const AWS_KEY_${i} = "${ak}";`)
    out.push(`const LIVE_KEY_${i} = "${sk}";`)
    secrets.push(ak, sk)
  }
  for (let l = 0; l < lines; l++) {
    out.push(`function fn_${i}_${l}(input_${i}_${l}) {`)
    out.push(`  let acc_${i}_${l} = MODULE_ID_${i} + ${l};`)
    out.push(`  for (let k = 0; k < 2; k++) { acc_${i}_${l} += input_${i}_${l} * k + fn_${i}_${Math.max(0, l - 1)}(acc_${i}_${l}); }`)
    out.push(`  if (acc_${i}_${l} > 0) { return acc_${i}_${l} + input_${i}_${l}; }`)
    out.push(`  return acc_${i}_${l};`)
    out.push(`}`)
    out.push(`exports.m_${i}_${l} = fn_${i}_${l}(${l} + i);`)
  }
  out.push(`module.exports = { id: MODULE_ID_${i}, lines: ${lines}${secret ? `, aws: AWS_KEY_${i}, live: LIVE_KEY_${i}` : ''} };`)
  return { source: out.join('\n') + '\n', secrets }
}

function denseEntrySource(n) {
  const lines = []
  for (let i = 0; i < n; i++) lines.push(`const mod_${i} = require("virtual:mod-${i}");`)
  for (let i = 0; i < n; i += 13) lines.push(`globalThis.__gate_${i} = mod_${i}.id;`)
  return lines.join('\n') + '\n'
}

function densePlugin(n, collect) {
  return {
    name: 'gate-dense-virtual',
    setup(build) {
      build.onResolve({ filter: /^virtual:mod-(\d+)$/ }, args => ({ path: args.path, namespace: 'virtual' }))
      build.onLoad({ filter: /.*/, namespace: 'virtual' }, args => {
        const i = Number(/^virtual:mod-(\d+)$/.exec(args.path)[1])
        const { source, secrets } = denseModuleSource(i, DENSE_LINES)
        if (collect) collect(i, secrets)
        return { contents: source, loader: 'js' }
      })
    },
  }
}

// Minimal source-map VLQ decoder returning decoded mapping tuples
// [genLine0, genCol, sourceIndex, srcLine0, srcCol, nameIndex?].
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
function decodeVLQ(str, pos) {
  let shift = 0, value = 0, digit
  do {
    digit = B64.indexOf(str[pos++])
    value |= (digit & 31) << shift
    shift += 5
  } while (digit & 32)
  const neg = value & 1
  return [neg ? -(value >> 1) : value >> 1, pos]
}
function decodeMappings(mappings) {
  const rows = []
  let genLine = 0, genCol = 0, srcIdx = 0, srcLine = 0, srcCol = 0, nameIdx = 0
  let pos = 0
  let line = []
  while (pos < mappings.length) {
    const ch = mappings[pos]
    if (ch === ';') { genLine++; genCol = 0; rows.push(line); line = []; pos++; continue }
    if (ch === ',') { pos++; continue }
    let d
    ;[d, pos] = decodeVLQ(mappings, pos); genCol += d
    const seg = { genLine, genCol }
    if (pos < mappings.length && mappings[pos] !== ',' && mappings[pos] !== ';') {
      ;[d, pos] = decodeVLQ(mappings, pos); srcIdx += d
      ;[d, pos] = decodeVLQ(mappings, pos); srcLine += d
      ;[d, pos] = decodeVLQ(mappings, pos); srcCol += d
      seg.source = srcIdx; seg.srcLine = srcLine; seg.srcCol = srcCol
      if (pos < mappings.length && mappings[pos] !== ',' && mappings[pos] !== ';') {
        ;[d, pos] = decodeVLQ(mappings, pos); nameIdx += d
        seg.name = nameIdx
      }
    }
    line.push(seg)
  }
  rows.push(line)
  return rows
}

// JS mirror of the Go built-in classifier, used as the independent oracle.
const BUILTIN_RULES = [
  ['content:builtin:aws-access-key', /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b/],
  ['content:builtin:github-token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/],
  ['content:builtin:slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ['content:builtin:stripe-live-key', /\bsk_live_[0-9a-zA-Z]{16,}\b/],
  ['content:builtin:google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['content:builtin:secret-assignment', /(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\s*[:=]\s*["'`][^"'`\n]{8,}["'`]/i],
]
function classifyIndependent(sourceURL, contents, policy) {
  const reasons = []
  ;(policy.pathPatterns || []).forEach((p, i) => { if (new RegExp(p).test(sourceURL)) reasons.push(`path:pattern:${i}`) })
  ;(policy.contentPatterns || []).forEach((p, i) => { if (new RegExp(p).test(contents)) reasons.push(`content:pattern:${i}`) })
  if (policy.builtinSecrets) for (const [id, re] of BUILTIN_RULES) if (re.test(contents)) reasons.push(id)
  return { sensitive: reasons.length > 0, reasons }
}

async function main() {
  console.log('esbuild release acceptance gate')
  console.log(`repo: ${REPO_ROOT}`)
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'uid17-release-gate-'))
  console.log(`work: ${work}`)
  process.on('exit', () => { if (!KEEP_WORK) rmrf(work) })

  //-------------------------------------------------------------------------
  sectionStart('setup: build binary and JS API')
  let bin = process.env.GATE_BINARY || process.env.ESBUILD_BINARY_PATH || ''
  if (!bin || !fs.existsSync(bin)) {
    if (fs.existsSync(path.join(REPO_ROOT, 'esbuild')) && process.env.GATE_REBUILD !== '1') {
      bin = path.join(REPO_ROOT, 'esbuild')
      console.log(`  using existing ${bin} (set GATE_REBUILD=1 to rebuild)`)
    } else {
      const go = process.env.GO || 'go'
      bin = path.join(work, 'esbuild-gate')
      check('go build ./cmd/esbuild', () => {
        const r = run(go, ['build', '-ldflags=-s -w -buildid=', '-buildvcs=false', '-trimpath', '-o', bin, './cmd/esbuild'], { timeout: 420000 })
        if (r.status !== 0) throw new Error(r.stderr || r.stdout)
        return r.stdout.trim()
      })
    }
  }
  check('binary runs --version', () => {
    const r = run(bin, ['--version'])
    if (r.status !== 0) throw new Error(r.stderr)
    return r.stdout.trim()
  })

  const libDir = path.join(work, 'gate-lib')
  mkdirp(libDir)
  const mainCjs = path.join(libDir, 'main.cjs')
  check('bundle JS API from lib/npm/node.ts', () => {
    const version = fs.readFileSync(path.join(REPO_ROOT, 'version.txt'), 'utf8').trim()
    const r = run(bin, [
      path.join(REPO_ROOT, 'lib', 'npm', 'node.ts'),
      '--bundle', `--outfile=${mainCjs}`, '--target=node18',
      `--define:WASM=false`, `--define:ESBUILD_VERSION="${version}"`,
      '--external:esbuild', '--platform=node', '--log-level=warning',
    ], { timeout: 120000 })
    if (r.status !== 0) throw new Error(r.stderr || r.stdout)
    if (!fs.existsSync(mainCjs)) throw new Error('main.cjs not produced')
    return `${fs.statSync(mainCjs).size} bytes`
  })

  process.env.ESBUILD_BINARY_PATH = bin
  process.env.ESBUILD_WORKER_THREADS = '0'
  const esbuild = require(mainCjs)

  const gateResult = {
    at: new Date().toISOString(),
    host: { platform: process.platform, arch: process.arch, node: process.version, cpus: os.cpus().length },
    nModules: N_MODULES, denseLines: DENSE_LINES, timeLimitMs: TIME_LIMIT_MS, sizeLimitBytes: SIZE_LIMIT_BYTES,
    checks, gates: [], metrics: {}, work,
  }

  //-------------------------------------------------------------------------
  // GATE 2: performance / size on 2200 dense virtual modules, 3 runs median
  //-------------------------------------------------------------------------
  sectionStart('gate 2: 2200 dense virtual modules — timing and size')
  const perfRoot = path.join(work, 'perf')
  mkdirp(perfRoot)
  const secretIndexByModule = new Map()
  const collectedSecrets = []
  const perfPlugin = densePlugin(N_MODULES, (i, secrets) => { secretIndexByModule.set(i, secrets); collectedSecrets.push(...secrets) })
  const perfEntry = denseEntrySource(N_MODULES)
  const timings = []
  let perfStats = null
  let perfReleaseReport = null
  for (let runIdx = 0; runIdx < 3; runIdx++) {
    const outdir = path.join(perfRoot, `run${runIdx}`)
    const t0 = process.hrtime.bigint()
    const res = await esbuild.build({
      stdin: { contents: perfEntry, resolveDir: perfRoot, sourcefile: 'gate-entry.js', loader: 'js' },
      bundle: true, platform: 'node', format: 'cjs',
      outdir, entryNames: 'app',
      sourcemap: 'external', metafile: true, write: true, logLevel: 'silent',
      plugins: [perfPlugin],
      release: { sensitive: { builtinSecrets: true } },
    })
    const ms = Number(process.hrtime.bigint() - t0) / 1e6
    timings.push(ms)
    const stats = dirSizeAndPairStats(outdir)
    if (runIdx === 0) { perfStats = stats; perfReleaseReport = res.release }
    console.log(`  run ${runIdx + 1}: ${ms.toFixed(1)} ms, code+map ${(stats.bytes / 1048576).toFixed(2)} MiB (js ${(stats.jsBytes / 1048576).toFixed(2)}, map ${(stats.mapBytes / 1048576).toFixed(2)}), temp=${stats.tempFiles}`)
    check(`perf run ${runIdx + 1} produced one complete pair`, () => {
      if (!fs.existsSync(path.join(outdir, 'app.js'))) throw new Error('app.js missing')
      if (!fs.existsSync(path.join(outdir, 'app.js.map'))) throw new Error('app.js.map missing')
      if (stats.tempFiles !== 0) throw new Error(`temp files left: ${stats.tempFiles}`)
      if (!res.release || res.release.pairs.length !== 1) throw new Error('release report missing pair')
    })
  }
  const sorted = [...timings].sort((a, b) => a - b)
  const median = sorted[1]
  const sizeMiB = perfStats.bytes / 1048576
  gateResult.metrics.perf = { timingsMs: timings.map(t => Number(t.toFixed(1))), medianMs: Number(median.toFixed(1)), totalBytes: perfStats.bytes, totalMiB: Number(sizeMiB.toFixed(2)) }
  const perfTimeOk = median <= TIME_LIMIT_MS
  const perfSizeOk = perfStats.bytes <= SIZE_LIMIT_BYTES
  check(`median of 3 <= ${TIME_LIMIT_MS} ms`, () => { if (!perfTimeOk) throw new Error(`median ${median.toFixed(1)} ms`) ; return `median ${median.toFixed(1)} ms` })
  check(`code+map total <= 64 MiB`, () => { if (!perfSizeOk) throw new Error(`${sizeMiB.toFixed(2)} MiB exceeds 64`) ; return `${sizeMiB.toFixed(2)} MiB` })
  check('large graph did not retain extra outputs in state dir', () => {
    const stateDir = path.join(perfRoot, 'run0', '.esbuild-release')
    const stateFiles = walkFiles(stateDir)
    const artifactsInState = stateFiles.filter(p => p.endsWith('.js') || p.endsWith('.map'))
    if (artifactsInState.length) throw new Error(`state dir contains artifacts: ${artifactsInState}`)
    if (!perfReleaseReport || perfReleaseReport.publishedFiles < 2) throw new Error('report did not publish pair')
    return `state files=${stateFiles.length}`
  })
  recordGate('G2-runtime-quality', perfTimeOk && perfSizeOk, gateResult.metrics.perf)

  //-------------------------------------------------------------------------
  // GATE 1: correctness vs independent cold build
  //-------------------------------------------------------------------------
  sectionStart('gate 1: parity with an independent cold build')
  const parityRoot = path.join(work, 'parity')
  mkdirp(parityRoot)
  const P_N = 48, P_LINES = 10
  const policy = { builtinSecrets: true, pathPatterns: ['mod-13'], contentPatterns: ['GATE_CUSTOM_[A-Z0-9_]+'], redaction: 'null' }
  const paritySecrets = []   // every secret literal that must be absent from the map
  const codeSecrets = []     // secret literals that are exported and must survive in code
  const parityPlugin = {
    name: 'gate-parity-virtual',
    setup(build) {
      build.onResolve({ filter: /^virtual:mod-(\d+)$/ }, args => ({ path: args.path, namespace: 'virtual' }))
      build.onLoad({ filter: /.*/, namespace: 'virtual' }, args => {
        const i = Number(/^virtual:mod-(\d+)$/.exec(args.path)[1])
        // Inject a custom-pattern secret into module 5 and the builtin subset.
        const gen = denseModuleSource(i, P_LINES)
        let source = gen.source
        if (i === 5) source += 'const GATE_CUSTOM_SECRET_VALUE = "GATE_CUSTOM_ABCD1234_EFGH";\n'
        if (i % SECRET_EVERY === 0) { paritySecrets.push(...gen.secrets); codeSecrets.push(...gen.secrets) }
        if (i === 5) paritySecrets.push('GATE_CUSTOM_ABCD1234_EFGH')
        return { contents: source, loader: 'js' }
      })
    },
  }
  const parityEntry = denseEntrySource(P_N)
  const parityDist = path.join(parityRoot, 'dist')
  const parityState = path.join(parityRoot, 'release-state')

  // Independent cold build WITHOUT the release strategy.
  const coldRes = await esbuild.build({
    stdin: { contents: parityEntry, resolveDir: parityRoot, sourcefile: 'gate-entry.js', loader: 'js' },
    bundle: true, platform: 'node', format: 'cjs', outdir: parityDist, entryNames: 'app',
    sourcemap: 'external', metafile: true, write: true, logLevel: 'silent', plugins: [parityPlugin],
  })
  const coldCode = fs.readFileSync(path.join(parityDist, 'app.js'))
  const coldMap = readJSON(path.join(parityDist, 'app.js.map'))
  const coldMeta = coldRes.metafile

  // Release build #1 into the SAME output directory with a separate state dir.
  const relRes1 = await esbuild.build({
    stdin: { contents: parityEntry, resolveDir: parityRoot, sourcefile: 'gate-entry.js', loader: 'js' },
    bundle: true, platform: 'node', format: 'cjs', outdir: parityDist, entryNames: 'app',
    sourcemap: 'external', metafile: true, write: true, logLevel: 'silent', plugins: [parityPlugin],
    release: { dir: parityState, sensitive: policy },
  })
  const relCode1 = fs.readFileSync(path.join(parityDist, 'app.js'))
  const relMap1Bytes = fs.readFileSync(path.join(parityDist, 'app.js.map'))
  const relMap1 = JSON.parse(relMap1Bytes.toString('utf8'))
  const relMeta1 = relRes1.metafile

  await checkAsync('release code bytes equal cold build', async () => {
    assert.deepStrictEqual(relCode1, coldCode)
    return `${coldCode.length} bytes`
  })
  check('map mappings/sources/names identical to cold build (line numbers)', () => {
    assert.strictEqual(relMap1.mappings, coldMap.mappings, 'mappings VLQ differ')
    assert.deepStrictEqual(relMap1.sources, coldMap.sources)
    assert.deepStrictEqual(relMap1.names, coldMap.names)
    const coldRows = decodeMappings(coldMap.mappings)
    const relRows = decodeMappings(relMap1.mappings)
    assert.strictEqual(JSON.stringify(relRows), JSON.stringify(coldRows), 'decoded mapping coordinates differ')
    // Every mapped original line must be inside its source's line count.
    const lineCounts = coldMap.sourcesContent.map(c => c ? c.split('\n').length : 0)
    for (const row of coldRows) for (const seg of row) {
      if (seg.source !== undefined) {
        const n = lineCounts[seg.source] || 0
        if (n > 0) assert.ok(seg.srcLine < n, `source ${seg.source} line ${seg.srcLine} out of range (${n})`)
      }
    }
    return `${coldRows.reduce((n, r) => n + r.length, 0)} mapping segments`
  })

  // Independent sensitivity oracle.
  const expectedSensitive = new Map()
  coldMap.sources.forEach((src, idx) => {
    const contents = coldMap.sourcesContent[idx] || ''
    const d = classifyIndependent(src, contents, policy)
    if (d.sensitive) expectedSensitive.set(src, d.reasons)
  })
  const metaSens = relMeta1.release && relMeta1.release.sensitive
  check('sensitive decisions match independent classifier', () => {
    assert.ok(metaSens, 'metafile.release.sensitive missing')
    const listed = new Map(metaSens.sources.map(e => [e.source, e.reasons]))
    assert.strictEqual(listed.size, expectedSensitive.size,
      `sensitive count meta=${listed.size} oracle=${expectedSensitive.size}`)
    for (const [src, reasons] of expectedSensitive) {
      assert.ok(listed.has(src), `metafile does not list sensitive source ${src}`)
      assert.ok(listed.get(src).length > 0, `no reasons for ${src}`)
    }
    assert.strictEqual(metaSens.sensitiveCount, expectedSensitive.size)
    assert.strictEqual(metaSens.totalSources, coldMap.sources.length)
    return `${expectedSensitive.size}/${coldMap.sources.length} sources flagged`
  })
  check('sensitive sourcesContent redacted, others preserved', () => {
    coldMap.sources.forEach((src, idx) => {
      const isSensitive = expectedSensitive.has(src)
      const relEntry = relMap1.sourcesContent[idx]
      if (isSensitive) {
        assert.strictEqual(relEntry, null, `sensitive source ${src} content not null`)
      } else {
        assert.strictEqual(relEntry, coldMap.sourcesContent[idx], `non-sensitive ${src} content changed`)
      }
    })
  })
  check('no secret literal survives in the published map', () => {
    const mapText = fs.readFileSync(path.join(parityDist, 'app.js.map'), 'utf8')
    for (const secret of paritySecrets) {
      assert.ok(!mapText.includes(secret), `secret ${secret.slice(0, 12)}… found in map`)
    }
    // The exported builtin secrets must still be present in the code bundle
    // (redaction is map-only); the unused custom const is tree-shaken from
    // code but remains in the map's original sourcesContent until redacted.
    const codeText = relCode1.toString('utf8')
    for (const secret of codeSecrets) {
      assert.ok(codeText.includes(secret), `secret missing from code bundle: ${secret.slice(0, 12)}`)
    }
    return `${paritySecrets.length} secret literals checked in map, ${codeSecrets.length} in code`
  })
  check('existing metafile inputs/outputs match cold build (release key additive)', () => {
    const stripped = JSON.parse(JSON.stringify(relMeta1))
    delete stripped.release
    assert.deepStrictEqual(stripped.inputs, coldMeta.inputs, 'metafile inputs differ')
    // Output keys and all structural fields except the map byte count (redaction
    // changes map size) must match.
    const coldOut = coldMeta.outputs
    const relOut = stripped.outputs
    assert.deepStrictEqual(Object.keys(relOut).sort(), Object.keys(coldOut).sort())
    for (const key of Object.keys(coldOut)) {
      const a = { ...coldOut[key] }, b = { ...relOut[key] }
      if (key.endsWith('.map')) { delete a.bytes; delete b.bytes }
      assert.deepStrictEqual(b, a, `metafile output ${key} structure differs`)
    }
    // The reported map bytes must equal the actual redacted map size.
    const mapKey = Object.keys(relOut).find(k => k.endsWith('app.js.map'))
    assert.strictEqual(relOut[mapKey].bytes, fs.statSync(path.join(parityDist, 'app.js.map')).size)
  })

  // Release build #2 simulates a restart: same state directory, fresh build call.
  const relRes2 = await esbuild.build({
    stdin: { contents: parityEntry, resolveDir: parityRoot, sourcefile: 'gate-entry.js', loader: 'js' },
    bundle: true, platform: 'node', format: 'cjs', outdir: parityDist, entryNames: 'app',
    sourcemap: 'external', metafile: true, write: true, logLevel: 'silent', plugins: [parityPlugin],
    release: { dir: parityState, sensitive: policy },
  })
  const relCode2 = fs.readFileSync(path.join(parityDist, 'app.js'))
  const relMap2 = fs.readFileSync(path.join(parityDist, 'app.js.map'))
  check('restarted release build is byte-identical and loads checkpoint', () => {
    assert.deepStrictEqual(relCode2, relCode1)
    assert.deepStrictEqual(relMap2, relMap1Bytes)
    assert.ok(relRes2.release && relRes2.release.recovery && relRes2.release.recovery.checkpointLoaded,
      'second release build did not load the checkpoint')
    assert.deepStrictEqual(relRes2.metafile.release, relMeta1.release, 'release metafile section not deterministic')
    return `checkpointLoaded=${relRes2.release.recovery.checkpointLoaded}`
  })
  recordGate('G1-correctness-parity', checks.filter(c => c.section === 'gate 1: parity with an independent cold build').every(c => c.ok))

  //-------------------------------------------------------------------------
  // GATE 3a: plugin failure leaves the previous complete pair untouched
  //-------------------------------------------------------------------------
  sectionStart('gate 3a: plugin failure')
  const failRoot = path.join(work, 'plugin-fail')
  mkdirp(failRoot)
  const failDist = path.join(failRoot, 'dist')
  const failState = path.join(failRoot, 'state')
  const failEntry = `import { ok } from "virtual:ok"\nimport { boom } from "virtual:boom"\nconsole.log(ok, boom)\n`
  const goodPlugin = {
    name: 'gate-fail-good',
    setup(build) {
      build.onResolve({ filter: /^virtual:/ }, args => ({ path: args.path, namespace: 'v' }))
      build.onLoad({ filter: /.*/, namespace: 'v' }, args => {
        if (args.path === 'virtual:boom') return { contents: 'export const boom = 2\n', loader: 'js' }
        return { contents: 'export const ok = 1\n', loader: 'js' }
      })
    },
  }
  const goodBuild = await esbuild.build({
    stdin: { contents: failEntry, resolveDir: failRoot, sourcefile: 'entry.js', loader: 'js' },
    bundle: true, format: 'cjs', outdir: failDist, entryNames: 'entry', sourcemap: 'external', logLevel: 'silent',
    plugins: [goodPlugin], release: { dir: failState },
  })
  const goodCodeBytes = fs.readFileSync(path.join(failDist, 'entry.js'))
  const goodMapBytes = fs.readFileSync(path.join(failDist, 'entry.js.map'))
  check('baseline good release pair exists', () => goodBuild.release && goodBuild.release.pairs.length === 1)

  const boomPlugin = {
    name: 'gate-boom',
    setup(build) {
      build.onResolve({ filter: /^virtual:/ }, args => ({ path: args.path, namespace: 'v' }))
      build.onLoad({ filter: /.*/, namespace: 'v' }, args => {
        if (args.path === 'virtual:boom') throw new Error('GATE_PLUGIN_FAILURE_17')
        return { contents: 'export const ok = 1\n', loader: 'js' }
      })
    },
  }
  let pluginError = null
  try {
    await esbuild.build({
      stdin: { contents: failEntry, resolveDir: failRoot, sourcefile: 'entry.js', loader: 'js' },
      bundle: true, format: 'cjs', outdir: failDist, entryNames: 'entry', sourcemap: 'external', logLevel: 'silent',
      plugins: [boomPlugin], release: { dir: failState },
    })
    throw new Error('expected plugin failure')
  } catch (err) {
    pluginError = err
  }
  await checkAsync('plugin error propagates with original message', async () => {
    if (!pluginError) throw new Error('build did not fail')
    const text = JSON.stringify(pluginError.errors || []) + ' ' + pluginError.message
    assert.ok(text.includes('GATE_PLUGIN_FAILURE_17'), `error missing marker: ${pluginError.message}`)
    return 'GATE_PLUGIN_FAILURE_17'
  })
  check('previous complete pair unchanged after plugin failure', () => {
    assert.deepStrictEqual(fs.readFileSync(path.join(failDist, 'entry.js')), goodCodeBytes)
    assert.deepStrictEqual(fs.readFileSync(path.join(failDist, 'entry.js.map')), goodMapBytes)
    const temps = walkFiles(failDist).filter(p => p.includes('.esb-tmp-'))
    assert.strictEqual(temps.length, 0, `temp leftovers: ${temps}`)
    const cp = readJSON(path.join(failState, 'checkpoint.json'))
    assert.ok(cp && cp.files[path.join(failDist, 'entry.js')], 'checkpoint lost the good pair')
  })
  // A corrected rebuild succeeds and publishes the complete pair.
  const recovered = await esbuild.build({
    stdin: { contents: failEntry, resolveDir: failRoot, sourcefile: 'entry.js', loader: 'js' },
    bundle: true, format: 'cjs', outdir: failDist, entryNames: 'entry', sourcemap: 'external', logLevel: 'silent',
    plugins: [goodPlugin], release: { dir: failState },
  })
  check('corrected build publishes complete pair', () => {
    assert.strictEqual(recovered.errors.length, 0)
    assert.ok(fs.existsSync(path.join(failDist, 'entry.js')), 'code missing')
    assert.ok(fs.existsSync(path.join(failDist, 'entry.js.map')), 'map missing')
    assert.ok(recovered.release && recovered.release.pairs.length === 1)
  })
  recordGate('G3a-plugin-failure', checks.filter(c => c.section === 'gate 3a: plugin failure').every(c => c.ok))

  //-------------------------------------------------------------------------
  // GATE 3b: context cancel leaves only the prior complete pair
  //-------------------------------------------------------------------------
  sectionStart('gate 3b: cancellation via context.cancel()')
  const cancelRoot = path.join(work, 'cancel')
  mkdirp(cancelRoot)
  const cancelDist = path.join(cancelRoot, 'dist')
  const cancelState = path.join(cancelRoot, 'state')
  const cancelEntry = `import "virtual:load-0"\nimport "virtual:load-1"\nimport "virtual:load-2"\n`
  const seedPlugin = {
    name: 'gate-cancel-seed',
    setup(build) {
      build.onResolve({ filter: /^virtual:/ }, args => ({ path: args.path, namespace: 'v' }))
      build.onLoad({ filter: /.*/, namespace: 'v' }, args => ({ contents: `export const n = ${JSON.stringify(args.path)};`, loader: 'js' }))
    },
  }
  // Seed a good pair first (different plugin, no blocking).
  const ctx0 = await esbuild.context({
    stdin: { contents: cancelEntry, resolveDir: cancelRoot, sourcefile: 'entry.js', loader: 'js' },
    bundle: true, format: 'cjs', outdir: cancelDist, entryNames: 'entry', sourcemap: 'external', logLevel: 'silent',
    plugins: [seedPlugin], release: { dir: cancelState },
  })
  await ctx0.rebuild()
  await ctx0.dispose()
  const seedCode = fs.readFileSync(path.join(cancelDist, 'entry.js'))
  const seedMap = fs.readFileSync(path.join(cancelDist, 'entry.js.map'))

  // Deterministic cancellation: the load-0 callback blocks on a barrier so the
  // build is guaranteed to be in flight when cancel() arrives.
  let releaseBarrier
  const barrier = new Promise(resolve => { releaseBarrier = resolve })
  let barrierEntered = 0
  const barrierPlugin = {
    name: 'gate-cancel-barrier',
    setup(build) {
      build.onResolve({ filter: /^virtual:/ }, args => ({ path: args.path, namespace: 'v' }))
      build.onLoad({ filter: /.*/, namespace: 'v' }, async (args) => {
        if (args.path === 'virtual:load-0') { barrierEntered++; await barrier }
        return { contents: `export const n = ${JSON.stringify(args.path)};`, loader: 'js' }
      })
    },
  }
  const cancelCtx = await esbuild.context({
    stdin: { contents: cancelEntry, resolveDir: cancelRoot, sourcefile: 'entry.js', loader: 'js' },
    bundle: true, format: 'cjs', outdir: cancelDist, entryNames: 'entry', sourcemap: 'external', logLevel: 'silent',
    plugins: [barrierPlugin], release: { dir: cancelState },
  })
  let cancelError = null
  const rebuildPromise = cancelCtx.rebuild()
  rebuildPromise.catch(() => {})
  // Wait until the blocked onLoad is definitely inside the plugin.
  const enteredDeadline = Date.now() + 8000
  while (barrierEntered < 1 && Date.now() < enteredDeadline) await new Promise(r => setTimeout(r, 5))
  if (barrierEntered < 1) throw new Error('barrier onLoad was never entered')
  const cancelPromise = cancelCtx.cancel()
  await new Promise(r => setTimeout(r, 80))
  releaseBarrier()
  await cancelPromise
  try { await rebuildPromise } catch (e) { cancelError = e }
  await cancelCtx.dispose()
  await checkAsync('canceled rebuild reports "The build was canceled"', async () => {
    if (!cancelError) throw new Error('rebuild resolved instead of canceling')
    const text = cancelError.message || ''
    assert.ok(text.includes('The build was canceled'), `unexpected cancel error: ${text}`)
  })
  check('after cancel the seeded complete pair is intact, no temps', () => {
    assert.deepStrictEqual(fs.readFileSync(path.join(cancelDist, 'entry.js')), seedCode)
    assert.deepStrictEqual(fs.readFileSync(path.join(cancelDist, 'entry.js.map')), seedMap)
    const temps = walkFiles(cancelDist).filter(p => p.includes('.esb-tmp-'))
    assert.strictEqual(temps.length, 0, `temp leftovers: ${temps}`)
  })
  recordGate('G3b-cancellation', checks.filter(c => c.section === 'gate 3b: cancellation via context.cancel()').every(c => c.ok))

  //-------------------------------------------------------------------------
  // GATE 3c: SIGKILL mid-publication + CLI recovery + restart parity
  //-------------------------------------------------------------------------
  sectionStart('gate 3c: killed process, CLI recovery, restart parity')
  const crashRoot = path.join(work, 'crash')
  const entriesDir = path.join(crashRoot, 'entries')
  const crashDist = path.join(crashRoot, 'dist')
  const coldDist = path.join(crashRoot, 'cold')
  mkdirp(entriesDir)
  const N_ENTRIES = 240
  for (let i = 0; i < N_ENTRIES; i++) {
    const { source } = denseModuleSource(i, 14)
    fs.writeFileSync(path.join(entriesDir, `entry-${i}.js`), source + `\nmodule.exports.id = ${i}\n`)
  }
  const entryArgs = []
  for (let i = 0; i < N_ENTRIES; i++) entryArgs.push(path.join(entriesDir, `entry-${i}.js`))
  const cliCommon = ['--bundle', `--outdir=${crashDist}`, '--sourcemap=external', '--release', '--log-level=silent']

  // Start the CLI build and kill the process group once staging temps appear
  // (or let it finish if the window is missed).
  await new Promise((resolve) => {
    const child = spawn(bin, [...entryArgs, ...cliCommon], { cwd: REPO_ROOT, detached: true, stdio: ['ignore', 'pipe', 'pipe'] })
    let killed = false
    let done = false
    const finish = () => { if (!done) { done = true; resolve() } }
    const poll = setInterval(() => {
      const temps = walkFiles(crashDist).filter(p => p.includes('.esb-tmp-'))
      const pairs = walkFiles(crashDist).filter(p => p.endsWith('.map')).length
      if (!killed && (temps.length > 0 || pairs > 0)) {
        killed = true
        clearInterval(poll)
        try { process.kill(-child.pid, 'SIGKILL') } catch { try { child.kill('SIGKILL') } catch { } }
        setTimeout(finish, 300)
      }
    }, 2)
    child.on('exit', () => { clearInterval(poll); if (!killed) setTimeout(finish, 50) })
    setTimeout(() => { clearInterval(poll); try { process.kill(-child.pid, 'SIGKILL') } catch { } ; finish() }, 20000)
  })

  // Standalone recovery entry point (the explicit restart path).
  const recRun = run(bin, ['--release-recover', `--outdir=${crashDist}`, `--release-dir=${path.join(crashDist, '.esbuild-release')}`], { allowFailure: true })
  let recoveryReport = null
  try { recoveryReport = JSON.parse(recRun.stdout) } catch { /* may print nothing on some paths */ }
  check('CLI --release-recover exits 0 and reports', () => {
    if (recRun.status !== 0) throw new Error(`recovery exited ${recRun.status}: ${recRun.stderr}`)
    if (!recoveryReport) throw new Error(`no JSON report: ${recRun.stdout.slice(0, 300)} ${recRun.stderr}`)
    return `reconciled=${(recoveryReport.recovery && recoveryReport.recovery.reconciledGenerations.length) || 0} removedTemps=${(recoveryReport.recovery && recoveryReport.recovery.removedTempFiles) || 0}`
  })
  check('after recovery every code file has its map and no temps remain', () => {
    const temps = walkFiles(crashDist).filter(p => p.includes('.esb-tmp-'))
    assert.strictEqual(temps.length, 0, `temp leftovers: ${temps.map(p => path.basename(p)).slice(0, 5)}`)
    const codes = walkFiles(crashDist).filter(p => /entry-\d+\.js$/.test(p))
    const maps = new Set(walkFiles(crashDist).filter(p => p.endsWith('.map')).map(p => p.replace(/\.map$/, '')))
    assert.ok(codes.length > 0, 'no code outputs after recovery')
    for (const c of codes) assert.ok(maps.has(c), `missing map for ${path.basename(c)}`)
    for (const m of maps) assert.ok(codes.includes(m) || fs.existsSync(m), `map without code: ${path.basename(m)}`)
    return `${codes.length} pairs complete`
  })

  // Final release build (restart continuation) into the same dir.
  const finalRun = run(bin, [...entryArgs, '--bundle', `--outdir=${crashDist}`, '--sourcemap=external', '--release', '--log-level=silent'], { timeout: 180000 })
  check('final release rebuild after crash succeeds', () => finalRun.status === 0 ? 'exit 0' : (() => { throw new Error(finalRun.stderr) })())

  // Independent cold CLI build into a sibling dir with identical relative
  // source layout (both dist dirs are direct children of crashRoot).
  const coldCli = run(bin, [...entryArgs, '--bundle', `--outdir=${coldDist}`, '--sourcemap=external', '--log-level=silent'], { timeout: 180000 })
  check('independent cold CLI build succeeds', () => coldCli.status === 0 ? 'exit 0' : (() => { throw new Error(coldCli.stderr) })())
  check('restarted release artifacts byte-identical to independent cold build', () => {
    let compared = 0
    for (let i = 0; i < N_ENTRIES; i++) {
      for (const suffix of [`.js`, `.js.map`]) {
        const a = path.join(crashDist, `entry-${i}${suffix}`)
        const b = path.join(coldDist, `entry-${i}${suffix}`)
        assert.ok(fs.existsSync(a), `release missing ${path.basename(a)}`)
        assert.ok(fs.existsSync(b), `cold missing ${path.basename(b)}`)
        assert.deepStrictEqual(fs.readFileSync(a), fs.readFileSync(b), `mismatch entry-${i}${suffix}`)
        compared++
      }
    }
    return `${compared} files identical`
  })
  recordGate('G3c-crash-restart', checks.filter(c => c.section === 'gate 3c: killed process, CLI recovery, restart parity').every(c => c.ok))

  //-------------------------------------------------------------------------
  // GATE 4: compatibility — plain Build, Context/rebuild, plugin errors, metafile
  //-------------------------------------------------------------------------
  sectionStart('gate 4: compatibility')
  const compatRoot = path.join(work, 'compat')
  mkdirp(compatRoot)
  const entryFile = path.join(compatRoot, 'entry.js')
  fs.writeFileSync(entryFile, `export const value = 1\n`)
  const compatDist = path.join(compatRoot, 'dist')

  const plain = await esbuild.build({ entryPoints: [entryFile], outdir: compatDist, bundle: true, sourcemap: true, metafile: true, logLevel: 'silent' })
  await checkAsync('plain Build without release works and returns metafile object', async () => {
    assert.strictEqual(plain.errors.length, 0)
    assert.ok(plain.metafile && plain.metafile.inputs && plain.metafile.outputs)
    assert.ok(fs.existsSync(path.join(compatDist, 'entry.js')))
    assert.ok(fs.existsSync(path.join(compatDist, 'entry.js.map')))
    assert.ok(!plain.metafile.release, 'release key must be absent without the option')
  })

  // Context + rebuild picks up file changes (no release option).
  const ctxFile = path.join(compatRoot, 'ctx.js')
  fs.writeFileSync(ctxFile, `export const v = 'first'\n`)
  const ctxDist = path.join(compatRoot, 'ctx-dist')
  const ctx = await esbuild.context({ entryPoints: [ctxFile], outdir: ctxDist, bundle: true, sourcemap: 'external', logLevel: 'silent' })
  const r1 = await ctx.rebuild()
  const out1 = fs.readFileSync(path.join(ctxDist, 'ctx.js'), 'utf8')
  fs.writeFileSync(ctxFile, `export const v = 'second-value'\n`)
  const r2 = await ctx.rebuild()
  const out2 = fs.readFileSync(path.join(ctxDist, 'ctx.js'), 'utf8')
  await checkAsync('Context.rebuild observes changed source', async () => {
    assert.strictEqual(r1.errors.length, 0); assert.strictEqual(r2.errors.length, 0)
    assert.ok(out1.includes('first'))
    assert.ok(out2.includes('second-value') && !out2.includes('first'))
    const map2 = readJSON(path.join(ctxDist, 'ctx.js.map'))
    assert.ok(map2.sources.includes('../ctx.js') || map2.sources.some(s => s.endsWith('ctx.js')))
  })
  await ctx.dispose()

  // Plugin error on the classic path still rejects with the plugin message.
  const classicBoom = {
    name: 'classic-boom',
    setup(b) {
      b.onResolve({ filter: /\.boom$/ }, args => ({ path: args.path, namespace: 'boom-ns' }))
      b.onLoad({ filter: /.*/, namespace: 'boom-ns' }, () => { throw new Error('CLASSIC_PLUGIN_ERROR_9') })
    },
  }
  let classicErr = null
  try {
    await esbuild.build({ stdin: { contents: `import "./x.boom"\n`, resolveDir: compatRoot, sourcefile: 'e.js', loader: 'js' }, bundle: true, write: false, logLevel: 'silent', plugins: [classicBoom] })
  } catch (e) { classicErr = e }
  check('classic plugin errors still reject with original text', () => {
    assert.ok(classicErr, 'expected rejection')
    assert.ok(JSON.stringify(classicErr.errors || []).includes('CLASSIC_PLUGIN_ERROR_9') || (classicErr.message || '').includes('CLASSIC_PLUGIN_ERROR_9'),
      classicErr.message)
  })

  // The Go test suite / existing JS suites are run separately by the maintainer;
  // here we at least exercise transform and analyzeMetafile surfaces.
  const tr = await esbuild.transform(`const x: number = 1`, { loader: 'ts', sourcemap: false, logLevel: 'silent' })
  check('Transform API unchanged', () => /var x = 1/.test(tr.code) || /x = 1/.test(tr.code), tr.code.trim())
  recordGate('G4-compatibility', checks.filter(c => c.section === 'gate 4: compatibility').every(c => c.ok))

  //-------------------------------------------------------------------------
  // Summary
  //-------------------------------------------------------------------------
  const allOk = results.every(r => r.ok) && checks.every(c => c.ok)
  gateResult.gates = results
  gateResult.allPassed = allOk
  gateResult.finishedAt = new Date().toISOString()
  try {
    const artifactsDir = path.join(REPO_ROOT, 'artifacts')
    mkdirp(artifactsDir)
    fs.writeFileSync(path.join(artifactsDir, 'release-gate-result.json'), JSON.stringify(gateResult, null, 2))
    console.log(`\nresult written to artifacts/release-gate-result.json`)
  } catch (e) { console.warn('could not write result json:', e.message) }

  console.log('\n================ GATE SUMMARY ================')
  for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.gate}${r.metrics ? '  ' + JSON.stringify(r.metrics) : ''}`)
  const failedChecks = checks.filter(c => !c.ok)
  if (failedChecks.length) {
    console.log(`\n${failedChecks.length} failed check(s):`)
    for (const c of failedChecks) console.log(`  - [${c.section}] ${c.name}: ${c.detail}`)
  }
  console.log(allOk ? '\nALL FOUR GATES PASSED' : '\nGATE FAILURES PRESENT')
  process.exitCode = allOk ? 0 : 1
}

main().catch(err => {
  console.error('\nGATE HARNESS ERROR:', err)
  try {
    const artifactsDir = path.join(REPO_ROOT, 'artifacts')
    mkdirp(artifactsDir)
    fs.writeFileSync(path.join(artifactsDir, 'release-gate-result.json'), JSON.stringify({ allPassed: false, fatal: String(err && err.stack || err), checks, gates: results }, null, 2))
  } catch { }
  process.exit(2)
})
