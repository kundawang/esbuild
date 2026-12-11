package api_test

import (
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/evanw/esbuild/pkg/api"
)

// TestReleaseBuildWiring exercises the public Go API end to end: the release
// option publishes an atomic code/map pair, reports the publication, adds the
// additive metafile section and redacts sensitive sourcesContent. It also
// covers the standalone RecoverRelease entry point.
func TestReleaseBuildWiring(t *testing.T) {
	root := t.TempDir()
	srcDir := path.Join(root, "src")
	distDir := path.Join(root, "dist")
	stateDir := path.Join(root, "release-state")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatal(err)
	}

	entry := path.Join(srcDir, "app.js")
	secret := path.Join(srcDir, "secret.js")
	plain := path.Join(srcDir, "plain.js")
	mustWrite(t, entry, "import { secretValue } from './secret.js'\nimport { plainValue } from './plain.js'\nconsole.log(secretValue, plainValue)\n")
	mustWrite(t, secret, "export const secretValue = 'AKIAIOSFODNN7EXAMPLE'\n")
	mustWrite(t, plain, "export const plainValue = 'hello'\n")

	result := api.Build(api.BuildOptions{
		EntryPoints: []string{entry},
		Outdir:      distDir,
		Bundle:      true,
		Write:       true,
		Format:      api.FormatCommonJS,
		Sourcemap:   api.SourceMapLinked,
		Metafile:    true,
		LogLevel:    api.LogLevelSilent,
		Release: &api.ReleaseOptions{
			Dir: stateDir,
			Sensitive: &api.SensitiveOptions{
				BuiltinSecrets: true,
				Redaction:      "null",
			},
		},
	})
	if len(result.Errors) != 0 {
		t.Fatalf("build errors: %+v", result.Errors)
	}
	if result.Release == nil {
		t.Fatal("expected a release report")
	}
	if len(result.Release.Pairs) != 1 {
		t.Fatalf("expected one pair, got %+v", result.Release.Pairs)
	}
	pair := result.Release.Pairs[0]
	if path.Base(pair.CodePath) != "app.js" || path.Base(pair.MapPath) != "app.js.map" {
		t.Fatalf("unexpected pair paths: %+v", pair)
	}
	if pair.State != "committed" {
		t.Fatalf("pair state = %q", pair.State)
	}
	if result.Release.Recovery == nil || result.Release.Recovery.CheckpointLoaded {
		t.Fatalf("first build should not load a checkpoint: %+v", result.Release.Recovery)
	}

	codeBytes, err := os.ReadFile(path.Join(distDir, "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	mapBytes, err := os.ReadFile(path.Join(distDir, "app.js.map"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.TrimSpace(string(codeBytes)), "//# sourceMappingURL=app.js.map") {
		t.Fatalf("code missing sourceMappingURL comment: %s", codeBytes[len(codeBytes)-120:])
	}

	var metafile map[string]interface{}
	if err := json.Unmarshal([]byte(result.Metafile), &metafile); err != nil {
		t.Fatalf("metafile not JSON: %v", err)
	}
	releaseSection, ok := metafile["release"].(map[string]interface{})
	if !ok {
		t.Fatalf("metafile missing release section: %s", result.Metafile)
	}
	sensitive := releaseSection["sensitive"].(map[string]interface{})
	if sensitive["sensitiveCount"].(float64) != 1 {
		t.Fatalf("sensitiveCount = %v, want 1; section=%+v", sensitive["sensitiveCount"], sensitive)
	}

	var sourceMap struct {
		Sources        []string      `json:"sources"`
		SourcesContent []interface{} `json:"sourcesContent"`
		Mappings       string        `json:"mappings"`
	}
	if err := json.Unmarshal(mapBytes, &sourceMap); err != nil {
		t.Fatal(err)
	}
	if len(sourceMap.Mappings) == 0 {
		t.Fatal("mappings are empty")
	}
	secretIdx := -1
	for i, src := range sourceMap.Sources {
		if strings.HasSuffix(src, "secret.js") {
			secretIdx = i
		}
	}
	if secretIdx < 0 {
		t.Fatalf("secret.js not in sources: %v", sourceMap.Sources)
	}
	if sourceMap.SourcesContent[secretIdx] != nil {
		t.Fatalf("sensitive sourcesContent = %#v, want null", sourceMap.SourcesContent[secretIdx])
	}
	if strings.Contains(string(mapBytes), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("secret literal leaked into the source map")
	}
	if !strings.Contains(string(codeBytes), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("secret should still be present in the code bundle")
	}

	// No staging temp files and the checkpoint exists.
	entries, _ := os.ReadDir(distDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".esb-tmp-") {
			t.Fatalf("staging temp left behind: %s", e.Name())
		}
	}
	if _, err := os.Stat(path.Join(stateDir, "checkpoint.json")); err != nil {
		t.Fatalf("checkpoint missing: %v", err)
	}

	// Recovery on the committed state reports a loaded checkpoint and no work.
	rec, messages := api.RecoverRelease(api.BuildOptions{
		Outdir:  distDir,
		Release: &api.ReleaseOptions{Dir: stateDir},
	})
	if len(messages) != 0 {
		t.Fatalf("recovery messages: %+v", messages)
	}
	if rec == nil || rec.Recovery == nil || !rec.Recovery.CheckpointLoaded {
		t.Fatalf("recovery did not load checkpoint: %+v", rec)
	}
}

// TestReleaseInvalidRegexpIsBuildError ensures bad pattern syntax is reported
// through the normal build error channel instead of panicking.
func TestReleaseInvalidRegexpIsBuildError(t *testing.T) {
	root := t.TempDir()
	entry := path.Join(root, "app.js")
	mustWrite(t, entry, `export const x = 1`+"\n")
	result := api.Build(api.BuildOptions{
		EntryPoints: []string{entry},
		Outdir:      path.Join(root, "dist"),
		Bundle:      true,
		LogLevel:    api.LogLevelSilent,
		Release: &api.ReleaseOptions{
			Sensitive: &api.SensitiveOptions{PathPatterns: []string{`[invalid(`}},
		},
	})
	if len(result.Errors) == 0 {
		t.Fatal("expected an error for an invalid regular expression")
	}
	found := false
	for _, msg := range result.Errors {
		if strings.Contains(msg.Text, "release.sensitive.pathPatterns") {
			found = true
		}
	}
	if !found {
		t.Fatalf("error does not mention the bad pattern: %+v", result.Errors)
	}
}

func mustWrite(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
}
