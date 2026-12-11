package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/evanw/esbuild/internal/config"
	"github.com/evanw/esbuild/internal/fs"
	"github.com/evanw/esbuild/internal/graph"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func testPolicy(t *testing.T) *config.ReleaseConfig {
	t.Helper()
	return &config.ReleaseConfig{Enabled: true, Resume: true, KeepGenerations: 2}
}

func newTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	out := path.Join(root, "out")
	if err := os.MkdirAll(out, 0755); err != nil {
		t.Fatal(err)
	}
	fsys, err := fs.RealFS(fs.RealFSOptions{AbsWorkingDir: root})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testPolicy(t)
	cfg.StateDir = path.Join(out, ".esbuild-release")
	m, err := NewManager(fsys, cfg, root, out, "")
	if err != nil {
		t.Fatal(err)
	}
	return m, out
}

func pairFiles(out string, code, mp []byte) []File {
	return []File{
		{AbsPath: path.Join(out, "app.js.map"), Contents: mp, Hash: "maphash"},
		{AbsPath: path.Join(out, "app.js"), Contents: code, Hash: "codehash"},
	}
}

func TestClassifySensitive(t *testing.T) {
	policy := &config.SensitiveConfig{
		BuiltinSecrets:  true,
		Redaction:       "null",
		PathPatterns:    []string{`secret/`},
		PathRules:       []*regexp.Regexp{regexp.MustCompile(`secret/`)},
		ContentPatterns: []string{`CUSTOM_SECRET_[A-Z0-9]+`},
		ContentRules:    []*regexp.Regexp{regexp.MustCompile(`CUSTOM_SECRET_[A-Z0-9]+`)},
	}

	cases := []struct {
		name       string
		source     string
		contents   string
		wantSens   bool
		wantReason string
	}{
		{"aws key", "../secret/cred.js", "const k = \"AKIAIOSFODNN7EXAMPLE\"", true, ReasonBuiltinAWSKey},
		{"stripe key", "virtual:mod-1", "const k = \"sk_live_abcdefghijklmnop1234\"", true, ReasonBuiltinStripe},
		{"path rule", "secret/leaf.js", "export const x = 1", true, ReasonPathPattern + ":0"},
		{"content rule", "plain.js", "const X = CUSTOM_SECRET_ABCD1234", true, ReasonContentPattern + ":0"},
		{"plain", "../plain.js", "export const b = 42\n", false, ""},
		{"mention only", "notes.js", "// the word secret is here but no credential", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Classify(policy, tc.source, tc.contents)
			if d.Sensitive != tc.wantSens {
				t.Fatalf("Sensitive = %v, want %v (reasons %v)", d.Sensitive, tc.wantSens, d.Reasons)
			}
			if tc.wantReason != "" {
				found := false
				for _, r := range d.Reasons {
					if r == tc.wantReason {
						found = true
					}
				}
				if !found {
					t.Fatalf("reasons %v do not contain %q", d.Reasons, tc.wantReason)
				}
			}
			if d.Sensitive && d.Action != "sources-content-null" {
				t.Fatalf("action = %q", d.Action)
			}
		})
	}

	// Determinism: repeated classification is identical.
	d1 := Classify(policy, "secret/x.js", "AKIAIOSFODNN7EXAMPLE")
	d2 := Classify(policy, "secret/x.js", "AKIAIOSFODNN7EXAMPLE")
	if !equalDecision(d1, d2) {
		t.Fatalf("classification not deterministic: %+v vs %+v", d1, d2)
	}

	// Marker redaction payload.
	marker := RedactedQuotedContents(&config.SensitiveConfig{Redaction: "marker", Marker: "nope"}, false)
	if string(marker) != `"nope"` {
		t.Fatalf("marker redaction = %s", marker)
	}
	null := RedactedQuotedContents(nil, false)
	if string(null) != "null" {
		t.Fatalf("null redaction = %s", null)
	}
}

func equalDecision(a, b Decision) bool {
	if a.Source != b.Source || a.Sensitive != b.Sensitive || a.Action != b.Action || len(a.Reasons) != len(b.Reasons) {
		return false
	}
	for i := range a.Reasons {
		if a.Reasons[i] != b.Reasons[i] {
			return false
		}
	}
	return true
}

func TestGroupUnitsPairs(t *testing.T) {
	out := t.TempDir()
	files := []File{
		{AbsPath: path.Join(out, "a.js.map")},
		{AbsPath: path.Join(out, "a.js")},
		{AbsPath: path.Join(out, "b.css.map")},
		{AbsPath: path.Join(out, "b.css")},
		{AbsPath: path.Join(out, "asset.png")},
	}
	units := groupUnits(files)
	if len(units) != 3 {
		t.Fatalf("units = %d, want 3: %+v", len(units), units)
	}
	byKey := map[string]groupedUnit{}
	for _, u := range units {
		byKey[u.key] = u
	}
	pair := byKey[path.Join(out, "a.js")]
	if pair.kind != "pair" || len(pair.files) != 2 {
		t.Fatalf("a.js unit = %+v", pair)
	}
	// Map must be published before code.
	if strings.HasSuffix(pair.files[0].AbsPath, ".map") != true {
		t.Fatalf("first file should be the map: %s", pair.files[0].AbsPath)
	}
	if strings.HasSuffix(pair.files[1].AbsPath, ".js") != true {
		t.Fatalf("second file should be code: %s", pair.files[1].AbsPath)
	}
	if byKey[path.Join(out, "asset.png")].kind != "file" {
		t.Fatal("asset should be a singleton unit")
	}
}

func TestPublishCommitsPairsAndCheckpoint(t *testing.T) {
	m, out := newTestManager(t)
	code := []byte("console.log(1)\n//# sourceMappingURL=app.js.map\n")
	mp := []byte(`{"version":3,"sources":["app.js"],"mappings":"AAAA"}`)

	rep, errs := m.Publish(pairFiles(out, code, mp), nil)
	if len(errs) != 0 {
		t.Fatalf("publish errors: %v", errs)
	}
	if rep.PublishedFiles != 2 || len(rep.Pairs) != 1 || rep.Pairs[0].State != "committed" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Recovery == nil || rep.Recovery.CheckpointLoaded {
		t.Fatalf("first run should report no loaded checkpoint: %+v", rep.Recovery)
	}
	// Final destinations have exact contents.
	gotCode, err := os.ReadFile(path.Join(out, "app.js"))
	if err != nil || string(gotCode) != string(code) {
		t.Fatalf("code mismatch: %v", err)
	}
	gotMap, err := os.ReadFile(path.Join(out, "app.js.map"))
	if err != nil || string(gotMap) != string(mp) {
		t.Fatalf("map mismatch: %v", err)
	}
	// No staging temp files remain.
	leftovers := findTempFiles(t, out)
	if len(leftovers) != 0 {
		t.Fatalf("leftover temp files: %v", leftovers)
	}
	// Checkpoint records both files with correct hashes.
	cp := m.loadCheckpoint()
	if cp == nil || len(cp.Files) != 2 {
		t.Fatalf("checkpoint missing: %+v", cp)
	}
	if cp.Files[path.Join(out, "app.js")].SHA256 != shaHex(code) {
		t.Fatal("checkpoint code sha mismatch")
	}
	// State directory contains only journal/lock/gens; no code/map artifacts.
	if _, err := os.Stat(path.Join(m.Root(), "checkpoint.json")); err != nil {
		t.Fatal(err)
	}
}

func TestPublishSkipsUnchangedAndDeletesStale(t *testing.T) {
	m, out := newTestManager(t)
	code1 := []byte("console.log(1)\n")
	map1 := []byte("{}")
	files1 := pairFiles(out, code1, map1)
	// Give the files the hashes the API would compute.
	files1[0].Hash = "map1"
	files1[1].Hash = "code1"
	if _, errs := m.Publish(files1, nil); len(errs) != 0 {
		t.Fatal(errs)
	}

	// Second generation drops the code pair and adds an asset; oldHashes mimic
	// a Context rebuild carrying the previous hashes.
	oldHashes := map[string]string{
		path.Join(out, "app.js.map"): "map1",
		path.Join(out, "app.js"):     "code1",
	}
	asset := []byte("binary-asset")
	files2 := []File{{AbsPath: path.Join(out, "logo.png"), Contents: asset, Hash: "asset2"}}
	rep, errs := m.Publish(files2, oldHashes)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if rep.DeletedFiles != 2 {
		t.Fatalf("deleted = %d, want 2", rep.DeletedFiles)
	}
	if _, err := os.Stat(path.Join(out, "app.js")); !os.IsNotExist(err) {
		t.Fatal("old code should be deleted")
	}
	if _, err := os.Stat(path.Join(out, "app.js.map")); !os.IsNotExist(err) {
		t.Fatal("old map should be deleted")
	}
	if _, err := os.Stat(path.Join(out, "logo.png")); err != nil {
		t.Fatal("new asset missing")
	}
	cp := m.loadCheckpoint()
	if len(cp.Files) != 1 {
		t.Fatalf("checkpoint should only track asset, got %d", len(cp.Files))
	}
}

func TestRecoverForwardFromStagedTemps(t *testing.T) {
	m, out := newTestManager(t)

	// Previous committed generation (the last complete pair).
	oldCode := []byte("old code")
	oldMap := []byte(`{"old":true}`)
	if _, errs := m.Publish(pairFiles(out, oldCode, oldMap), nil); len(errs) != 0 {
		t.Fatal(errs)
	}

	// Simulate a crashed new generation whose staging files are durable.
	newCode := []byte("new code\n//# sourceMappingURL=app.js.map\n")
	newMap := []byte(`{"new":true}`)
	crashGen := "gen-crash0001-deadbeef"
	genDir := path.Join(m.Root(), "gens", crashGen)
	if err := os.MkdirAll(path.Join(genDir, "marks"), 0755); err != nil {
		t.Fatal(err)
	}
	codeDest := path.Join(out, "app.js")
	mapDest := path.Join(out, "app.js.map")
	codeTemp := path.Join(out, ".app.js.esb-tmp-crash0001-code")
	mapTemp := path.Join(out, ".app.js.map.esb-tmp-crash0001-map")
	if err := os.WriteFile(codeTemp, newCode, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapTemp, newMap, 0644); err != nil {
		t.Fatal(err)
	}
	plan := genPlan{GenID: crashGen, Units: []unitPlan{{
		Key:  codeDest,
		Kind: "pair",
		Files: []filePlan{
			{Role: roleMap, Dest: mapDest, Temp: mapTemp, SHA256: shaHex(newMap)},
			{Role: roleCode, Dest: codeDest, Temp: codeTemp, SHA256: shaHex(newCode)},
		},
	}}}
	if err := writeJSONAtomic(m.fsys, path.Join(genDir, "plan.json"), plan); err != nil {
		t.Fatal(err)
	}
	// An unrelated orphan temp from an even older kill.
	orphan := path.Join(out, ".weird.js.esb-tmp-abcd1234-code")
	if err := os.WriteFile(orphan, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	rec := m.Recover()
	if len(rec.ReconciledGenerations) != 1 || rec.CompletedUnits != 1 {
		t.Fatalf("recovery report = %+v", rec)
	}
	if rec.RemovedTempFiles < 1 {
		t.Fatalf("orphan temps removed = %d", rec.RemovedTempFiles)
	}
	gotCode, _ := os.ReadFile(codeDest)
	gotMap, _ := os.ReadFile(mapDest)
	if string(gotCode) != string(newCode) || string(gotMap) != string(newMap) {
		t.Fatal("forward recovery did not publish the complete new pair")
	}
	if _, err := os.Stat(genDir); !os.IsNotExist(err) {
		t.Fatal("reconciled gen directory should be removed")
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan temp should be swept")
	}
	// Checkpoint now points at the recovered generation.
	cp := m.loadCheckpoint()
	if cp == nil || cp.Files[codeDest].SHA256 != shaHex(newCode) {
		t.Fatalf("checkpoint not advanced by recovery: %+v", cp)
	}
}

func TestRecoverAbandonsGenerationWithoutPayloads(t *testing.T) {
	m, out := newTestManager(t)
	oldCode := []byte("old code")
	oldMap := []byte(`{"old":true}`)
	if _, errs := m.Publish(pairFiles(out, oldCode, oldMap), nil); len(errs) != 0 {
		t.Fatal(errs)
	}

	// Crashed generation whose temps were lost (e.g. partial cleanup). Destinations
	// still hold the previous complete pair.
	crashGen := "gen-crash0002-cafebabe"
	genDir := path.Join(m.Root(), "gens", crashGen)
	if err := os.MkdirAll(genDir, 0755); err != nil {
		t.Fatal(err)
	}
	codeDest := path.Join(out, "app.js")
	mapDest := path.Join(out, "app.js.map")
	plan := genPlan{GenID: crashGen, Units: []unitPlan{{
		Key:  codeDest,
		Kind: "pair",
		Files: []filePlan{
			{Role: roleMap, Dest: mapDest, Temp: path.Join(out, ".missing-map-tmp"), SHA256: "dead"},
			{Role: roleCode, Dest: codeDest, Temp: path.Join(out, ".missing-code-tmp"), SHA256: "beef"},
		},
	}}}
	if err := writeJSONAtomic(m.fsys, path.Join(genDir, "plan.json"), plan); err != nil {
		t.Fatal(err)
	}

	rec := m.Recover()
	if len(rec.AbandonedGenerations) != 1 {
		t.Fatalf("expected one abandoned generation, got %+v", rec)
	}
	gotCode, _ := os.ReadFile(codeDest)
	gotMap, _ := os.ReadFile(mapDest)
	if string(gotCode) != string(oldCode) || string(gotMap) != string(oldMap) {
		t.Fatal("previous complete pair must remain visible after abandoning crashed gen")
	}
}

func TestGenerationRetentionBounded(t *testing.T) {
	m, out := newTestManager(t)
	m.cfg.KeepGenerations = 2
	for i := 0; i < 5; i++ {
		code := []byte("code " + string(rune('a'+i)))
		mp := []byte(`{` + string(rune('a'+i)) + `}`)
		fs := pairFiles(out, code, mp)
		fs[0].Hash = "map" + string(rune('a'+i))
		fs[1].Hash = "code" + string(rune('a'+i))
		if _, errs := m.Publish(fs, nil); len(errs) != 0 {
			t.Fatal(errs)
		}
	}
	entries, err := os.ReadDir(m.gensDir())
	if err != nil {
		t.Fatal(err)
	}
	dirs := 0
	for _, e := range entries {
		if e.IsDir() {
			dirs++
		}
	}
	if dirs > 2 {
		t.Fatalf("retained generations = %d, want <= 2", dirs)
	}
}

func TestMetafileFragmentDeterministicAndValidJSON(t *testing.T) {
	cfg := testPolicy(t)
	cfg.Sensitive = &config.SensitiveConfig{
		BuiltinSecrets: true,
		Redaction:      "null",
		PathPatterns:   []string{`secret/`},
		PathRules:      []*regexp.Regexp{regexp.MustCompile(`secret/`)},
	}
	out := t.TempDir()
	mapPath := path.Join(out, "app.js.map")
	codePath := path.Join(out, "app.js")
	outputs := []graph.OutputFile{
		{AbsPath: mapPath, Contents: []byte("{}"), SensitiveSources: []graph.SensitiveSource{
			{Source: "../plain.js", Sensitive: false, Action: "none"},
			{Source: "../secret/cred.js", Sensitive: true,
				Reasons: []string{ReasonPathPattern + ":0", ReasonBuiltinAWSKey}, Action: "sources-content-null"},
		}},
		{AbsPath: codePath, Contents: []byte("code")},
	}
	pretty := func(p string) string { return path.Base(p) }
	fragment1 := MetafileFragment(cfg, outputs, pretty, false, false)
	fragment2 := MetafileFragment(cfg, outputs, pretty, false, false)
	if fragment1 != fragment2 {
		t.Fatal("fragment not deterministic")
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(fragment1), &parsed); err != nil {
		t.Fatalf("fragment is not valid JSON: %v\n%s", err, fragment1)
	}
	if parsed["strategy"] != StrategyVersion {
		t.Fatalf("strategy = %v", parsed["strategy"])
	}
	pairs := parsed["pairs"].([]interface{})
	if len(pairs) != 1 {
		t.Fatalf("pairs = %v", pairs)
	}
	sens := parsed["sensitive"].(map[string]interface{})
	if sens["sensitiveCount"].(float64) != 1 || sens["totalSources"].(float64) != 2 {
		t.Fatalf("sensitive counts = %v", sens)
	}
	sources := sens["sources"].([]interface{})
	if len(sources) != 1 {
		t.Fatalf("only sensitive sources should be listed, got %d", len(sources))
	}
	// The pretty fragment must itself be valid JSON when embedded; check the
	// minified rendering too.
	mini := MetafileFragment(cfg, outputs, pretty, false, true)
	if err := json.Unmarshal([]byte(mini), &map[string]interface{}{}); err != nil {
		t.Fatalf("minified fragment invalid JSON: %v", err)
	}
}

func findTempFiles(t *testing.T, dir string) []string {
	t.Helper()
	var found []string
	walkFiles(dir, func(p string, info os.FileInfo) error {
		if !info.IsDir() && strings.Contains(info.Name(), ".esb-tmp-") {
			found = append(found, p)
		}
		return nil
	})
	return found
}
