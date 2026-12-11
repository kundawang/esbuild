package release

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/evanw/esbuild/internal/config"
	"github.com/evanw/esbuild/internal/fs"
)

// StrategyVersion identifies the publication protocol. It is reported in the
// release result and in the additive metafile section so that tooling can tell
// which lifecycle semantics produced a directory.
const StrategyVersion = "atomic-pair-checkpoint-v1"

const (
	roleCode  = "code"
	roleMap   = "map"
	roleAsset = "asset"
	roleOther = "other"
)

// File is one output file produced by the build. Contents is already fully
// materialized by the linker; the manager never copies or retains it beyond
// the duration of Publish.
type File struct {
	AbsPath    string
	Contents   []byte
	Hash       string // esbuild's content hash (base64 xxhash), used for incremental skips
	Executable bool
}

// PairReport describes the publication state of one code/map pair.
type PairReport struct {
	CodePath string `json:"codePath"`
	MapPath  string `json:"mapPath"`
	State    string `json:"state"` // "committed"
	CodeHash string `json:"codeHash,omitempty"`
	MapHash  string `json:"mapHash,omitempty"`
}

// FileReport describes one published or skipped output file.
type FileReport struct {
	Path    string `json:"path"`
	Role    string `json:"role"`
	Hash    string `json:"hash,omitempty"`
	Skipped bool   `json:"skipped"`
	Bytes   int    `json:"bytes"`
}

// RecoveryReport summarizes journal reconciliation performed before a publish
// (or by the standalone recovery entry point).
type RecoveryReport struct {
	CheckpointLoaded      bool     `json:"checkpointLoaded"`
	ReconciledGenerations []string `json:"reconciledGenerations"`
	CompletedUnits        int      `json:"completedUnits"`
	AbandonedGenerations  []string `json:"abandonedGenerations"`
	RemovedTempFiles      int      `json:"removedTempFiles"`
}

// Report is the result of a bounded release publication.
type Report struct {
	Strategy       string          `json:"strategy"`
	StateDir       string          `json:"stateDir"`
	Generation     string          `json:"generation"`
	PublishedFiles int             `json:"publishedFiles"`
	SkippedFiles   int             `json:"skippedFiles"`
	DeletedFiles   int             `json:"deletedFiles"`
	BytesPublished int64           `json:"bytesPublished"`
	DurationMillis int64           `json:"durationMillis"`
	Canceled       bool            `json:"canceled"`
	Pairs          []PairReport    `json:"pairs"`
	Files          []FileReport    `json:"files"`
	Recovery       *RecoveryReport `json:"recovery,omitempty"`
}

// Manager owns the checkpoint state directory and serializes publication.
// Path operations go through the injected fs.FS so the package follows
// esbuild's platform-abstraction rule (no direct path/filepath import).
type Manager struct {
	fsys fs.FS
	cfg  *config.ReleaseConfig
	root string

	// Cancel, if non-nil, is polled between commit units so a cancellation that
	// races the write phase stops scheduling new work.
	Cancel func() bool

	// outputRoots are directories that may contain our temp files, used by the
	// orphan-temp sweep.
	outputRoots []string
}

// NewManager resolves the state directory and validates the policy. absWorkingDir
// makes a relative StateDir absolute; absOutputDir/absOutputFile provide the
// default state location next to the outputs.
func NewManager(fsys fs.FS, cfg *config.ReleaseConfig, absWorkingDir, absOutputDir, absOutputFile string) (*Manager, error) {
	if fsys == nil {
		return nil, fmt.Errorf("release file system is nil")
	}
	if cfg == nil {
		return nil, fmt.Errorf("release policy is nil")
	}
	root := strings.TrimSpace(cfg.StateDir)
	if root == "" {
		switch {
		case absOutputDir != "":
			root = fsys.Join(absOutputDir, ".esbuild-release")
		case absOutputFile != "":
			root = fsys.Join(fsys.Dir(absOutputFile), ".esbuild-release")
		default:
			return nil, fmt.Errorf("release requires an output directory or output file")
		}
	}
	if !fsys.IsAbs(root) {
		if abs, ok := fsys.Abs(root); ok {
			root = abs
		} else if absWorkingDir != "" {
			root = fsys.Join(absWorkingDir, root)
		} else {
			return nil, fmt.Errorf("release state directory %q must be absolute", root)
		}
	}

	if cfg.KeepGenerations < 1 {
		cfg.KeepGenerations = 1
	}
	if cfg.Sensitive != nil && cfg.Sensitive.Redaction == "" {
		cfg.Sensitive.Redaction = "null"
	}

	m := &Manager{fsys: fsys, cfg: cfg, root: root}
	if absOutputDir != "" {
		m.outputRoots = append(m.outputRoots, absOutputDir)
	}
	if absOutputFile != "" {
		m.outputRoots = append(m.outputRoots, fsys.Dir(absOutputFile))
	}
	return m, nil
}

// Root returns the absolute checkpoint state directory.
func (m *Manager) Root() string { return m.root }

////////////////////////////////////////////////////////////////////////////////
// On-disk journal formats

type checkpointFile struct {
	SHA256 string `json:"sha256"`
	Hash   string `json:"hash,omitempty"`
	Role   string `json:"role"`
	Unit   string `json:"unit"`
}

type checkpoint struct {
	Version   int                       `json:"version"`
	GenID     string                    `json:"genId"`
	UpdatedAt string                    `json:"updatedAt"`
	Files     map[string]checkpointFile `json:"files"`
}

type filePlan struct {
	Role   string `json:"role"`
	Dest   string `json:"dest"`
	Temp   string `json:"temp"`
	SHA256 string `json:"sha256"`
	Hash   string `json:"hash,omitempty"`
	Mode   uint32 `json:"mode"`
}

type unitPlan struct {
	Key   string     `json:"key"`
	Kind  string     `json:"kind"` // "pair" or "file"
	Files []filePlan `json:"files"`
}

type genPlan struct {
	GenID     string     `json:"genId"`
	CreatedAt string     `json:"createdAt"`
	Units     []unitPlan `json:"units"`
}

func (m *Manager) gensDir() string        { return m.fsys.Join(m.root, "gens") }
func (m *Manager) checkpointPath() string { return m.fsys.Join(m.root, "checkpoint.json") }
func (m *Manager) lockPath() string       { return m.fsys.Join(m.root, "lock") }
func (m *Manager) genDir(genID string) string {
	return m.fsys.Join(m.gensDir(), genID)
}

func newGenID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("gen-%d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sha256File(p string) (string, bool) {
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func writeJSONAtomic(fsys fs.FS, p string, value interface{}) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := fsys.Dir(p)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp := fsys.Join(dir, fmt.Sprintf(".%s.tmp-%d", fsys.Base(p), time.Now().UnixNano()))
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func readJSON(p string, value interface{}) bool {
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, value) == nil
}

// walkFiles is a filepath.Walk replacement that does not import
// path/filepath: it visits files (and does not follow directory symlinks).
func walkFiles(root string, visit func(p string, info os.FileInfo) error) {
	if root == "" {
		return
	}
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			p := dir + string(os.PathSeparator) + e.Name()
			info, err := e.Info()
			if err != nil {
				continue
			}
			if e.IsDir() {
				walk(p)
				continue
			}
			_ = visit(p, info)
		}
	}
	walk(root)
}

////////////////////////////////////////////////////////////////////////////////
// Recovery

// Recover reconciles any generation left incomplete by a cancellation, plugin
// failure or process restart. It acquires the state lock. The returned report
// is never nil.
func (m *Manager) Recover() *RecoveryReport {
	if err := os.MkdirAll(m.root, 0755); err != nil {
		return &RecoveryReport{ReconciledGenerations: []string{}, AbandonedGenerations: []string{}}
	}
	lock, err := acquireLock(m.lockPath())
	if err == nil {
		defer lock.release()
	}
	return m.recoverImpl()
}

// recoverImpl performs reconciliation without locking. Publish holds the lock
// for its whole run and calls this directly to avoid taking the flock twice.
func (m *Manager) recoverImpl() *RecoveryReport {
	info := &RecoveryReport{
		ReconciledGenerations: []string{},
		AbandonedGenerations:  []string{},
	}
	if cp := m.loadCheckpoint(); cp != nil {
		info.CheckpointLoaded = true
	}

	entries, err := os.ReadDir(m.gensDir())
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "gen-") {
				continue
			}
			genDir := m.genDir(entry.Name())
			if _, err := os.Stat(m.fsys.Join(genDir, "complete")); err == nil {
				// A fully committed retained generation; retention prunes it.
				continue
			}
			plan := &genPlan{}
			if !readJSON(m.fsys.Join(genDir, "plan.json"), plan) {
				_ = os.RemoveAll(genDir)
				continue
			}
			info.ReconciledGenerations = append(info.ReconciledGenerations, plan.GenID)

			allComplete := true
			for ui := range plan.Units {
				u := &plan.Units[ui]
				unitComplete := true
				for _, f := range u.Files {
					if m.destMatches(f.Dest, f.SHA256) {
						continue
					}
					if m.tempMatchesAndRename(f) {
						continue
					}
					unitComplete = false
					allComplete = false
				}
				if unitComplete {
					info.CompletedUnits++
					m.writeUnitMark(genDir, ui, u)
				}
			}

			if allComplete {
				// The generation's outputs are all in place even though the
				// checkpoint pointer was never updated.
				m.checkpointFromPlan(plan)
				_ = os.WriteFile(m.fsys.Join(genDir, "complete"), []byte("committed\n"), 0644)
			} else {
				info.AbandonedGenerations = append(info.AbandonedGenerations, plan.GenID)
				for _, u := range plan.Units {
					for _, f := range u.Files {
						_ = os.Remove(f.Temp)
					}
				}
			}
			_ = os.RemoveAll(genDir)
		}
	}

	info.RemovedTempFiles = m.sweepOrphanTemps()
	return info
}

func (m *Manager) loadCheckpoint() *checkpoint {
	cp := &checkpoint{}
	if !readJSON(m.checkpointPath(), cp) {
		return nil
	}
	if cp.Files == nil {
		cp.Files = map[string]checkpointFile{}
	}
	return cp
}

func (m *Manager) destMatches(dest, wantSHA string) bool {
	got, ok := sha256File(dest)
	return ok && got == wantSHA
}

func (m *Manager) tempMatchesAndRename(f filePlan) bool {
	got, ok := sha256File(f.Temp)
	if !ok || got != f.SHA256 {
		return false
	}
	if err := os.MkdirAll(m.fsys.Dir(f.Dest), 0755); err != nil {
		return false
	}
	return os.Rename(f.Temp, f.Dest) == nil
}

func (m *Manager) writeUnitMark(genDir string, index int, u *unitPlan) {
	mark := map[string]interface{}{
		"key":   u.Key,
		"kind":  u.Kind,
		"files": u.Files,
	}
	_ = writeJSONAtomic(m.fsys, m.fsys.Join(genDir, "marks", fmt.Sprintf("u%06d.json", index)), mark)
}

func (m *Manager) checkpointFromPlan(plan *genPlan) {
	cp := &checkpoint{
		Version:   1,
		GenID:     plan.GenID,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Files:     map[string]checkpointFile{},
	}
	for _, u := range plan.Units {
		for _, f := range u.Files {
			cp.Files[f.Dest] = checkpointFile{SHA256: f.SHA256, Hash: f.Hash, Role: f.Role, Unit: u.Key}
		}
	}
	_ = writeJSONAtomic(m.fsys, m.checkpointPath(), cp)
}

// sweepOrphanTemps removes our staging temp files left in output directories
// by a killed process. The state lock ensures no live generation is staging.
func (m *Manager) sweepOrphanTemps() int {
	removed := 0
	for _, root := range m.outputRoots {
		if root == "" {
			continue
		}
		walkFiles(root, func(p string, info os.FileInfo) error {
			if strings.Contains(info.Name(), ".esb-tmp-") {
				if os.Remove(p) == nil {
					removed++
				}
			}
			return nil
		})
	}
	return removed
}

////////////////////////////////////////////////////////////////////////////////
// Publication

type groupedUnit struct {
	key   string
	kind  string
	files []*File // publish order: map first, then code; singletons one file
	roles []string
}

type stagedFile struct {
	file *File
	role string
	plan filePlan
	skip bool
}

// Publish stages and atomically commits all output files as complete units
// (code/map pairs when a .map sibling exists). oldHashes carries the previous
// build's content hashes for unchanged-file skipping and stale-file deletion.
func (m *Manager) Publish(files []File, oldHashes map[string]string) (*Report, []error) {
	start := time.Now()
	report := &Report{
		Strategy: StrategyVersion,
		StateDir: m.root,
		Pairs:    []PairReport{},
		Files:    []FileReport{},
	}

	if err := os.MkdirAll(m.root, 0755); err != nil {
		return report, []error{fmt.Errorf("Failed to create release directory: %s", err.Error())}
	}
	lock, err := acquireLock(m.lockPath())
	if err != nil {
		return report, []error{fmt.Errorf("Failed to lock release directory: %s", err.Error())}
	}
	defer lock.release()

	// Reconcile any interrupted generation from an earlier process/build first.
	// Resume defaults to true through the API conversion.
	if m.cfg.Resume {
		report.Recovery = m.recoverImpl()
	} else {
		report.Recovery = &RecoveryReport{ReconciledGenerations: []string{}, AbandonedGenerations: []string{}}
	}

	cp := m.loadCheckpoint()
	previous := map[string]checkpointFile{}
	if cp != nil {
		previous = cp.Files
	}

	genID := newGenID()
	report.Generation = genID
	genDir := m.genDir(genID)
	if err := os.MkdirAll(m.fsys.Join(genDir, "marks"), 0755); err != nil {
		return report, []error{fmt.Errorf("Failed to create release generation directory: %s", err.Error())}
	}

	units := groupUnits(files)

	// Build the immutable plan and per-file staging descriptors.
	plan := &genPlan{GenID: genID, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	genShort := genID[len("gen-") : len("gen-")+8]

	var staged []*stagedFile
	for ui := range units {
		u := &units[ui]
		up := unitPlan{Key: u.key, Kind: u.kind}
		for fi, f := range u.files {
			role := u.roles[fi]
			mode := os.FileMode(0666)
			if f.Executable {
				mode = 0777
			}
			// Preserve the historical unchanged-file fast path: same hash as the
			// previous build and identical bytes on disk means no write at all.
			skip := false
			if oldHashes != nil && oldHashes[f.AbsPath] == f.Hash {
				if onDisk, err := os.ReadFile(f.AbsPath); err == nil && string(onDisk) == string(f.Contents) {
					skip = true
				}
			}
			fp := filePlan{
				Role:   role,
				Dest:   f.AbsPath,
				SHA256: sha256Bytes(f.Contents),
				Hash:   f.Hash,
				Mode:   uint32(mode),
			}
			if !skip {
				base := m.fsys.Base(f.AbsPath)
				fp.Temp = m.fsys.Join(m.fsys.Dir(f.AbsPath),
					fmt.Sprintf(".%s.esb-tmp-%s-%s", base, genShort, role))
			}
			up.Files = append(up.Files, fp)
			staged = append(staged, &stagedFile{file: f, role: role, plan: fp, skip: skip})
		}
		plan.Units = append(plan.Units, up)
	}
	if err := writeJSONAtomic(m.fsys, m.fsys.Join(genDir, "plan.json"), plan); err != nil {
		return report, []error{fmt.Errorf("Failed to write release checkpoint plan: %s", err.Error())}
	}

	// Stage all files in parallel with bounded concurrency, mirroring the
	// previous parallel write behavior while capping open file descriptors.
	sem := make(chan struct{}, releaseWorkers())
	var stageWG sync.WaitGroup
	var mu sync.Mutex
	var writeErrs []error
	for _, st := range staged {
		if st.skip {
			continue
		}
		stageWG.Add(1)
		go func(st *stagedFile) {
			defer stageWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fs.BeforeFileOpen()
			defer fs.AfterFileClose()
			if err := stageFileAtomic(m.fsys, st.plan.Temp, st.file.Contents, os.FileMode(st.plan.Mode)); err != nil {
				mu.Lock()
				writeErrs = append(writeErrs, fmt.Errorf("Failed to write to output file: %s", err.Error()))
				mu.Unlock()
			}
		}(st)
	}
	stageWG.Wait()
	if len(writeErrs) > 0 {
		// Keep the generation directory for recovery; no checkpoint is published.
		report.DurationMillis = time.Since(start).Milliseconds()
		return report, writeErrs
	}

	// Commit units: within a pair the map is renamed before the code so that
	// once the code path (which carries the sourceMappingURL comment) appears,
	// its map is already at the final path. Each unit gets a commit marker.
	sem = make(chan struct{}, releaseWorkers())
	var commitWG sync.WaitGroup
	for ui := range units {
		u := &units[ui]
		uiCopy := ui
		commitWG.Add(1)
		go func() {
			defer commitWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if m.Cancel != nil && m.Cancel() {
				mu.Lock()
				report.Canceled = true
				mu.Unlock()
				return
			}
			if errs := m.commitUnit(genDir, uiCopy, u, plan.Units[uiCopy]); len(errs) > 0 {
				mu.Lock()
				writeErrs = append(writeErrs, errs...)
				mu.Unlock()
			}
		}()
	}
	commitWG.Wait()
	if len(writeErrs) > 0 {
		report.DurationMillis = time.Since(start).Milliseconds()
		return report, writeErrs
	}
	if report.Canceled {
		// A cancellation raced the commit phase. Leave the generation plan and
		// staging files on disk so recovery can finish or discard them; do not
		// advance the checkpoint over units that were not committed.
		report.DurationMillis = time.Since(start).Milliseconds()
		return report, []error{fmt.Errorf("The build was canceled")}
	}

	// Build the new checkpoint from the plan (all current outputs).
	cpNew := &checkpoint{Version: 1, GenID: genID, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano), Files: map[string]checkpointFile{}}
	for _, u := range plan.Units {
		for _, f := range u.Files {
			cpNew.Files[f.Dest] = checkpointFile{SHA256: f.SHA256, Hash: f.Hash, Role: f.Role, Unit: u.Key}
		}
	}

	// Delete outputs from the previous checkpoint / previous rebuild hashes
	// that are no longer produced. This lets a restarted process clean up
	// stale pairs even though it never saw the prior in-memory hash map.
	newPaths := make(map[string]bool, len(cpNew.Files))
	for p := range cpNew.Files {
		newPaths[p] = true
	}
	deleted := 0
	seenDelete := map[string]bool{}
	deletePath := func(p string) {
		if p == "" || newPaths[p] || seenDelete[p] {
			return
		}
		seenDelete[p] = true
		fs.BeforeFileOpen()
		defer fs.AfterFileClose()
		if err := os.Remove(p); err == nil || os.IsNotExist(err) {
			deleted++
		}
	}
	for p := range previous {
		deletePath(p)
	}
	for p := range oldHashes {
		deletePath(p)
	}
	report.DeletedFiles = deleted

	if err := writeJSONAtomic(m.fsys, m.checkpointPath(), cpNew); err != nil {
		return report, []error{fmt.Errorf("Failed to write release checkpoint: %s", err.Error())}
	}
	_ = os.WriteFile(m.fsys.Join(genDir, "complete"), []byte("committed\n"), 0644)

	// Populate the deterministic report.
	for ui := range units {
		u := &units[ui]
		up := plan.Units[ui]
		if u.kind == "pair" && len(u.files) == 2 {
			pr := PairReport{State: "committed"}
			for fi, f := range u.files {
				fr := FileReport{Path: f.AbsPath, Role: u.roles[fi], Hash: f.Hash, Bytes: len(f.Contents)}
				if up.Files[fi].Temp == "" {
					fr.Skipped = true
					report.SkippedFiles++
				} else {
					report.PublishedFiles++
					report.BytesPublished += int64(len(f.Contents))
				}
				report.Files = append(report.Files, fr)
				if u.roles[fi] == roleCode {
					pr.CodePath = f.AbsPath
					pr.CodeHash = f.Hash
				} else {
					pr.MapPath = f.AbsPath
					pr.MapHash = f.Hash
				}
			}
			report.Pairs = append(report.Pairs, pr)
		} else {
			for fi, f := range u.files {
				fr := FileReport{Path: f.AbsPath, Role: u.roles[fi], Hash: f.Hash, Bytes: len(f.Contents)}
				if up.Files[fi].Temp == "" {
					fr.Skipped = true
					report.SkippedFiles++
				} else {
					report.PublishedFiles++
					report.BytesPublished += int64(len(f.Contents))
				}
				report.Files = append(report.Files, fr)
			}
		}
	}

	m.pruneGenerations(genID)
	report.DurationMillis = time.Since(start).Milliseconds()
	return report, nil
}

func (m *Manager) commitUnit(genDir string, unitIndex int, u *groupedUnit, up unitPlan) []error {
	var errs []error
	for fi, f := range u.files {
		fp := up.Files[fi]
		if fp.Temp == "" {
			// Unchanged file: make sure the destination still has the right bytes.
			if !m.destMatches(f.AbsPath, fp.SHA256) {
				tmp := m.fsys.Join(m.fsys.Dir(f.AbsPath),
					fmt.Sprintf(".%s.esb-tmp-repair-%d-%s", m.fsys.Base(f.AbsPath), time.Now().UnixNano(), u.roles[fi]))
				fs.BeforeFileOpen()
				err := stageFileAtomic(m.fsys, tmp, f.Contents, os.FileMode(fp.Mode))
				fs.AfterFileClose()
				if err != nil {
					errs = append(errs, fmt.Errorf("Failed to write to output file: %s", err.Error()))
					continue
				}
				if err := os.Rename(tmp, f.AbsPath); err != nil {
					errs = append(errs, fmt.Errorf("Failed to write to output file: %s", err.Error()))
				}
			}
			continue
		}
		fs.BeforeFileOpen()
		err := os.Rename(fp.Temp, f.AbsPath)
		fs.AfterFileClose()
		if err != nil {
			errs = append(errs, fmt.Errorf("Failed to write to output file: %s", err.Error()))
		}
	}
	if len(errs) == 0 {
		m.writeUnitMark(genDir, unitIndex, &unitPlan{Key: u.key, Kind: u.kind, Files: up.Files})
	}
	return errs
}

func stageFileAtomic(fsys fs.FS, tempPath string, contents []byte, mode os.FileMode) error {
	if err := os.MkdirAll(fsys.Dir(tempPath), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(contents); err != nil {
		_ = f.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

// groupUnits pairs each external map with the code file at the same path minus
// the ".map" suffix. Everything else is a singleton unit. Units are returned in
// a stable order (sorted by key) so plans and reports are deterministic.
func groupUnits(files []File) []groupedUnit {
	byPath := make(map[string]*File, len(files))
	for i := range files {
		byPath[files[i].AbsPath] = &files[i]
	}
	used := make(map[string]bool)
	var units []groupedUnit

	// Pair maps with their sibling code.
	mapPaths := make([]string, 0)
	for _, f := range files {
		if strings.HasSuffix(f.AbsPath, ".map") {
			mapPaths = append(mapPaths, f.AbsPath)
		}
	}
	sort.Strings(mapPaths)
	for _, mapPath := range mapPaths {
		codePath := strings.TrimSuffix(mapPath, ".map")
		mapFile := byPath[mapPath]
		code, ok := byPath[codePath]
		if !ok {
			// Map without a matching code output (unusual): publish alone.
			units = append(units, groupedUnit{
				key:   mapPath,
				kind:  "file",
				files: []*File{mapFile},
				roles: []string{roleMap},
			})
			used[mapPath] = true
			continue
		}
		units = append(units, groupedUnit{
			key:  codePath,
			kind: "pair",
			// Map first so the comment-bearing code is the last rename.
			files: []*File{mapFile, code},
			roles: []string{roleMap, roleCode},
		})
		used[mapPath] = true
		used[codePath] = true
	}

	// Remaining files are singletons.
	rest := make([]string, 0)
	for _, f := range files {
		if !used[f.AbsPath] {
			rest = append(rest, f.AbsPath)
		}
	}
	sort.Strings(rest)
	for _, p := range rest {
		f := byPath[p]
		role := roleOther
		switch {
		case strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".cjs") || strings.HasSuffix(p, ".css"):
			role = roleCode
		case strings.HasSuffix(p, ".LEGAL.txt"):
			role = roleAsset
		}
		units = append(units, groupedUnit{
			key:   p,
			kind:  "file",
			files: []*File{f},
			roles: []string{role},
		})
	}
	return units
}

// pruneGenerations retains at most KeepGenerations generation records. Gen IDs
// sort chronologically because they embed Unix nanoseconds.
func (m *Manager) pruneGenerations(currentGen string) {
	entries, err := os.ReadDir(m.gensDir())
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "gen-") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	keep := m.cfg.KeepGenerations
	if keep < 1 {
		keep = 1
	}
	if len(names) <= keep {
		return
	}
	for _, name := range names[:len(names)-keep] {
		_ = os.RemoveAll(m.genDir(name))
	}

	// Optional byte cap: remove oldest retained records until under budget.
	if m.cfg.MaxStateBytes > 0 {
		var size int64
		walkFiles(m.root, func(p string, info os.FileInfo) error {
			size += info.Size()
			return nil
		})
		if size > m.cfg.MaxStateBytes {
			for _, name := range names {
				if size <= m.cfg.MaxStateBytes {
					break
				}
				if name == currentGen {
					continue
				}
				genDir := m.genDir(name)
				var genSize int64
				walkFiles(genDir, func(p string, info os.FileInfo) error {
					genSize += info.Size()
					return nil
				})
				_ = os.RemoveAll(genDir)
				size -= genSize
			}
		}
	}
}

func releaseWorkers() int {
	n := runtime.NumCPU()
	if n < 4 {
		return 4
	}
	if n > 16 {
		return 16
	}
	return n
}
