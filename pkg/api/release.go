package api

import (
	"os"
	"regexp"

	"github.com/evanw/esbuild/internal/config"
	"github.com/evanw/esbuild/internal/fs"
	"github.com/evanw/esbuild/internal/graph"
	"github.com/evanw/esbuild/internal/logger"
	"github.com/evanw/esbuild/internal/release"
)

// absWorkingDirOrCwd resolves a possibly-empty working directory (the CLI
// leaves AbsWorkingDir empty and relies on the process cwd).
func absWorkingDirOrCwd(dir string) string {
	if dir != "" {
		return dir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return dir
}

// publishReleaseOutputs runs the bounded release manager for one rebuild and
// reports any publication failures through the build log so they surface as
// ordinary build errors (and trigger the same OnEnd/JS failure behavior).
func publishReleaseOutputs(
	args rebuildArgs,
	results []graph.OutputFile,
	newHashes map[string]string,
	oldHashes map[string]string,
	log logger.Log,
	realFS fs.FS,
) *ReleaseReport {
	cfg := args.options.Release
	mgr, err := release.NewManager(realFS, cfg, absWorkingDirOrCwd(args.absWorkingDir), args.options.AbsOutputDir, args.options.AbsOutputFile)
	if err != nil {
		log.AddError(nil, logger.Range{}, err.Error())
		return nil
	}
	if args.options.CancelFlag != nil {
		mgr.Cancel = args.options.CancelFlag.DidCancel
	}

	files := make([]release.File, 0, len(results))
	for _, rf := range results {
		files = append(files, release.File{
			AbsPath:    rf.AbsPath,
			Contents:   rf.Contents,
			Hash:       newHashes[rf.AbsPath],
			Executable: rf.IsExecutable,
		})
	}

	rep, errs := mgr.Publish(files, oldHashes)
	for _, err := range errs {
		log.AddError(nil, logger.Range{}, err.Error())
	}
	return releaseReportToPublic(rep)
}

// validateReleaseOptions converts the public ReleaseOptions into the internal
// configuration, compiling user regular expressions and reporting invalid
// patterns as build errors (the same way invalid mangle props are handled).
// A non-nil ReleaseOptions always enables the strategy: passing the option
// object is the opt-in.
func validateReleaseOptions(log logger.Log, in *ReleaseOptions) *config.ReleaseConfig {
	if in == nil {
		return nil
	}

	out := &config.ReleaseConfig{
		Enabled:         true,
		StateDir:        in.Dir,
		Resume:          true,
		KeepGenerations: in.KeepGenerations,
		MaxStateBytes:   in.MaxStateBytes,
	}
	if in.Resume != nil {
		out.Resume = *in.Resume
	}

	if in.Sensitive != nil {
		sp := &config.SensitiveConfig{
			PathPatterns:    append([]string{}, in.Sensitive.PathPatterns...),
			ContentPatterns: append([]string{}, in.Sensitive.ContentPatterns...),
			BuiltinSecrets:  in.Sensitive.BuiltinSecrets,
			Redaction:       in.Sensitive.Redaction,
			Marker:          in.Sensitive.Marker,
		}
		for _, pattern := range sp.PathPatterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				log.AddError(nil, logger.Range{},
					"Invalid regular expression in release.sensitive.pathPatterns: "+err.Error())
			} else {
				sp.PathRules = append(sp.PathRules, re)
			}
		}
		for _, pattern := range sp.ContentPatterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				log.AddError(nil, logger.Range{},
					"Invalid regular expression in release.sensitive.contentPatterns: "+err.Error())
			} else {
				sp.ContentRules = append(sp.ContentRules, re)
			}
		}
		canonical, ok := release.NormalizeRedaction(sp.Redaction)
		if !ok {
			log.AddError(nil, logger.Range{},
				"Invalid release.sensitive.redaction value \""+sp.Redaction+
					`": valid values are "null" and "marker"`)
			sp.Redaction = "null"
		} else {
			sp.Redaction = canonical
		}
		out.Sensitive = sp
	}

	return out
}

// releaseReportToPublic converts the internal publication report into the
// public API DTO.
func releaseReportToPublic(r *release.Report) *ReleaseReport {
	if r == nil {
		return nil
	}
	out := &ReleaseReport{
		Strategy:       r.Strategy,
		StateDir:       r.StateDir,
		Generation:     r.Generation,
		PublishedFiles: r.PublishedFiles,
		SkippedFiles:   r.SkippedFiles,
		DeletedFiles:   r.DeletedFiles,
		BytesPublished: r.BytesPublished,
		DurationMillis: r.DurationMillis,
		Canceled:       r.Canceled,
		Pairs:          make([]ReleasePairReport, 0, len(r.Pairs)),
		Files:          make([]ReleaseFileReport, 0, len(r.Files)),
	}
	for _, p := range r.Pairs {
		out.Pairs = append(out.Pairs, ReleasePairReport{
			CodePath: p.CodePath,
			MapPath:  p.MapPath,
			State:    p.State,
			CodeHash: p.CodeHash,
			MapHash:  p.MapHash,
		})
	}
	for _, f := range r.Files {
		out.Files = append(out.Files, ReleaseFileReport{
			Path:    f.Path,
			Role:    f.Role,
			Hash:    f.Hash,
			Skipped: f.Skipped,
			Bytes:   f.Bytes,
		})
	}
	if r.Recovery != nil {
		out.Recovery = &ReleaseRecoveryReport{
			CheckpointLoaded:      r.Recovery.CheckpointLoaded,
			ReconciledGenerations: append([]string{}, r.Recovery.ReconciledGenerations...),
			CompletedUnits:        r.Recovery.CompletedUnits,
			AbandonedGenerations:  append([]string{}, r.Recovery.AbandonedGenerations...),
			RemovedTempFiles:      r.Recovery.RemovedTempFiles,
		}
	}
	return out
}

// RecoverRelease reconciles an interrupted release publication without running
// a build. It is the explicit restart entry point: after a killed or failed
// build, call it with the same release/outdir options to finish or discard the
// interrupted generation and sweep staging files. It returns the recovery
// report; option validation errors are returned as Messages.
func RecoverRelease(options BuildOptions) (*ReleaseReport, []Message) {
	ctx, errors := contextImpl(options)
	if ctx == nil {
		return nil, errors
	}
	args := ctx.args
	cfg := args.options.Release
	if cfg == nil {
		return &ReleaseReport{Strategy: release.StrategyVersion}, nil
	}
	mgr, err := release.NewManager(ctx.realFS, cfg, absWorkingDirOrCwd(args.absWorkingDir), args.options.AbsOutputDir, args.options.AbsOutputFile)
	if err != nil {
		log := logger.NewStderrLog(args.logOptions)
		log.AddError(nil, logger.Range{}, err.Error())
		msgs := log.Done()
		return nil, convertMessagesToPublic(logger.Error, msgs, args.logOptions.PathStyle)
	}
	rec := mgr.Recover()
	return releaseReportToPublic(&release.Report{
		Strategy: release.StrategyVersion,
		StateDir: mgr.Root(),
		Recovery: rec,
	}), nil
}
