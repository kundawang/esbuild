package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/evanw/esbuild/pkg/api"
)

// releaseRecoverFlag is the standalone CLI action that reconciles an
// interrupted atomic publication (cancellation, plugin failure or process
// restart) and exits without running a build.
const releaseRecoverFlag = "--release-recover"

func releaseRecoverRequested(args []string) bool {
	for _, arg := range args {
		if arg == releaseRecoverFlag {
			return true
		}
		if strings.HasPrefix(arg, releaseRecoverFlag+"=") {
			value := arg[len(releaseRecoverFlag)+1:]
			if value == "true" || value == "1" {
				return true
			}
		}
	}
	return false
}

// runReleaseRecover parses the same release/output flags as a build and calls
// the API recovery entry point. It prints the recovery report as JSON.
func runReleaseRecover(osArgs []string) int {
	filtered := make([]string, 0, len(osArgs))
	for _, arg := range osArgs {
		if arg == releaseRecoverFlag || strings.HasPrefix(arg, releaseRecoverFlag+"=") {
			continue
		}
		filtered = append(filtered, arg)
	}

	options := newBuildOptions()
	options.LogLevel = api.LogLevelSilent
	options.Write = true
	if _, err := parseOptionsImpl(filtered, &options, nil, kindInternal); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err.Text)
		if err.Note != "" {
			fmt.Fprintln(os.Stderr, "note:", err.Note)
		}
		return 1
	}
	if options.AbsWorkingDir == "" {
		if cwd, err := os.Getwd(); err == nil {
			options.AbsWorkingDir = cwd
		}
	}
	// Recovery only needs the release policy and output locations; do not
	// require entry points or plugins.
	report, messages := api.RecoverRelease(options)
	if len(messages) > 0 {
		for _, msg := range messages {
			fmt.Fprintln(os.Stderr, "error:", msg.Text)
		}
		return 1
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err.Error())
		return 1
	}
	os.Stdout.Write(data)
	os.Stdout.WriteString("\n")
	return 0
}
