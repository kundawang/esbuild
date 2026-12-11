// Package release implements the bounded, recoverable publication strategy for
// production builds that emit external source maps.
//
// The historical write path writes every output file directly to its final
// destination in parallel. A process killed (or a cancellation that races with
// the write phase) can therefore leave a code file without its map, a map
// without its code, or a half-written file. The release manager instead stages
// every output, records a generation plan and per-unit commit markers in a
// small checkpoint state directory, and publishes code/map pairs through
// atomic same-directory renames. A restart reconciles the journal and either
// rolls an interrupted generation forward from its durable staging files or
// abandons it, so readers only ever observe complete pairs from a committed
// generation.
//
// The package also owns the deterministic sensitive-source classification used
// to redact "sourcesContent" entries in external maps without changing any
// mapping or line number.
package release

import (
	"regexp"
	"strings"

	"github.com/evanw/esbuild/internal/config"
	"github.com/evanw/esbuild/internal/graph"
	"github.com/evanw/esbuild/internal/helpers"
)

// Stable reason prefixes used in reports and the metafile.
const (
	ReasonPathPattern    = "path:pattern"
	ReasonContentPattern = "content:pattern"
	ReasonBuiltinAWSKey  = "content:builtin:aws-access-key"
	ReasonBuiltinGitHub  = "content:builtin:github-token"
	ReasonBuiltinSlack   = "content:builtin:slack-token"
	ReasonBuiltinStripe  = "content:builtin:stripe-live-key"
	ReasonBuiltinGoogle  = "content:builtin:google-api-key"
	ReasonBuiltinSecret  = "content:builtin:secret-assignment"
)

// builtinPatterns are high-confidence secret shapes. They are deliberately
// specific so ordinary identifiers and test fixtures that merely mention
// "secret" are not flagged unless they contain a real-looking credential.
var builtinPatterns = []struct {
	reason string
	re     *regexp.Regexp
}{
	{ReasonBuiltinAWSKey, regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b`)},
	{ReasonBuiltinGitHub, regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`)},
	{ReasonBuiltinSlack, regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{ReasonBuiltinStripe, regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{16,}\b`)},
	{ReasonBuiltinGoogle, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	// A conservative assignment shape: a secret-ish keyword followed by a
	// quoted string of at least eight characters.
	{ReasonBuiltinSecret, regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\s*[:=]\s*["'` + "`" + `][^"'` + "`" + `\n]{8,}["'` + "`" + `]`)},
}

// Decision is the classification result for one source-map "sources" entry.
type Decision struct {
	Source    string
	Sensitive bool
	Reasons   []string
	Action    string
}

// Classify applies the policy to one source. sourceURL is the exact string in
// the map's "sources" array; contents is the original source text (or the best
// available representation for nested input maps). The result is deterministic
// for a given policy and inputs.
func Classify(policy *config.SensitiveConfig, sourceURL string, contents string) Decision {
	d := Decision{Source: sourceURL, Action: "none"}
	if policy == nil {
		return d
	}

	seen := make(map[string]bool)
	addReason := func(reason string) {
		if !seen[reason] {
			seen[reason] = true
			d.Reasons = append(d.Reasons, reason)
		}
	}

	for i, re := range policy.PathRules {
		if re != nil && re.MatchString(sourceURL) {
			addReason(ReasonPathPattern + ":" + itoa(i))
		}
	}
	for i, re := range policy.ContentRules {
		if re != nil && re.MatchString(contents) {
			addReason(ReasonContentPattern + ":" + itoa(i))
		}
	}
	if policy.BuiltinSecrets {
		for _, bp := range builtinPatterns {
			if bp.re.MatchString(contents) {
				addReason(bp.reason)
			}
		}
	}

	if len(d.Reasons) > 0 {
		d.Sensitive = true
		d.Action = policy.RedactionAction()
	}
	return d
}

// ToGraphReport converts a decision into the graph-level report attached to a
// map output file.
func (d Decision) ToGraphReport() graph.SensitiveSource {
	return graph.SensitiveSource{
		Source:    d.Source,
		Sensitive: d.Sensitive,
		Reasons:   append([]string(nil), d.Reasons...),
		Action:    d.Action,
	}
}

// RedactedQuotedContents returns the JSON literal that should replace a
// sensitive source's quoted "sourcesContent" entry. When marker redaction is
// configured the marker is JSON-quoted using the same ASCII-only flag as the
// rest of the map; otherwise the spec-compliant null literal is used.
func RedactedQuotedContents(policy *config.SensitiveConfig, asciiOnly bool) []byte {
	if policy != nil && policy.Redaction == "marker" {
		marker := policy.Marker
		if marker == "" {
			marker = "[REDACTED]"
		}
		return helpers.QuoteForJSON(marker, asciiOnly)
	}
	return []byte("null")
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	negative := i < 0
	if negative {
		i = -i
	}
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if negative {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

// MatchAnyPath is a small helper used by tests and the CLI recovery path.
func MatchAnyPath(rules []*regexp.Regexp, s string) bool {
	for _, re := range rules {
		if re != nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

// NormalizeRedaction validates the configured redaction mode and returns the
// canonical value.
func NormalizeRedaction(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "null":
		return "null", true
	case "marker", "string":
		return "marker", true
	default:
		return "", false
	}
}
