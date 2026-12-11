package release

import (
	"sort"
	"strings"

	"github.com/evanw/esbuild/internal/config"
	"github.com/evanw/esbuild/internal/graph"
	"github.com/evanw/esbuild/internal/helpers"
)

// MetafilePair is one code/map pair recorded in the metafile release section.
type MetafilePair struct {
	Code string
	Map  string
}

// MetafileSensitiveEntry is one sensitive source decision surfaced in the
// metafile. Only sources classified as sensitive are listed; aggregate counts
// cover the rest.
type MetafileSensitiveEntry struct {
	Output  string
	Source  string
	Reasons []string
	Action  string
}

// MetafileFragment renders the additive top-level "release" object for the
// metafile. It only contains deterministic data: the publication strategy, the
// planned code/map pairs and the sensitive-source decisions. It never
// contains timestamps or generation ids, so a cold build and a recovered build
// produce the same fragment.
//
// prettyPath converts an absolute output path to the same pretty/relative form
// used by the existing metafile "outputs" keys. When minify is false the
// fragment is indented as a root-level object (its keys at four spaces and its
// closing brace at two spaces) to match esbuild's metafile layout.
func MetafileFragment(
	cfg *config.ReleaseConfig,
	outputFiles []graph.OutputFile,
	prettyPath func(absPath string) string,
	asciiOnly bool,
	minify bool,
) string {
	if cfg == nil || !cfg.Enabled {
		return ""
	}

	// Index output files by absolute path.
	byPath := make(map[string]graph.OutputFile, len(outputFiles))
	for _, of := range outputFiles {
		byPath[of.AbsPath] = of
	}

	// Pair list sorted by map path for determinism.
	var pairs []MetafilePair
	var mapPaths []string
	for _, of := range outputFiles {
		if strings.HasSuffix(of.AbsPath, ".map") {
			mapPaths = append(mapPaths, of.AbsPath)
		}
	}
	sort.Strings(mapPaths)
	for _, mapPath := range mapPaths {
		codePath := strings.TrimSuffix(mapPath, ".map")
		if _, ok := byPath[codePath]; ok {
			pairs = append(pairs, MetafilePair{
				Code: prettyPath(codePath),
				Map:  prettyPath(mapPath),
			})
		}
	}

	// Sensitive decisions, grouped per map output in map-path order.
	var entries []MetafileSensitiveEntry
	totalSources := 0
	sensitiveCount := 0
	if sp := cfg.Sensitive; sp != nil {
		for _, mapPath := range mapPaths {
			mf := byPath[mapPath]
			outputName := prettyPath(mapPath)
			for _, s := range mf.SensitiveSources {
				totalSources++
				if !s.Sensitive {
					continue
				}
				sensitiveCount++
				entries = append(entries, MetafileSensitiveEntry{
					Output:  outputName,
					Source:  s.Source,
					Reasons: append([]string(nil), s.Reasons...),
					Action:  s.Action,
				})
			}
		}
	}

	// In pretty mode the fragment object is the value of the root "release"
	// key, so its contents start one indent level (two spaces) deeper than the
	// root keys.
	b := &metaBuilder{minify: minify, asciiOnly: asciiOnly, depth: 1}
	b.objectBegin() // root release object
	b.keyString("strategy", StrategyVersion)
	b.comma()
	b.keyArrayBegin("pairs")
	for i, p := range pairs {
		if i > 0 {
			b.comma()
		}
		b.objectBegin()
		b.keyString("code", p.Code)
		b.comma()
		b.keyString("map", p.Map)
		b.objectEnd()
	}
	b.arrayEnd()

	if cfg.Sensitive != nil {
		b.comma()
		b.keyObjectBegin("sensitive")
		b.keyBool("enabled", true)
		b.comma()
		b.keyBool("builtinSecrets", cfg.Sensitive.BuiltinSecrets)
		b.comma()
		b.keyString("redaction", cfg.Sensitive.Redaction)
		b.comma()
		b.keyInt("totalSources", totalSources)
		b.comma()
		b.keyInt("sensitiveCount", sensitiveCount)
		if len(cfg.Sensitive.PathPatterns) > 0 {
			b.comma()
			b.keyStringArray("pathPatterns", cfg.Sensitive.PathPatterns)
		}
		if len(cfg.Sensitive.ContentPatterns) > 0 {
			b.comma()
			b.keyStringArray("contentPatterns", cfg.Sensitive.ContentPatterns)
		}
		b.comma()
		b.keyArrayBegin("sources")
		for i, e := range entries {
			if i > 0 {
				b.comma()
			}
			b.objectBegin()
			b.keyString("output", e.Output)
			b.comma()
			b.keyString("source", e.Source)
			b.comma()
			b.keyStringArray("reasons", e.Reasons)
			b.comma()
			b.keyString("action", e.Action)
			b.objectEnd()
		}
		b.arrayEnd()
		b.objectEnd()
	}

	b.objectEnd() // root release object
	return b.s.String()
}

// metaBuilder is a tiny indentation-aware JSON builder tuned for metafile
// fragments. In minify mode it emits compact JSON; otherwise it uses two-space
// indentation with the fragment rendered at root-object depth.
type metaBuilder struct {
	s         strings.Builder
	minify    bool
	asciiOnly bool
	depth     int
}

func (b *metaBuilder) indent() string {
	if b.minify {
		return ""
	}
	return strings.Repeat("  ", b.depth)
}

func (b *metaBuilder) newline() {
	if !b.minify {
		b.s.WriteByte('\n')
	}
}

func (b *metaBuilder) comma() {
	b.s.WriteByte(',')
	b.newline()
}

func (b *metaBuilder) quote(s string) {
	b.s.Write(helpers.QuoteForJSON(s, b.asciiOnly))
}

func (b *metaBuilder) key(k string) {
	b.s.WriteString(b.indent())
	b.quote(k)
	b.s.WriteByte(':')
	if !b.minify {
		b.s.WriteByte(' ')
	}
}

func (b *metaBuilder) keyString(k, v string) {
	b.key(k)
	b.quote(v)
}

func (b *metaBuilder) keyBool(k string, v bool) {
	b.key(k)
	if v {
		b.s.WriteString("true")
	} else {
		b.s.WriteString("false")
	}
}

func (b *metaBuilder) keyInt(k string, v int) {
	b.key(k)
	b.s.WriteString(itoa(v))
}

func (b *metaBuilder) keyArrayBegin(k string) {
	b.key(k)
	b.arrayBegin()
}

func (b *metaBuilder) keyObjectBegin(k string) {
	b.key(k)
	b.objectBegin()
}

func (b *metaBuilder) keyStringArray(k string, values []string) {
	b.key(k)
	b.arrayBegin()
	for i, v := range values {
		if i > 0 {
			b.s.WriteByte(',')
		}
		b.newline()
		b.s.WriteString(b.indent())
		b.quote(v)
	}
	b.arrayEnd()
}

func (b *metaBuilder) objectBegin() {
	b.s.WriteByte('{')
	b.depth++
	b.newline()
}

func (b *metaBuilder) objectEnd() {
	b.depth--
	b.newline()
	b.s.WriteString(b.indent())
	b.s.WriteByte('}')
}

func (b *metaBuilder) arrayBegin() {
	b.s.WriteByte('[')
	b.depth++
}

func (b *metaBuilder) arrayEnd() {
	b.depth--
	if !b.minify {
		b.newline()
		b.s.WriteString(b.indent())
	}
	b.s.WriteByte(']')
}
