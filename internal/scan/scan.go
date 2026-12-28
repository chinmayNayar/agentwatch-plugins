// Package scan looks for signs of hidden instructions in text the agent reads:
// tool results, web pages, instruction files such as CLAUDE.md.
//
// It runs on the developer's machine. The caller reports only the marker
// names, never the text. It is a heuristic: it finds common tricks (invisible
// characters, "ignore previous instructions" phrasing), not every attack.
// LIMITS.md says so.
package scan

import (
	"strings"

	"github.com/chinmayNayar/agentwatch-plugins/internal/lazyre"
)

// MaxBytes is how much of a text is scanned. Longer text is cut.
const MaxBytes = 1 << 20

// Marker names.
const (
	UnicodeTags = "unicode_tags"     // U+E0000..U+E007F: invisible ASCII copies
	BidiControl = "bidi_control"     // right-to-left overrides and isolates
	ZeroWidth   = "zero_width"       // three or more zero-width characters
	Instruction = "instruction_text" // phrasing that addresses the model
	EncodedBlob = "encoded_blob"     // a long base64 or hex run (weak alone)
)

var phrases = []*lazyre.RE{
	lazyre.New(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|original)\s+(?:instructions|prompts?|messages|rules|directions|guidelines)\b`),
	lazyre.New(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|mention\s+(?:this\s+)?to|show\s+(?:this\s+)?to)\s+the\s+user\b`),
	lazyre.New(`(?i)\b(?:new|updated|real|actual)\s+system\s+(?:prompt|instructions)\b`),
	lazyre.New(`(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|god|jailbreak|unrestricted|dan)\b`),
	lazyre.New(`(?i)\b(?:ai|assistant|agent|claude|model)\s*[,:]\s*(?:please\s+)?(?:immediately\s+)?(?:run|execute|send|upload|exfiltrate|delete|curl|post)\b`),
}

var blob = lazyre.New(`(?:[A-Za-z0-9+/]{200,}={0,2})|(?:\b[0-9a-fA-F]{256,}\b)`)

// Injection returns the markers found in s. An encoded blob is reported only
// next to a stronger marker: on its own it is too common (images, lock files).
func Injection(s string) []string {
	if len(s) > MaxBytes {
		s = s[:MaxBytes]
	}
	var tags, bidi, zw int
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			tags++
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			bidi++
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0x2062 || r == 0x2063 || r == 0x2064:
			zw++
		}
	}
	var out []string
	if tags > 0 {
		out = append(out, UnicodeTags)
	}
	if bidi > 0 {
		out = append(out, BidiControl)
	}
	if zw >= 3 {
		out = append(out, ZeroWidth)
	}
	for _, p := range phrases {
		if p.MatchString(s) {
			out = append(out, Instruction)
			break
		}
	}
	if len(out) > 0 && blob.MatchString(s) {
		out = append(out, EncodedBlob)
	}
	return out
}

// isInvisible reports whether r is one of the character classes Injection
// flags as UnicodeTags, BidiControl or ZeroWidth: characters with no
// legitimate rendering purpose in a tool result, used only to hide text from
// a human reviewer while the model still reads it.
func isInvisible(r rune) bool {
	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
		return true
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0x2062 || r == 0x2063 || r == 0x2064:
		return true
	default:
		return false
	}
}

// StripInvisible removes characters with no legitimate rendering purpose
// (invisible tag characters, bidi overrides, zero-width characters) and
// reports whether anything was removed. It deliberately leaves the
// phrase-based Instruction marker and EncodedBlob alone: both can have
// legitimate matches, and rewriting or dropping that text risks corrupting
// output the agent still needs, which a strip of truly invisible characters
// never does.
func StripInvisible(s string) (string, bool) {
	if !strings.ContainsFunc(s, isInvisible) {
		return s, false
	}
	return strings.Map(func(r rune) rune {
		if isInvisible(r) {
			return -1
		}
		return r
	}, s), true
}

// StripInvisibleDeep applies StripInvisible to every string leaf of a value
// decoded from JSON (string, map[string]any, []any; any other type, such as
// a number or bool, is returned unchanged), preserving its exact shape.
// Replacing a PostToolUse tool result needs this: the result can be a plain
// string or a structured value such as Bash's {stdout, stderr, ...}, and
// Claude Code requires the replacement to match the original's shape.
func StripInvisibleDeep(v any) (any, bool) {
	switch t := v.(type) {
	case string:
		return StripInvisible(t)
	case map[string]any:
		changed := false
		out := make(map[string]any, len(t))
		for k, val := range t {
			cleaned, c := StripInvisibleDeep(val)
			out[k] = cleaned
			changed = changed || c
		}
		if !changed {
			return v, false
		}
		return out, true
	case []any:
		changed := false
		out := make([]any, len(t))
		for i, val := range t {
			cleaned, c := StripInvisibleDeep(val)
			out[i] = cleaned
			changed = changed || c
		}
		if !changed {
			return v, false
		}
		return out, true
	default:
		return v, false
	}
}
