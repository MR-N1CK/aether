// Package rulespack builds vetted starter YARA rulesets from community
// sources (YARA-Forge Core by default): download, split, per-rule
// validation against the active engine, false-positive filtering against
// an operator-provided clean reference directory, and license attribution.
package rulespack

import (
	"strings"
)

// DefaultSourceURL is the YARA-Forge Core pack documented in docs/RULES.md.
const DefaultSourceURL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"

type candidate struct {
	name string
	text string
}

// ruleName extracts the rule identifier from a rule block (first token after
// the "rule" keyword).
func ruleName(block string) string {
	rest := strings.TrimPrefix(block, "rule")
	rest = strings.TrimSpace(rest)
	end := len(rest)
	for i, r := range rest {
		if r == ' ' || r == '\n' || r == '\t' || r == ':' || r == '{' {
			end = i
			break
		}
	}
	return strings.TrimSpace(rest[:end])
}

// sanitizeName makes a rule name safe for use as a filename.
func sanitizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if out == "" {
		out = "rule"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}
