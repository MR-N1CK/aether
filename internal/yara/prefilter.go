package yara

import (
	"bytes"
	"regexp/syntax"
)

// This file implements the fallback engine's shared literal prefilter.
//
// Motivation: the default (CGO_ENABLED=0) build evaluates every rule regex
// with RE2 on every candidate file. RE2 is linear but carries a large
// constant; profile data showed regexp.FindIndex inside
// fallbackPatternMatches as the hot path. The prefilter fixes this without
// changing any verdict:
//
// For every compiled pattern we extract one "needle" — a literal that MUST
// appear in any buffer the pattern can match (a sound under-approximation).
// All needles are indexed in a single Aho-Corasick automaton, so one pass
// over the buffer (plus one over its lowercase view for nocase needles)
// answers "which patterns are still possible?" in O(len(data)). A pattern
// whose needle is absent cannot match and its regex is never evaluated.
// Patterns with no extractable needle stay ungated and always evaluate.
//
// Soundness rules (a gate may pass unnecessarily, never reject a matchable
// pattern):
//   - literal patterns gate on the literal itself (lowercased for nocase,
//     matching the engine's existing lowercase-view semantics)
//   - regex patterns gate on a literal mined from the RE2 syntax tree: the
//     first maximal run of adjacent literal nodes inside a top-level
//     concatenation (concatenation order guarantees presence)
//   - alternations, optional groups and single-char classes yield no needle
//   - FoldCase needles are pure-ASCII only and are searched in the
//     lowercased view, mirroring simple case folding for ASCII

// maxNeedleRun limits how many adjacent literal nodes are merged into one
// needle. Long needles are better discriminators but unbounded runs waste
// automaton memory on pathological rules.
const maxNeedleRun = 64

// extractRequiredLiteral returns a needle that must appear in any match of
// the RE2 expression expr, or nil when no sound needle exists. When the
// expression is case-insensitive (nocase modifier or inline (?i)) the needle
// is lowercased and the caller must search it in the lowercased buffer view;
// nocase is reported so the caller can route the needle to the lowercase
// automaton.
func extractRequiredLiteral(expr string, nocase bool) (needle []byte, isNocase bool) {
	flags := syntax.Perl
	if nocase {
		flags |= syntax.FoldCase
	}
	re, err := syntax.Parse(expr, flags)
	if err != nil {
		return nil, false
	}
	lit, fold := requiredLiteral(re)
	if len(lit) == 0 {
		return nil, false
	}
	if fold {
		if !isASCII(lit) {
			return nil, false // Unicode simple folding != ToLower; stay ungated
		}
		return bytes.ToLower(lit), true
	}
	return lit, false
}

// requiredLiteral walks an RE2 parse tree and returns the required literal
// (nil when none) plus whether it is case-folded.
func requiredLiteral(re *syntax.Regexp) ([]byte, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return []byte(string(re.Rune)), re.Flags&syntax.FoldCase != 0
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return requiredLiteral(re.Sub[0])
		}
		return nil, false
	case syntax.OpConcat:
		// Scan children in order; the first literal child (after skipping
		// optional/char-class children) begins the required run. Every child
		// of a concatenation must appear in any match, in order, so a run of
		// adjacent literals is required verbatim.
		var run []byte
		fold := false
		for _, child := range re.Sub {
			if child.Op == syntax.OpLiteral {
				lit := []byte(string(child.Rune))
				if len(run)+len(lit) > maxNeedleRun {
					break
				}
				run = append(run, lit...)
				if child.Flags&syntax.FoldCase != 0 {
					fold = true
				}
				continue
			}
			if len(run) > 0 {
				break // run ended; the collected prefix is already required
			}
			// Skip children that cannot contribute a literal but do not
			// invalidate the ones after them (optional groups, char classes,
			// anchors...). Captures are unwrapped transparently.
			if child.Op == syntax.OpCapture && len(child.Sub) == 1 &&
				child.Sub[0].Op == syntax.OpLiteral {
				lit := []byte(string(child.Sub[0].Rune))
				if len(lit) <= maxNeedleRun {
					run = append(run, lit...)
					if child.Sub[0].Flags&syntax.FoldCase != 0 {
						fold = true
					}
				}
				continue
			}
		}
		return run, fold
	default:
		// OpAlternate, OpStar, OpQuest, OpRepeat, OpCharClass, ... — no
		// single literal is guaranteed across all matches.
		return nil, false
	}
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Aho-Corasick automaton over the needle set
// ---------------------------------------------------------------------------

type ahoNode struct {
	next map[byte]*ahoNode
	fail *ahoNode
	out  []int32 // needle IDs ending here, failure outputs folded in
}

type ahoAutomaton struct {
	root *ahoNode
}

func newAhoAutomaton() *ahoAutomaton {
	return &ahoAutomaton{root: &ahoNode{}}
}

func (a *ahoAutomaton) add(needle []byte, id int32) {
	if len(needle) == 0 {
		return
	}
	n := a.root
	for _, c := range needle {
		m, ok := n.next[c]
		if !ok {
			m = &ahoNode{}
			if n.next == nil {
				n.next = make(map[byte]*ahoNode)
			}
			n.next[c] = m
		}
		n = m
	}
	n.out = append(n.out, id)
}

// build wires failure links and folds transitive outputs so a single walk
// reports every needle ending at or before the current position.
func (a *ahoAutomaton) build() {
	queue := make([]*ahoNode, 0, 16)
	for _, child := range a.root.next {
		child.fail = a.root
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for c, child := range n.next {
			f := n.fail
			for f != nil {
				if m, ok := f.next[c]; ok {
					child.fail = m
					break
				}
				if f == a.root {
					child.fail = a.root
					break
				}
				f = f.fail
			}
			if child.fail == nil {
				child.fail = a.root
			}
			child.out = append(child.out, child.fail.out...) // transitive outputs
			queue = append(queue, child)
		}
	}
}

// search reports every needle ID present in data by invoking sink once per
// match (duplicate IDs are possible when needles overlap; the caller only
// needs presence, so duplicates are harmless).
func (a *ahoAutomaton) search(data []byte, sink func(id int32)) {
	n := a.root
	for i := 0; i < len(data); i++ {
		c := data[i]
		for {
			if m, ok := n.next[c]; ok {
				n = m
				break
			}
			if n == a.root {
				break
			}
			n = n.fail
		}
		for _, id := range n.out {
			sink(id)
		}
	}
}

// ---------------------------------------------------------------------------
// Engine-level prefilter
// ---------------------------------------------------------------------------

// prefilter indexes every gated pattern's needle. needleID indexes into
// needles/nocase parallel slices; patterns store their needleID and consult
// a per-file presence bitmap computed by mark.
type prefilter struct {
	needles []string
	nocase  []bool // true when the needle must be searched in the lowercase view
	raw     *ahoAutomaton
	low     *ahoAutomaton
}

func buildPrefilter(rules []fallbackRule) *prefilter {
	pre := &prefilter{raw: newAhoAutomaton(), low: newAhoAutomaton()}
	for ri := range rules {
		for pi := range rules[ri].Patterns {
			p := &rules[ri].Patterns[pi]
			if len(p.needle) == 0 {
				continue // ungated pattern (no sound needle extracted)
			}
			id := int32(len(pre.needles))
			pre.needles = append(pre.needles, string(p.needle))
			pre.nocase = append(pre.nocase, p.needleNocase)
			if p.needleNocase {
				pre.low.add(p.needle, id)
			} else {
				pre.raw.add(p.needle, id)
			}
			p.needleID = id
		}
	}
	if len(pre.needles) == 0 {
		return nil // nothing gated; engine behaves exactly as before
	}
	pre.raw.build()
	pre.low.build()
	return pre
}

// mark computes the per-file presence bitmap. rawView is the buffer as-is;
// lowView is its lowercase form (may be nil when no nocase needle exists).
// The passed bitmap is grown if a ruleset reload made it too short.
func (pre *prefilter) mark(rawView, lowView []byte, present []bool) []bool {
	if len(present) < len(pre.needles) {
		present = make([]bool, len(pre.needles))
	}
	present = present[:len(pre.needles)]
	for i := range present {
		present[i] = false
	}
	sink := func(id int32) { present[id] = true }
	pre.raw.search(rawView, sink)
	if lowView != nil {
		pre.low.search(lowView, sink)
	}
	return present
}
