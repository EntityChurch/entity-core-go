package capability

// A review harness for -M §4 (PROPOSAL-POST-0.8.3.33-M, DRAFT 1), not a fix.
// It transcribes three overlap functions as scratch helpers and judges each
// against GROUND TRUTH: two patterns overlap iff some concrete path in a dense
// finite universe matches both under MatchesPattern (§5.4 matches_pattern).
//
//   specOverlap  — §5.2 patterns_overlap as the text has it today.
//   mOverlap     — -M §4's corrected patterns_overlap with after_peer.
//   goOverlap    — go's production PatternsOverlap (it adds concrete arms).
//
// A miss (ground truth true, function false) is FAIL-OPEN: check_resource_scope
// CONTINUES past the exclude. A false positive is over-refusal. The test fails
// only on a fail-open by mOverlap; everything else is logged for the review.

import (
	"sort"
	"strings"
	"testing"
)

func specStripWildcard(p string) string {
	if strings.HasSuffix(p, "/*") {
		return p[:len(p)-2]
	}
	if p == "*" {
		return ""
	}
	return p
}

func specOverlap(a, b string) bool {
	pa, pb := specStripWildcard(a), specStripWildcard(b)
	return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
}

// mAfterPeer is -M §4 after_peer, transcribed.
func mAfterPeer(p string) string {
	if p == "*" {
		return "*"
	}
	if len(p) < 1 {
		return ""
	}
	i := strings.Index(p[1:], "/")
	if i < 0 {
		return ""
	}
	return p[i+2:]
}

// mOverlap is -M §4 patterns_overlap, transcribed.
func mOverlap(a, b string) bool {
	if strings.HasPrefix(a, "/*/") || strings.HasPrefix(b, "/*/") {
		return mOverlap(mAfterPeer(a), mAfterPeer(b))
	}
	return specOverlap(a, b)
}

// holeMUniverse is every concrete path of up to five segments whose first
// segment is one of three peers and whose later segments come from segs, with
// and without a trailing "/" (a "/x/*" subtree matches "/x/").
func holeMUniverse(peers, segs []string) []string {
	var out []string
	var walk func(prefix string, depth int)
	walk = func(prefix string, depth int) {
		out = append(out, prefix, prefix+"/")
		if depth == 0 {
			return
		}
		for _, s := range segs {
			walk(prefix+"/"+s, depth-1)
		}
	}
	for _, p := range peers {
		walk("/"+p, 4)
	}
	return out
}

func groundOverlap(a, b string, universe []string) (bool, string) {
	for _, u := range universe {
		if MatchesPattern(u, a) && MatchesPattern(u, b) {
			return true, u
		}
	}
	return false, ""
}

// holeMRealistic excludes the shapes no well-formed grant carries: NEVER_MATCH
// forms (denied before the overlap test), empty segments, and a "*" segment
// after the peer position (matched literally by §5.4).
func holeMRealistic(p string) bool {
	if strings.HasPrefix(p, "*/") || strings.HasPrefix(p, "./") || strings.Contains(p, "//") {
		return false
	}
	rest := p
	if strings.HasPrefix(rest, "/*/") {
		rest = rest[3:]
	}
	return rest == "*" || !strings.Contains(strings.TrimSuffix(rest, "/*"), "*")
}

// TestReviewM_LiteralStarAndEmptySegments re-runs the fail-open search over a
// universe whose paths may carry a literal "*" segment or an empty segment
// (nothing in validate_absolute_path forbids the first), so -M is judged on
// the matcher's whole domain, not only on tidy paths.
func TestReviewM_LiteralStarAndEmptySegments(t *testing.T) {
	universe := holeMUniverse([]string{"P", "Q", "*", ""}, []string{"a", "*", "", "secret"})
	patterns := []string{
		"*", "/*", "/*/", "/*/*", "/*/a", "/*/a/*", "/*/*/a", "/*/*/a/*", "/*/*/*",
		"/P/*", "/P/a/*", "/P/*/a", "/P/*/*", "/*//a/*", "//a/*", "/P//a", "/*/secret/*",
		"/P/secret/*", "/*/*/secret/*", "/**/a", "/*a/*",
	}
	n := 0
	for _, a := range patterns {
		for _, b := range patterns {
			if truth, w := groundOverlap(a, b, universe); truth && !mOverlap(a, b) {
				n++
				t.Errorf("-M §4 FAIL-OPEN (literal-star/empty universe): patterns_overlap(%q, %q) = false, but %q matches both", a, b, w)
			}
		}
	}
	t.Logf("-M §4 fail-open pairs over the literal-star/empty universe: %d", n)
}

func TestReviewM_OverlapAgainstGroundTruth(t *testing.T) {
	P, Q := "P", "Q" // the overlap functions never validate peer ids
	segs := []string{"a", "ab", "b", "secret", "sec", "z"}
	universe := holeMUniverse([]string{P, Q, "R"}, segs)

	patterns := []string{
		"*", "/*", "/*/", "/*/*", "/*/a", "/*/a/*", "/*/a/b", "/*/a/b/*", "/*/ab/*",
		"/*/secret/*", "/*/sec/*", "/*/*/a", "/*/*/a/*", "/*/*/*",
		"/P", "/P/", "/P/*", "/P/a", "/P/a/*", "/P/a/b/*", "/P/ab/*", "/P/secret/*",
		"/P/sec/*", "/P/secret", "/P/*/a", "/Q/a/*", "/Q/*",
		"/*//a/*", "//a/*", // empty segments
		"*/a", "*/a/*", "./a", // NEVER_MATCH forms (go has no sentinel; MatchesPattern finds no match)
		"/P/a/*/b",
	}

	type miss struct{ fn, a, b, witness string }
	var openM, openSpec, openGo []miss
	var overM []string
	for _, a := range patterns {
		for _, b := range patterns {
			truth, w := groundOverlap(a, b, universe)
			if truth {
				if !mOverlap(a, b) {
					openM = append(openM, miss{"m", a, b, w})
				}
				if !specOverlap(a, b) {
					openSpec = append(openSpec, miss{"spec", a, b, w})
				}
				if !PatternsOverlap(a, b) {
					openGo = append(openGo, miss{"go", a, b, w})
				}
			} else if mOverlap(a, b) && a <= b && holeMRealistic(a) && holeMRealistic(b) {
				overM = append(overM, a+" ~ "+b)
			}
		}
	}
	sort.Strings(overM)
	t.Logf("today's §5.2 text: %d fail-open pairs; go's PatternsOverlap: %d; -M §4: %d", len(openSpec), len(openGo), len(openM))
	for _, m := range openGo {
		t.Logf("  go  fail-open: PatternsOverlap(%q, %q) = false, witness %q", m.a, m.b, m.witness)
	}
	t.Logf("-M §4 over-refusals among well-formed patterns (true, no common path), unordered: %d", len(overM))
	for _, o := range overM {
		t.Logf("  -M over-refuses: %s", o)
	}
	for _, m := range openM {
		t.Errorf("-M §4 FAIL-OPEN: patterns_overlap(%q, %q) = false, but %q matches both", m.a, m.b, m.witness)
	}
}
