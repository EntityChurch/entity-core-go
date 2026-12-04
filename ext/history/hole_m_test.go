package history

import "testing"

// TestHoleM_HistoryMatcherReadsThePeerWildcard is a probe from the -M sweep
// (PROPOSAL-POST-0.8.3.33-M: "/*/" is the peer wildcard wherever §5.4 matching
// applies), run over every go matcher that sees a mid-path "*".
//
// The hole (functional, not authorization): EXTENSION-HISTORY's pattern table
// spells the peer wildcard "/*/project/*" and says it is never "*/rest";
// matchHistoryPattern recognises only the bare "*/rest" form (and the literal
// "/*/*"), so a configuration on "/*/project/*" matches no path and history is
// silently not recorded for it. canonicalizePattern also passes "*/rest"
// through instead of emitting the canonical "/*/" + rest the extension's
// pseudocode names.
//
// Spec: EXTENSION-HISTORY §2.2 pattern table and its canonicalize_pattern
// pseudocode; core §5.4 matches_pattern.
//
// The fix must make true: "/*/project/*" matches "/{P}/project/x" and not
// "/{P}/other/x". Mutation (2026-11-20): a "/*/" arm delegating to
// capability.MatchesPattern turns it GREEN; reverted.
func TestHoleM_HistoryMatcherReadsThePeerWildcard(t *testing.T) {
	if matchHistoryPattern("/*/project/*", "/peerA/other/x") {
		t.Fatal("control: /*/project/* must not match another subtree")
	}
	if !matchHistoryPattern("/*/project/*", "/peerA/project/x") {
		t.Error(`history pattern "/*/project/*" does not match "/peerA/project/x" (no "/*/" arm)`)
	}
}
