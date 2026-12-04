package validate

import "testing"

// TestHoleM_OraclePatternCoversReadsThePeerWildcard is a probe from the -M
// sweep (PROPOSAL-POST-0.8.3.33-M) over go's matchers that see a mid-path "*".
//
// The hole (oracle-side, fail-closed): patternCovers — the validator's subset
// oracle for "issued grants are a subset of the caller's" — special-cases only
// the literal "/*/*" and otherwise compares the peer wildcard as characters, so
// a caller grant on "/*/data/*" is judged NOT to cover an issued grant on
// "/{P}/data/x". Against a peer that issues correctly under such a caller
// grant, the check reports a spurious FAIL. (It also never reads excludes; an
// oracle that ignores them cannot see an exclude dropped down a delegation.)
//
// Spec: core §5.6 pattern_covers (= §5.4 matches_pattern for path scopes).
//
// The fix must make true: "/*/data/*" covers "/{P}/data/x" and not
// "/{P}/other/x". Mutation (2026-11-20): a "/*/" arm delegating to
// resourceMatches (capability.MatchesPattern) turns it GREEN; reverted. -M does not touch this function.
func TestHoleM_OraclePatternCoversReadsThePeerWildcard(t *testing.T) {
	P := "2K7cag36k7QtEtCaD7Ra5haWoJgUrzbAwebxtU2P9CyWa2"
	if patternCovers("/*/data/*", "/"+P+"/other/x") {
		t.Fatal("control: /*/data/* must not cover another subtree")
	}
	if !patternCovers("/*/data/*", "/"+P+"/data/x") {
		t.Error(`oracle patternCovers("/*/data/*", "/{P}/data/x") = false (no peer-wildcard arm)`)
	}
}
