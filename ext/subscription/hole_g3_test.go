package subscription

import "testing"

// G-3 (arch ROUTING-2026-11-19-f §3; EXTENSION-SUBSCRIPTION §4.3:
// "Subscription patterns use the same matching rules as capability patterns
// (ENTITY-CORE-PROTOCOL.md §5.4)"). §5.4 matches_pattern has a peer-wildcard
// arm: a pattern starting "/*/" matches any peer's subtree by recursing on the
// rest after the peer segment. matchPattern has no such arm, and qualifyPattern
// passes an absolute "/*/…" target through unchanged, so a subscription to
// /*/data/* is accepted and never matches anything.
func TestHoleG3_MatchPatternHasThePeerWildcardArm(t *testing.T) {
	const p = "/2KCrzXDYkWEazSXM2RLi6ZtCftg9JtNAzVLpcco4U1hBqr"
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"/*/data/x", p + "/data/x", true},
		{"/*/data/*", p + "/data/y", true},
		{"/*/data/*", p + "/data/sub/deep", true},
		{"/*/*", p + "/anything", true},
		// controls: the arm must still discriminate.
		{"/*/data/*", p + "/other/y", false},
		{"/*/data/x", p + "/data/y", false},
		{"/*/data/x", p, false},
	} {
		if got := matchPattern(tc.pattern, tc.path); got != tc.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v (§5.4 peer-wildcard arm)", tc.pattern, tc.path, got, tc.want)
		}
	}
}
