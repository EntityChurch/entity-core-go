package protocol

import "testing"

// TestAdvertisementFilter_PeerWildcardResources probes the four-axis cover
// (coversFourAxes, include-only, MatchesPattern) with a mid-path "*" — the
// shape -M (PROPOSAL-POST-0.8.3.33-M) found patterns_overlap misreads. The
// cover relation reads "/*/" through MatchesPattern's peer-wildcard arm, so it
// holds today; no advertisement test drove a peer wildcard before.
func TestAdvertisementFilter_PeerWildcardResources(t *testing.T) {
	P := string(filterTestPeer)
	cases := []struct {
		advertised, claimed string
		want                bool
	}{
		{"/*/data/*", "/" + P + "/data/x/*", true}, // every peer's data covers one peer's
		{"/" + P + "/*", "/*/data/*", false},       // one peer does not cover every peer
		{"/*/data/*", "/*/other/*", false},         // sibling subtree under the wildcard
		{"/*/*", "/*/data/*", true},                // both wildcards, nested
		{"/*/data/*", "/*/*", false},               // both wildcards, wider claim
	}
	for _, c := range cases {
		adv := entry("foo/bar", c.advertised, "get")
		got := coversFourAxes(adv, entry("foo/bar", c.claimed, "get"), filterTestPeer)
		if got != c.want {
			t.Errorf("advertised %q covers claimed %q = %v, want %v", c.advertised, c.claimed, got, c.want)
		}
	}
}
