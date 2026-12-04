package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPeerWildcard_AttenuationHasNoMShapedHole is -M §1's "what it does not
// reach" claim, driven: delegation (§5.6 scope_subset) compares with
// pattern_covers, which is matches_pattern, so it reads "/*/" as "any peer" and
// a child cannot shed or narrow a peer-wildcard exclude. Unlike
// check_resource_scope's pattern arm it never calls patterns_overlap.
//
// This holds today (ordinary test, not -tags holes) and is kept as coverage: no
// attenuation test drove a mid-path "*" exclude before. If a future overlap fix
// is copied into pathPatternCovers, these rows say what must still be true.
func TestPeerWildcard_AttenuationHasNoMShapedHole(t *testing.T) {
	pid := testPeerID
	P := string(testPeerID)
	cap := func(incl, excl []string) types.CapabilityTokenData {
		return types.CapabilityTokenData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: incl, Exclude: excl},
		}}}
	}
	rows := []struct {
		name          string
		parent, child types.CapabilityTokenData
		want          bool
	}{
		// Parent excludes every peer's secret subtree.
		{"child drops the peer-wildcard exclude", cap([]string{"/*/*"}, []string{"/*/secret/*"}), cap([]string{"/" + P + "/secret/*"}, nil), false},
		{"child narrows it to one peer", cap([]string{"/*/*"}, []string{"/*/secret/*"}), cap([]string{"/*/*"}, []string{"/" + P + "/secret/*"}), false},
		{"child carries it", cap([]string{"/*/*"}, []string{"/*/secret/*"}), cap([]string{"/" + P + "/*"}, []string{"/*/secret/*"}), true},
		{"child carries a broader exclude", cap([]string{"/*/*"}, []string{"/*/secret/*"}), cap([]string{"/" + P + "/*"}, []string{"/*/*"}), true},
		// Parent excludes one peer's secret subtree.
		{"child widens the exclude to every peer", cap([]string{"/*/*"}, []string{"/" + P + "/secret/*"}), cap([]string{"/*/*"}, []string{"/*/secret/*"}), true},
		{"child drops the concrete-peer exclude", cap([]string{"/*/*"}, []string{"/" + P + "/secret/*"}), cap([]string{"/*/secret/*"}, nil), false},
		// Include coverage across the peer position.
		{"child include widens a concrete peer to every peer", cap([]string{"/" + P + "/*"}, nil), cap([]string{"/*/x/*"}, nil), false},
		{"child include narrows every peer to one", cap([]string{"/*/x/*"}, nil), cap([]string{"/" + P + "/x/*"}, nil), true},
		{"child include is a sibling subtree under the peer wildcard", cap([]string{"/*/x/*"}, nil), cap([]string{"/*/y/*"}, nil), false},
	}
	for _, r := range rows {
		if got := IsAttenuated(r.child, r.parent, pid, pid, pid); got != r.want {
			t.Errorf("%s: IsAttenuated = %v, want %v", r.name, got, r.want)
		}
	}
}
