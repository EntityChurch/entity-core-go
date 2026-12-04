package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// `handlers` is path-scope (§3.6): both operands canonicalize against
// local_peer_id at L1/L2 (scope_value_matches) and L4 (pattern_covers).
// PROPOSAL-POST-0.8.3.24 §3 ruled go's raw matching non-conformant. These are
// the three shapes go's ROUTING-2026-10-05-c §4 measured; before the fix the
// first two were refused and the third — the wider one — admitted.
func TestHandlersDimensionCanonicalizes(t *testing.T) {
	local, _ := crypto.Generate()
	other, _ := crypto.Generate()
	L := string(local.PeerID())
	P2 := string(other.PeerID())
	scope := func(inc ...string) types.CapabilityScope { return types.CapabilityScope{Include: inc} }
	grant := func(h ...string) types.GrantEntry {
		return types.GrantEntry{Handlers: scope(h...), Operations: scope("*"), Resources: scope("*")}
	}

	cases := []struct {
		name          string
		value, parent string
		covered       bool
	}{
		{"absolute local under relative (one handler, two spellings)", "/" + L + "/system/tree", "system/tree", true},
		{"relative under the peer wildcard", "interior", "/*/interior", true},
		{"foreign-rooted under bare * (local only)", "/" + P2 + "/system/tree", "*", false},
		{"peer-wildcard under bare * (local only)", "/*/system/tree", "*", false},
		{"control: relative under bare *", "system/tree", "*", true},
	}
	for _, tc := range cases {
		t.Run("L1 "+tc.name, func(t *testing.T) {
			if got := scopeContains(tc.value, scope(tc.parent), local.PeerID()); got != tc.covered {
				t.Fatalf("scopeContains(%q, %q) = %v, want %v", tc.value, tc.parent, got, tc.covered)
			}
		})
		t.Run("L4 "+tc.name, func(t *testing.T) {
			got := grantCovers(grant(tc.parent), grant(tc.value), local.PeerID(), local.PeerID(), local.PeerID())
			if got != tc.covered {
				t.Fatalf("grantCovers(parent %q, child %q) = %v, want %v", tc.parent, tc.value, got, tc.covered)
			}
		})
	}

	// Exclude inheritance on handlers canonicalizes too: a child that carries
	// the parent's exclude in the other spelling has inherited it.
	parent := grant("*")
	parent.Handlers.Exclude = []string{"system/capability"}
	child := grant("system/tree")
	child.Handlers.Exclude = []string{"/" + L + "/system/capability"}
	if !grantCovers(parent, child, local.PeerID(), local.PeerID(), local.PeerID()) {
		t.Fatal("a handler exclude re-spelled absolute must count as inherited")
	}
}
