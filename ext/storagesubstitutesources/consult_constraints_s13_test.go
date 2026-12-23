package storagesubstitutesources

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConsultConstraintsFailClosed_K29 (core rev 3 S-13): the consult-cap's
// constraints are enforced or refused, never skipped. `source_peer_id` is
// enforced; EXTENSION-SUBSTITUTE §7's `substitute_types`, which go does not yet
// enforce, and any undefined key, are refused. Until 2026-10-06 both passed
// through, so a consult-cap narrowed by them was as wide as one without.
func TestConsultConstraintsFailClosed_K29(t *testing.T) {
	src := hash.Hash{Digest: [64]byte{0x11}}
	other := hash.Hash{Digest: [64]byte{0x22}}
	enc := func(m map[string]any) []byte {
		b, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name    string
		raw     []byte
		claimed hash.Hash
		deny    bool
	}{
		{"no constraints", nil, src, false},
		{"source_peer_id matches", enc(map[string]any{"source_peer_id": src}), src, false},
		{"source_peer_id differs", enc(map[string]any{"source_peer_id": src}), other, true},
		{"substitute_types (not enforced here) denies", enc(map[string]any{"substitute_types": []string{"http"}}), src, true},
		{"an undefined key denies", enc(map[string]any{"region": "eu"}), src, true},
	} {
		err := enforceConsultConstraints(tc.raw, tc.claimed)
		if tc.deny != (err != nil) {
			t.Errorf("%s: err = %v, want deny=%v", tc.name, err, tc.deny)
		}
	}
}

// TestConsultGateSkipsAnEntryWithAnUnenforcedKey (§5.6): an entry carrying a
// constraint key the gate does not enforce contributes nothing, and takes
// nothing from its siblings. Red before 2026-12-09: the gate matched the
// constrained entry first and denied the whole request on its key, though
// the second entry authorizes.
func TestConsultGateSkipsAnEntryWithAnUnenforcedKey(t *testing.T) {
	unenforced, err := ecf.Encode(map[string]any{"substitute_types": []string{"http"}})
	if err != nil {
		t.Fatal(err)
	}
	constrained := func(g *types.GrantEntry) { g.Constraints = unenforced }

	o := New()
	alone := mkHCtxWithCap(t, nil, nil, &stubExecute{}, mkConsultCapGrants(t, constrained))
	if err := o.checkConsultGrant(alone, peerID(0xab)); err == nil {
		t.Fatal("the constrained entry alone authorized; an entry the gate cannot enforce contributes nothing")
	}
	withSibling := mkHCtxWithCap(t, nil, nil, &stubExecute{}, mkConsultCapGrants(t, constrained, nil))
	if err := o.checkConsultGrant(withSibling, peerID(0xab)); err != nil {
		t.Fatalf("a readable sibling entry was denied with the constrained one: %v", err)
	}
}

// mkConsultCapGrants is mkConsultCap with one permit-consult entry per tweak.
func mkConsultCapGrants(t *testing.T, tweaks ...func(*types.GrantEntry)) entity.Entity {
	t.Helper()
	base := mkConsultCap(t, nil)
	data, err := types.CapabilityTokenDataFromEntity(base)
	if err != nil {
		t.Fatalf("decode base cap: %v", err)
	}
	one := data.Grants[0]
	data.Grants = nil
	for _, tw := range tweaks {
		g := one
		if tw != nil {
			tw(&g)
		}
		data.Grants = append(data.Grants, g)
	}
	ent, err := data.ToEntity()
	if err != nil {
		t.Fatalf("token ToEntity: %v", err)
	}
	return ent
}
