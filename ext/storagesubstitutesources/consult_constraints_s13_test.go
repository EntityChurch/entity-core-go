package storagesubstitutesources

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConsultConstraintsFailClosed_K29 (core rev 3 S-13, SUBSTITUTE 1.6 §8):
// the consult's constraints are enforced or refused, never skipped.
// `source_peer_id` and `substitute_types` are declared and enforced; any
// other key is refused. Until 2026-10-06 unknown keys passed through, so a
// consult-cap narrowed by them was as wide as one without.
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
		typ     string
		deny    bool
	}{
		{"no constraints", nil, src, "http", false},
		{"source_peer_id matches", enc(map[string]any{"source_peer_id": src}), src, "http", false},
		{"source_peer_id differs", enc(map[string]any{"source_peer_id": src}), other, "http", true},
		{"substitute_types holds the type", enc(map[string]any{"substitute_types": []string{"http"}}), src, "http", false},
		{"substitute_types lacks the type", enc(map[string]any{"substitute_types": []string{"http"}}), src, "ipfs", true},
		{"substitute_types empty admits no type", enc(map[string]any{"substitute_types": []string{}}), src, "http", true},
		{"an undefined key denies", enc(map[string]any{"region": "eu"}), src, "http", true},
	} {
		err := enforceConsultConstraints(tc.raw, tc.claimed, tc.typ)
		if tc.deny != (err != nil) {
			t.Errorf("%s: err = %v, want deny=%v", tc.name, err, tc.deny)
		}
	}
}

// TestConsultGateSkipsAnEntryWithAnUnenforcedKey (§5.6): an entry carrying a
// constraint key the consult does not declare contributes nothing, and takes
// nothing from its siblings. Red before 2026-12-09: the gate matched the
// constrained entry first and denied the whole request on its key, though
// the second entry authorizes.
func TestConsultGateSkipsAnEntryWithAnUnenforcedKey(t *testing.T) {
	unenforced, err := ecf.Encode(map[string]any{"region": "eu"})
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

// SUB-P-1 (SUBSTITUTE 1.6 §8; core -P DRAFT 3): an entry for publisher A does
// not hide one for publisher B. A consult for B's content reaches B's
// sources in either order. Control: B's entry removed → not consulted.
// Mutation: authorize by the first passing entry → the A-first arm is
// disabled, red.
func TestSUBP1_AnEntryForOnePublisherDoesNotHideAnother(t *testing.T) {
	a, b := peerID(0xaa), peerID(0xbb)
	forPub := func(p hash.Hash) func(*types.GrantEntry) {
		raw, err := ecf.Encode(map[string]any{"source_peer_id": p})
		if err != nil {
			t.Fatal(err)
		}
		return func(g *types.GrantEntry) { g.Constraints = raw }
	}
	for name, tc := range map[string]struct {
		tweaks []func(*types.GrantEntry)
		want   bool
	}{
		"A then B":         {[]func(*types.GrantEntry){forPub(a), forPub(b)}, true},
		"B then A":         {[]func(*types.GrantEntry){forPub(b), forPub(a)}, true},
		"control: A alone": {[]func(*types.GrantEntry){forPub(a)}, false},
	} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		publishSource(t, cs, li, mkSrc(t, "b-mirror", b, 10))
		exec := &stubExecute{}
		res := New().Consult(context.Background(), mkHCtxWithCap(t, cs, li, exec, mkConsultCapGrants(t, tc.tweaks...)), peerID(0xcd), b)
		if consulted := len(exec.calls) > 0; consulted != tc.want {
			t.Errorf("%s: consulted=%v (outcome %v, %q), want %v", name, consulted, res.Outcome, res.LastError, tc.want)
		}
	}
}

// SUB-P-2: substitute_types admits only the types it names, per source. A
// chain holding an http source and another: only the http source is
// consulted. Mutation: judge the consult once, ignoring each source's type
// → both consulted, red.
func TestSUBP2_EachSourceIsItsOwnAccess(t *testing.T) {
	claimed := peerID(0xab)
	raw, err := ecf.Encode(map[string]any{"substitute_types": []string{"http"}})
	if err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	publishSource(t, cs, li, mkSrc(t, "web", claimed, 10))
	other := mkSrc(t, "elsewhere", claimed, 20)
	other.SubstituteType = "ipfs"
	publishSource(t, cs, li, other)
	exec := &stubExecute{}
	New().Consult(context.Background(), mkHCtxWithCap(t, cs, li, exec, mkConsultCapGrants(t, func(g *types.GrantEntry) { g.Constraints = raw })), peerID(0xcd), claimed)
	for _, c := range exec.calls {
		if c.uri != "system/substitute/http" {
			t.Errorf("SUB-P-2: consulted %s, which substitute_types does not name", c.uri)
		}
	}
	if len(exec.calls) != 1 {
		t.Errorf("SUB-P-2: %d sources consulted, want 1 (the http source)", len(exec.calls))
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
