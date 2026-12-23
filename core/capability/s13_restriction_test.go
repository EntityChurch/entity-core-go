package capability

import (
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core rev 3 S-13 (K-29): a delegation caveat the verifier does not implement
// denies. Typed decoding drops an unknown key silently, so before S-13 a
// delegator's `max_fanout` (say) was enforced nowhere and the link was as wide
// as one without it.

func withExtraCaveat(t *testing.T, td types.CapabilityTokenData, key string) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(td)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	cav, _ := m["delegation_caveats"].(map[any]any)
	if cav == nil {
		cav = map[any]any{}
	}
	cav[key] = uint64(1)
	m["delegation_caveats"] = cav
	data, err := ecf.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestUnknownDelegationCaveat_K29(t *testing.T) {
	depth := uint64(2)
	td := types.CapabilityTokenData{CreatedAt: 1, DelegationCaveats: &types.DelegationCaveats{MaxDelegationDepth: &depth}}
	known, _ := td.ToEntity()
	if k := UnknownDelegationCaveat(known); k != "" {
		t.Fatalf("known caveats only: got %q", k)
	}
	none, _ := types.CapabilityTokenData{CreatedAt: 1}.ToEntity()
	if k := UnknownDelegationCaveat(none); k != "" {
		t.Fatalf("no caveats: got %q", k)
	}
	if k := UnknownDelegationCaveat(withExtraCaveat(t, td, "max_fanout")); k != "max_fanout" {
		t.Fatalf("unknown caveat: got %q, want max_fanout", k)
	}
}

// withCaveatsValue replaces the token's delegation_caveats with v, raw.
func withCaveatsValue(t *testing.T, td types.CapabilityTokenData, v any) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(td)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["delegation_caveats"] = v
	data, err := ecf.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestVerifyChain_CaveatBindsDelegationFromItsCarrier_K1 is core -K K1 and
// its §6 rows CAV-CARRIER-1 and -2: a caveat the verifier cannot read (unknown,
// a non-map, a mistyped known key) admits its carrier presented alone and
// denies a child delegated from it, 403 capability_denied. Before K1 go
// refused the carrier for its own caveats: the unknown key in the per-link
// loop, the other two at the typed decode.
func TestVerifyChain_CaveatBindsDelegationFromItsCarrier_K1(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	localKP, _ := crypto.Generate()
	granteeKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	granteeID, _ := granteeKP.IdentityEntity()
	depth := uint64(3)
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	td := types.CapabilityTokenData{
		Grants:            grants,
		Granter:           types.SingleSigGranter(localID.ContentHash),
		Grantee:           granteeID.ContentHash,
		CreatedAt:         now - 1000,
		ExpiresAt:         &exp,
		DelegationCaveats: &types.DelegationCaveats{MaxDelegationDepth: &depth},
	}
	known, _ := td.ToEntity()
	for _, tc := range []struct {
		name    string
		carrier entity.Entity
		unread  bool
	}{
		{"known caveats only (control)", known, false},
		{"an unknown caveat", withExtraCaveat(t, td, "max_fanout"), true},
		{"caveats not a map", withCaveatsValue(t, td, uint64(5)), true},
		{"no_delegation: 1", withCaveatsValue(t, td, map[string]any{"no_delegation": uint64(1)}), true},
	} {
		if got := UnknownDelegationCaveat(tc.carrier) != ""; got != tc.unread {
			t.Errorf("%s: UnknownDelegationCaveat reports unread=%v, want %v", tc.name, got, tc.unread)
		}
		sig := signCap(t, localKP, tc.carrier, localID.ContentHash)
		included := map[hash.Hash]entity.Entity{localID.ContentHash: localID, granteeID.ContentHash: granteeID, sig.ContentHash: sig, tc.carrier.ContentHash: tc.carrier}
		if err := VerifyChain(tc.carrier, included, localKP.PeerID()); err != nil {
			t.Errorf("%s: the carrier presented alone: %v, want admitted (CAV-CARRIER-1/2)", tc.name, err)
		}

		parent := tc.carrier.ContentHash
		child, err := types.CapabilityTokenData{
			Grants:    grants,
			Granter:   types.SingleSigGranter(granteeID.ContentHash),
			Grantee:   granteeID.ContentHash,
			Parent:    &parent,
			CreatedAt: now - 500,
			ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		csig := signCap(t, granteeKP, child, granteeID.ContentHash)
		included[csig.ContentHash] = csig
		included[child.ContentHash] = child
		err = VerifyChain(child, included, localKP.PeerID())
		if tc.unread && (err == nil || !errors.Is(err, ecerrors.ErrCapabilityDenied)) {
			t.Errorf("%s: a child delegated from the carrier: %v, want a capability denial", tc.name, err)
		}
		if !tc.unread && err != nil {
			t.Errorf("%s: a child delegated from the carrier: %v, want admitted", tc.name, err)
		}
	}
}

// TestDelegationCaveats_UnreadNeverReEncodes: a decoded value carrying what
// this verifier could not read is never re-encoded, which would drop it.
func TestDelegationCaveats_UnreadNeverReEncodes(t *testing.T) {
	if _, err := ecf.Encode(types.DelegationCaveats{Unread: "max_fanout"}); err == nil {
		t.Fatal("encoded a delegation_caveats value with an unread key")
	}
	no := true
	if _, err := ecf.Encode(types.DelegationCaveats{NoDelegation: &no}); err != nil {
		t.Fatal(err)
	}
}

// TestFindMatchingGrantForHandler_SkipsUndeclaredEntry_K29 pins core rev 4
// S-13's constraint half: an entry carrying a key the target handler does not
// declare is SKIPPED (the next entry may authorize), never ignored and never a
// deny of the whole request. Rev 3 go denied the request; rev 4 corrected it.
func TestFindMatchingGrantForHandler_SkipsUndeclaredEntry_K29(t *testing.T) {
	local := testPeerID
	enc := func(m map[string]any) cbor.RawMessage {
		b, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plain := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
		Operations: types.CapabilityScope{Include: []string{"find"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
	}
	withKey := func(k string) types.GrantEntry {
		g := plain
		g.Constraints = enc(map[string]any{k: uint64(1)})
		return g
	}
	now := uint64(time.Now().UnixMilli())
	exec := types.ExecuteData{Operation: "find"}
	for _, tc := range []struct {
		name     string
		grants   []types.GrantEntry
		declared []string
		wantOK   bool
		wantKey  string // the constraint key on the entry that authorized, "" = none
	}{
		{"lone undeclared entry → no entry authorizes", []types.GrantEntry{withKey("region")}, []string{"max_results"}, false, ""},
		{"undeclared entry beside a plain one → the plain one authorizes", []types.GrantEntry{withKey("region"), plain}, []string{"max_results"}, true, ""},
		{"declared key → that entry authorizes", []types.GrantEntry{withKey("max_results")}, []string{"max_results"}, true, "max_results"},
		{"handler declares none, nil", []types.GrantEntry{withKey("max_results")}, nil, false, ""},
		{"unreadable constraints entry skipped, sibling authorizes", []types.GrantEntry{{Handlers: plain.Handlers, Operations: plain.Operations, Resources: plain.Resources, Constraints: cbor.RawMessage{0x01}}, plain}, []string{"max_results"}, true, ""},
	} {
		td := types.CapabilityTokenData{Grants: tc.grants, CreatedAt: now - 1000}
		g, ok := FindMatchingGrantForHandler(exec, td, "system/query", local, local, tc.declared)
		if ok != tc.wantOK {
			t.Errorf("%s: permitted=%v, want %v", tc.name, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		got := ""
		if len(g.Constraints) > 0 {
			var m map[string]any
			_ = cbor.Unmarshal(g.Constraints, &m)
			for k := range m {
				got = k
			}
		}
		if got != tc.wantKey {
			t.Errorf("%s: authorizing entry carries %q, want %q", tc.name, got, tc.wantKey)
		}
	}
	// Without the handler (FindMatchingGrant), constraints are the caller's to
	// interpret: the lone entry matches and is returned for the caller to read.
	if _, ok := FindMatchingGrant(exec, types.CapabilityTokenData{Grants: []types.GrantEntry{withKey("region")}, CreatedAt: now - 1000}, "system/query", local, local); !ok {
		t.Error("FindMatchingGrant must leave constraints to its caller")
	}
}
