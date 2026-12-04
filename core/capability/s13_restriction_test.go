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

func TestVerifyChainDeniesUnknownCaveat_K29(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	localKP, _ := crypto.Generate()
	granteeKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	granteeID, _ := granteeKP.IdentityEntity()
	depth := uint64(3)
	td := types.CapabilityTokenData{
		Grants:            []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}},
		Granter:           types.SingleSigGranter(localID.ContentHash),
		Grantee:           granteeID.ContentHash,
		CreatedAt:         now - 1000,
		ExpiresAt:         &exp,
		DelegationCaveats: &types.DelegationCaveats{MaxDelegationDepth: &depth},
	}
	// Both links signed by the granter; they differ only in one caveat field.
	for _, tc := range []struct {
		name    string
		extra   string
		wantErr bool
	}{
		{"known caveats only (positive control)", "", false},
		{"an unknown caveat", "max_fanout", true},
	} {
		var link entity.Entity
		if tc.extra == "" {
			link, _ = td.ToEntity()
		} else {
			link = withExtraCaveat(t, td, tc.extra)
		}
		sig := signCap(t, localKP, link, localID.ContentHash)
		included := map[hash.Hash]entity.Entity{localID.ContentHash: localID, granteeID.ContentHash: granteeID, sig.ContentHash: sig, link.ContentHash: link}
		err := VerifyChain(link, included, localKP.PeerID())
		if tc.wantErr && (err == nil || !errors.Is(err, ecerrors.ErrCapabilityDenied)) {
			t.Errorf("%s: want a capability denial, got %v", tc.name, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
