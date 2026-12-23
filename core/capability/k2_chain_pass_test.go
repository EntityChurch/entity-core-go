package capability

import (
	"bytes"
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

// Core -K K2: the chain step runs §5.5's passes in order. The structural pass
// (type, M3, NEVER_MATCH) over every link, then the address-format pass over
// every link, then the root's trust, then link by link from the leaf. Go ran
// M3 and NEVER_MATCH in the per-link loop, after the format pass, and the
// root's trust at the root's own step, after every other link's tests.

func k2Grants() []types.GrantEntry {
	return []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
}

// k2Entity encodes td, then applies edit to its raw map: for a field the typed
// encoding refuses or cannot carry.
func k2Entity(t *testing.T, td types.CapabilityTokenData, edit func(m map[string]any)) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(td)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		var m map[string]any
		if err := cbor.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		if raw, err = ecf.Encode(m); err != nil {
			t.Fatal(err)
		}
	}
	e, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestVerifyChain_StructuralPassPrecedesFormatPass_K2 is -K §6 CHAIN-PASS-1: a
// leaf whose single-sig granter is under a format this peer does not run,
// beneath a multi-granter root with threshold 1 (M3), is 403
// capability_denied, the structural pass. The control, the root made valid,
// is 400 unsupported_content_hash_format, the format pass.
func TestVerifyChain_StructuralPassPrecedesFormatPass_K2(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	localKP, _ := crypto.Generate()
	otherKP, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	otherID, _ := otherKP.IdentityEntity()
	clientID, _ := clientKP.IdentityEntity()
	unrun, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		threshold uint64
		want      error
		notWant   error
	}{
		{"root threshold 1 (CHAIN-PASS-1)", 1, ecerrors.ErrCapabilityDenied, ecerrors.ErrUnsupportedContentHashFormat},
		{"root made valid (control)", 2, ecerrors.ErrUnsupportedContentHashFormat, nil},
	} {
		root := k2Entity(t, types.CapabilityTokenData{
			Grants:    k2Grants(),
			Granter:   types.MultiSigGranter(types.MultiGranter{Signers: []hash.Hash{localID.ContentHash, otherID.ContentHash}, Threshold: 2}),
			Grantee:   clientID.ContentHash,
			CreatedAt: now - 1000,
			ExpiresAt: &exp,
		}, func(m map[string]any) {
			g := m["granter"].(map[any]any)
			g["threshold"] = tc.threshold
		})
		parent := root.ContentHash
		leaf := k2Entity(t, types.CapabilityTokenData{
			Grants:    k2Grants(),
			Granter:   types.SingleSigGranter(clientID.ContentHash),
			Grantee:   clientID.ContentHash,
			Parent:    &parent,
			CreatedAt: now - 500,
			ExpiresAt: &exp,
		}, func(m map[string]any) { m["granter"] = unrun.Bytes() })
		included := map[hash.Hash]entity.Entity{localID.ContentHash: localID, otherID.ContentHash: otherID, clientID.ContentHash: clientID, root.ContentHash: root, leaf.ContentHash: leaf}
		err := VerifyChain(leaf, included, localKP.PeerID())
		if !errors.Is(err, tc.want) || (tc.notWant != nil && errors.Is(err, tc.notWant)) {
			t.Errorf("%s: %v, want %v (and not %v)", tc.name, err, tc.want, tc.notWant)
		}
	}
}

// TestVerifyChain_RootTrustPrecedesThePerLinkTests_K2: a link granted by a
// peer that is not this one, whose grantee does not resolve, is refused for
// its root's trust (403 capability_denied), never for its grantee
// (unresolvable_grantee), which the per-link loop tests after it.
func TestVerifyChain_RootTrustPrecedesThePerLinkTests_K2(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	localKP, _ := crypto.Generate()
	strangerKP, _ := crypto.Generate()
	absentKP, _ := crypto.Generate()
	strangerID, _ := strangerKP.IdentityEntity()
	absentID, _ := absentKP.IdentityEntity()
	link := k2Entity(t, types.CapabilityTokenData{
		Grants:    k2Grants(),
		Granter:   types.SingleSigGranter(strangerID.ContentHash),
		Grantee:   absentID.ContentHash,
		CreatedAt: now - 1000,
		ExpiresAt: &exp,
	}, nil)
	sig := signCap(t, strangerKP, link, strangerID.ContentHash)
	included := map[hash.Hash]entity.Entity{strangerID.ContentHash: strangerID, sig.ContentHash: sig, link.ContentHash: link}
	err := VerifyChain(link, included, localKP.PeerID())
	if !errors.Is(err, ecerrors.ErrCapabilityDenied) || errors.Is(err, ecerrors.ErrUnresolvableGrantee) {
		t.Fatalf("an untrusted root whose grantee does not resolve: %v, want the root's trust (capability_denied), not unresolvable_grantee", err)
	}
}
