package capability

import (
	"bytes"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -41-B G4 (DRAFT 6) inside the chain: an interior link's granter or grantee
// under a format this peer does not run is 400 unsupported_content_hash_format
// (ErrUnsupportedContentHashFormat), never compared or resolved. The walk runs
// leaf first and the leaf's step reads its parent's grantee (linkage) and
// granter (attenuation frame), so both answered 403 before the interior
// link's own format test (go's G4-a (f) and (g) rows found it).
func TestG4InteriorAddressUnderAnUnrunFormatIsNamed(t *testing.T) {
	reserved, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil {
		t.Fatal(err)
	}
	for _, arm := range []struct {
		name string
		edit func(root *types.CapabilityTokenData)
	}{
		{"interior granter", func(r *types.CapabilityTokenData) { r.Granter = types.SingleSigGranter(reserved) }},
		{"interior grantee", func(r *types.CapabilityTokenData) { r.Grantee = reserved }},
	} {
		t.Run(arm.name, func(t *testing.T) {
			minter, delegate, leaf := newSigner(t), newSigner(t), newSigner(t)
			grants := []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"/" + string(minter.kp.PeerID()) + "/system/tree/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}}
			exp := FreshnessNow() + 3_600_000
			rd := types.CapabilityTokenData{
				Grants: grants, Granter: types.SingleSigGranter(minter.identity.ContentHash),
				Grantee: delegate.identity.ContentHash, CreatedAt: FreshnessNow(), ExpiresAt: &exp,
			}
			arm.edit(&rd)
			root, err := rd.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			child, err := types.CapabilityTokenData{
				Grants: grants, Granter: types.SingleSigGranter(delegate.identity.ContentHash),
				Grantee: leaf.identity.ContentHash, Parent: &root.ContentHash,
				CreatedAt: FreshnessNow(), ExpiresAt: &exp,
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			included := map[hash.Hash]entity.Entity{root.ContentHash: root, child.ContentHash: child}
			for _, s := range []signer{minter, delegate, leaf} {
				included[s.identity.ContentHash] = s.identity
			}
			signSingle(t, root.ContentHash, minter, included)
			signSingle(t, child.ContentHash, delegate, included)

			err = VerifyChain(child, included, minter.kp.PeerID())
			if !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
				t.Fatalf("%s under 0x02: got %v, want ErrUnsupportedContentHashFormat (400, named)", arm.name, err)
			}
		})
	}
}

// -41-B G4 (DRAFT 7, arm h; arch -30-n A-30i-2): every signer a multi-granter
// lists is tested, threshold met or not. M4's count returns once the
// threshold verifies, so a test made only where a signer is looked up refused
// the root with the unrun signer listed first and admitted it listed last:
// one input, two answers, by list order.
func TestG4EveryListedSignerIsTestedThresholdMetOrNot(t *testing.T) {
	reserved, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"first", "last"} {
		t.Run(at, func(t *testing.T) {
			a, b, grantee := newSigner(t), newSigner(t), newSigner(t)
			listed := []hash.Hash{a.identity.ContentHash, b.identity.ContentHash}
			if at == "first" {
				listed = append([]hash.Hash{reserved}, listed...)
			} else {
				listed = append(listed, reserved)
			}
			capData := types.CapabilityTokenData{
				Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Resources:  types.CapabilityScope{Include: []string{"system/tree/*"}},
					Operations: types.CapabilityScope{Include: []string{"get"}},
				}},
				Granter:   types.MultiSigGranter(types.MultiGranter{Signers: listed, Threshold: 2}),
				Grantee:   grantee.identity.ContentHash,
				CreatedAt: 1000,
			}
			capEnt, err := capData.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			included := map[hash.Hash]entity.Entity{
				capEnt.ContentHash:           capEnt,
				a.identity.ContentHash:       a.identity,
				b.identity.ContentHash:       b.identity,
				grantee.identity.ContentHash: grantee.identity,
			}
			signSingle(t, capEnt.ContentHash, a, included)
			signSingle(t, capEnt.ContentHash, b, included)

			err = VerifyChain(capEnt, included, a.kp.PeerID())
			if !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
				t.Fatalf("2-of-3 root, threshold met by a and b, an unrun-format signer listed %s: got %v, want ErrUnsupportedContentHashFormat", at, err)
			}
		})
	}
}
