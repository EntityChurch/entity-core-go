package protocol

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// chainFixture is a responder (local), a caller (remote) and a root the
// responder granted the caller, from which each test builds one request.
type chainFixture struct {
	t                     *testing.T
	local, remote         crypto.Keypair
	localID, remoteID     entity.Entity
	root                  types.CapabilityTokenData
	included              map[hash.Hash]entity.Entity
	author, capabilityRef hash.Hash
}

func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	local, _ := crypto.Generate()
	remote, _ := crypto.Generate()
	localID, _ := local.IdentityEntity()
	remoteID, _ := remote.IdentityEntity()
	return &chainFixture{
		t: t, local: local, remote: remote, localID: localID, remoteID: remoteID,
		root: types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/tree/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(localID.ContentHash),
			Grantee:   remoteID.ContentHash,
			CreatedAt: 1000,
		},
		included: map[hash.Hash]entity.Entity{localID.ContentHash: localID, remoteID.ContentHash: remoteID},
		author:   remoteID.ContentHash,
	}
}

func (f *chainFixture) put(e entity.Entity) { f.included[e.ContentHash] = e }

func (f *chainFixture) sign(kp crypto.Keypair, signer hash.Hash, target entity.Entity) {
	sig, err := types.SignatureData{Target: target.ContentHash, Signer: signer, Signature: kp.Sign(target.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.put(sig)
}

// capFromMap builds a capability entity whose data is m as written, so a
// member can carry bytes no typed encoder would emit.
func (f *chainFixture) capFromMap(m map[string]any) entity.Entity {
	raw, err := ecf.Encode(m)
	if err != nil {
		f.t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// rootMap is the fixture's root as a raw map, for tests that replace a member.
func (f *chainFixture) rootMap() map[string]any {
	raw, err := ecf.Encode(f.root)
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if err := ecf.Decode(raw, &m); err != nil {
		f.t.Fatal(err)
	}
	return m
}

// leaf installs capEnt, signed by the responder, as the presented capability.
func (f *chainFixture) leaf(capEnt entity.Entity) {
	f.put(capEnt)
	f.sign(f.local, f.localID.ContentHash, capEnt)
	f.capabilityRef = capEnt.ContentHash
}

func (f *chainFixture) verify() error {
	f.t.Helper()
	params, _ := ecf.Encode(map[string]string{"path": "system/tree/x"})
	paramsEnt, _ := entity.NewEntity("system/tree/get-request", cbor.RawMessage(params))
	encParams, _ := ecf.Encode(paramsEnt)
	exec, err := types.ExecuteData{
		RequestID: "r", URI: "entity://" + string(f.local.PeerID()) + "/system/tree", Operation: "get",
		Params: cbor.RawMessage(encParams), Author: f.author, Capability: f.capabilityRef,
	}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.sign(f.remote, f.remoteID.ContentHash, exec)
	return VerifyRequest(entity.NewEnvelope(exec, f.included), f.local.PeerID())
}

func unrun0x02(t *testing.T) hash.Hash {
	t.Helper()
	h, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil || h.Runs() {
		t.Fatalf("0x02 address: %v (runs %v)", err, h.Runs())
	}
	return h
}

// TestG4AnUnrunAddressIsRefusedByNameWhereItIsResolved pins -41-B G4 (DRAFT
// 5): an author, a capability, a leaf grantee or a parent under a format the
// peer does not run (0x02, Reserved, at its 65-byte width) decodes at member
// types and is refused 400 unsupported_content_hash_format at the step that
// resolves it. Before, member types failed it (a decode error, which the
// verifier answered 401) and a leaf's undecodable grantee or parent was 403.
func TestG4AnUnrunAddressIsRefusedByNameWhereItIsResolved(t *testing.T) {
	t.Run("author", func(t *testing.T) {
		f := newChainFixture(t)
		capEnt, _ := f.root.ToEntity()
		f.leaf(capEnt)
		f.author = unrun0x02(t)
		if err := f.verify(); !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
			t.Fatalf("author 0x02: %v, want unsupported_content_hash_format", err)
		}
	})
	t.Run("capability", func(t *testing.T) {
		f := newChainFixture(t)
		capEnt, _ := f.root.ToEntity()
		f.leaf(capEnt)
		f.capabilityRef = unrun0x02(t)
		if err := f.verify(); !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
			t.Fatalf("capability 0x02: %v, want unsupported_content_hash_format", err)
		}
	})
	t.Run("leaf grantee, before its comparison with the author", func(t *testing.T) {
		f := newChainFixture(t)
		m := f.rootMap()
		m["grantee"] = unrun0x02(t).Bytes()
		f.leaf(f.capFromMap(m))
		if err := f.verify(); !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
			t.Fatalf("leaf grantee 0x02: %v, want unsupported_content_hash_format (not 403: the format test precedes the comparison)", err)
		}
	})
	t.Run("parent, where collection reaches it", func(t *testing.T) {
		f := newChainFixture(t)
		m := f.rootMap()
		m["parent"] = unrun0x02(t).Bytes()
		f.leaf(f.capFromMap(m))
		if err := f.verify(); !errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
			t.Fatalf("parent 0x02: %v, want unsupported_content_hash_format (never a miss)", err)
		}
	})
	t.Run("arm (d): a candidate signature by an unrun signer is ignored", func(t *testing.T) {
		f := newChainFixture(t)
		capEnt, _ := f.root.ToEntity()
		f.leaf(capEnt)
		// A third party adds a signature over the presented capability whose
		// signer is under 0x02. signature_verifies compares, it does not
		// resolve: the honest request still verifies.
		odd, err := types.SignatureData{Target: capEnt.ContentHash, Signer: unrun0x02(t), Signature: []byte{1, 2, 3}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		f.put(odd)
		if err := f.verify(); err != nil {
			t.Fatalf("an honest request with an extra unrun-signer candidate: %v, want it to verify", err)
		}
	})
}

// TestG10ALeafGranteeThatIsNotWellFormedIs401 pins -41-C G10 (DRAFT 3) with
// go's -30-c P4 reading: a leaf grantee that is absent, ZERO_HASH, or bytes
// that do not decode as a system/hash — h'00', and h'02' too, since malformed
// wins over the format code (§4.11) — is 401 unresolvable_grantee. Before, a
// malformed grantee failed the leaf's decode and answered 403.
func TestG10ALeafGranteeThatIsNotWellFormedIs401(t *testing.T) {
	zero := make([]byte, 33)
	for name, v := range map[string]any{
		"absent":    nil,
		"ZERO_HASH": zero,
		"h'00'":     []byte{0x00},
		"h'02'":     []byte{0x02},
		"short":     append([]byte{0x00}, bytes.Repeat([]byte{1}, 10)...),
	} {
		t.Run(name, func(t *testing.T) {
			f := newChainFixture(t)
			m := f.rootMap()
			if v == nil {
				delete(m, "grantee")
			} else {
				m["grantee"] = v
			}
			f.leaf(f.capFromMap(m))
			err := f.verify()
			if !errors.Is(err, ecerrors.ErrUnresolvableGrantee) {
				t.Fatalf("leaf grantee %s: %v, want 401 unresolvable_grantee", name, err)
			}
		})
	}
}

// TestG11MintedUnderIsTestedOverTheCollectionBeforeAnyOtherLinkTest pins
// -41-C G11's order (DRAFT 3): collection, then the minted_under test over the
// whole collection, then every other link test. A leaf that has expired, under
// a parent that carries minted_under, is 403 capability_denied. Before, the
// minted_under test ran inside the per-link loop, so the leaf's own validity
// answered first: capability_expired.
func TestG11MintedUnderIsTestedOverTheCollectionBeforeAnyOtherLinkTest(t *testing.T) {
	f := newChainFixture(t)
	parent := f.root
	mu := f.localID.ContentHash
	parent.MintedUnder = &mu
	parentEnt, _ := parent.ToEntity()
	f.put(parentEnt)
	f.sign(f.local, f.localID.ContentHash, parentEnt)

	exp := uint64(2000)
	child := f.root
	child.Granter = types.SingleSigGranter(f.remoteID.ContentHash)
	child.Grantee = f.remoteID.ContentHash
	child.ExpiresAt = &exp
	p := parentEnt.ContentHash
	child.Parent = &p
	childEnt, _ := child.ToEntity()
	f.put(childEnt)
	f.sign(f.remote, f.remoteID.ContentHash, childEnt)
	f.capabilityRef = childEnt.ContentHash

	err := f.verify()
	if errors.Is(err, ecerrors.ErrCapabilityExpired) || !errors.Is(err, ecerrors.ErrCapabilityDenied) {
		t.Fatalf("expired leaf under a minted_under parent: %v, want 403 capability_denied (minted_under first)", err)
	}
}

// TestG4AddressDecodeIsScopedToTheChain pins that only the addresses G4 names
// decode under an unrun code: a capability round-trips its unrun grantee and
// parent byte-for-byte, and the strict decode elsewhere is unchanged.
func TestG4AddressDecodeIsScopedToTheChain(t *testing.T) {
	f := newChainFixture(t)
	m := f.rootMap()
	u := unrun0x02(t).Bytes()
	m["grantee"], m["parent"] = u, u
	capEnt := f.capFromMap(m)
	d, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil {
		t.Fatalf("a capability with unrun grantee and parent must decode: %v", err)
	}
	if !bytes.Equal(d.Grantee.Bytes(), u) || d.Parent == nil || !bytes.Equal(d.Parent.Bytes(), u) {
		t.Fatalf("unrun addresses did not round-trip: grantee %x parent %v", d.Grantee.Bytes(), d.Parent)
	}
	var strict struct {
		H hash.Hash `cbor:"h"`
	}
	raw, _ := ecf.Encode(map[string]any{"h": u})
	if err := ecf.Decode(raw, &strict); !errors.Is(err, hash.ErrUnknownAlgorithm) {
		t.Fatalf("a plain hash.Hash member must still refuse an unrun code: %v", err)
	}
}
