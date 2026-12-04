package handler

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestKeepStoresWhatVerifiesAndNothingElse pins system/signature:keep (core
// §6.2, post-0.8.3.30 C DRAFT 7 item 3c): the fields locate, strict
// verification admits, the identity is required and judged as carried, the
// refusals come in the ruled order, the target is held only by a binding or a
// declared retention, the identity is kept with the signature, junk at the
// pointer is replaced and a verifying occupant is left alone.
func TestKeepStoresWhatVerifiesAndNothingElse(t *testing.T) {
	local, _ := crypto.Generate()
	signer, _ := crypto.Generate()
	other, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	otherID, _ := other.IdentityEntity()

	doc, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	doc2, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x01})
	sigOver := func(kp crypto.Keypair, idHash entity.Entity, over entity.Entity) entity.Entity {
		e, _ := types.SignatureData{Target: over.ContentHash, Signer: idHash.ContentHash, Signature: kp.Sign(over.ContentHash.Bytes())}.ToEntity()
		return e
	}
	withData := func(sig entity.Entity, edit func(*types.SignatureData)) entity.Entity {
		sd, _ := types.SignatureDataFromEntity(sig)
		edit(&sd)
		e, _ := sd.ToEntity()
		return e
	}
	peerMap := func(m map[string]any) entity.Entity {
		raw, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, raw)
		return e
	}
	signerPD, _ := types.PeerDataFromEntity(signerID)
	genuine := sigOver(signer, signerID, doc)
	path := types.InvariantSignaturePath(string(signer.PeerID()), doc.ContentHash)

	// fresh is a peer that holds doc: it is bound at a path.
	fresh := func() (*HandlerContext, store.ContentStore, store.LocationIndex) {
		cs := store.NewMemoryContentStore()
		li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
		_, _ = cs.Put(doc)
		_ = li.Set("app/docs/a", doc.ContentHash)
		return &HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID()}, cs, li
	}

	t.Run("stores what verifies, with its identity", func(t *testing.T) {
		hctx, cs, li := fresh()
		got, err := hctx.KeepSignature(genuine, signerID)
		if err != nil || !got.Stored || got.Path != path {
			t.Fatalf("keep = %+v, %v; want stored at %s", got, err, path)
		}
		if h, ok := li.Get(path); !ok || h != genuine.ContentHash || !cs.Has(signerID.ContentHash) {
			t.Fatal("the signature is at its pointer and its identity is stored")
		}
		again, err := hctx.KeepSignature(genuine, signerID)
		if err != nil || again.Stored {
			t.Fatalf("a verifying occupant is left alone: %+v, %v", again, err)
		}
	})

	t.Run("refusals, in order", func(t *testing.T) {
		tampered := withData(genuine, func(sd *types.SignatureData) {
			sd.Signature = append([]byte(nil), sd.Signature...)
			sd.Signature[len(sd.Signature)-1] ^= 0x01
		})
		relabelSigner := withData(genuine, func(sd *types.SignatureData) { sd.Signer = otherID.ContentHash })
		relabelTarget := withData(genuine, func(sd *types.SignatureData) { sd.Target = doc2.ContentHash })
		// signer is the hash of the three-member map, which hashes there:
		// only the exactly-two check refuses it.
		threeMember := peerMap(map[string]any{"public_key": signerPD.PublicKey, "key_type": signerPD.KeyType, "x": 1})
		toThree := withData(genuine, func(sd *types.SignatureData) { sd.Signer = threeMember.ContentHash })
		noKeyType := peerMap(map[string]any{"public_key": signerPD.PublicKey})
		unverifiable := peerMap(map[string]any{"public_key": signerPD.PublicKey, "key_type": "ml-dsa-65"})
		toUnverifiable := withData(genuine, func(sd *types.SignatureData) { sd.Signer = unverifiable.ContentHash })
		cases := []struct {
			name string
			sig  entity.Entity
			id   entity.Entity
			want error
		}{
			{"identity has no key_type", genuine, noKeyType, ErrKeepInvalidParams},
			{"identity is not a system/peer", genuine, doc, ErrKeepInvalidParams},
			{"bytes do not verify", tampered, signerID, ErrSignatureUnverified},
			{"signer relabelled", relabelSigner, otherID, ErrSignatureUnverified},
			{"target relabelled to one not held: 400, not 404", relabelTarget, signerID, ErrSignatureUnverified},
			{"identity is not the one signer names", genuine, otherID, ErrSignatureUnverified},
			{"identity arrives with a third member (A-K40-9)", genuine, threeMember, ErrSignatureUnverified},
			{"signer is the three-member hash", toThree, threeMember, ErrSignatureUnverified},
			{"identity off signer with an unverifiable key type: hash first", genuine, unverifiable, ErrSignatureUnverified},
			{"an unverifiable key type (ML-DSA-65)", toUnverifiable, unverifiable, ErrUnsupportedKeyType},
			{"target not held", sigOver(signer, signerID, doc2), signerID, ErrTargetNotHeld},
		}
		for _, c := range cases {
			hctx, cs, li := fresh()
			if _, err := hctx.KeepSignature(c.sig, c.id); !errors.Is(err, c.want) {
				t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
			}
			if li.Has(path) || li.Has(types.InvariantSignaturePath(string(other.PeerID()), doc.ContentHash)) || cs.Has(c.id.ContentHash) && c.id.ContentHash != doc.ContentHash {
				t.Errorf("%s: a refused keep stored something", c.name)
			}
		}
	})

	t.Run("held is a binding or a declared retention, never presence", func(t *testing.T) {
		cs := store.NewMemoryContentStore()
		li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
		hctx := &HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID()}
		_, _ = cs.Put(doc)
		if _, err := hctx.KeepSignature(genuine, signerID); !errors.Is(err, ErrTargetNotHeld) {
			t.Fatalf("content-store presence alone: err = %v, want target_not_held", err)
		}
		_ = li.Set("app/docs/a", doc.ContentHash)
		_ = li.Set("app/docs/b", doc.ContentHash)
		li.Remove("app/docs/a")
		if _, err := hctx.KeepSignature(genuine, signerID); err != nil {
			t.Fatalf("bound at a second path: %v", err)
		}
		li.Remove("app/docs/b")
		li.Remove(path)
		if _, err := hctx.KeepSignature(genuine, signerID); !errors.Is(err, ErrTargetNotHeld) {
			t.Fatalf("binding deleted: err = %v, want target_not_held", err)
		}
		if err := store.Retain(cs, doc.ContentHash, "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := hctx.KeepSignature(genuine, signerID); err != nil {
			t.Fatalf("a declared retention holds: %v", err)
		}
	})

	t.Run("a target only this request carries is not held", func(t *testing.T) {
		cs := store.NewMemoryContentStore()
		li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
		ov := store.NewRequestOverlay(string(local.PeerID()))
		ov.Hold(doc)
		ov.Bind("app/docs/a", doc)
		hctx := &HandlerContext{Store: ov.Content(cs), LocationIndex: ov.Index(li), LocalPeerID: local.PeerID()}
		if _, err := hctx.KeepSignature(genuine, signerID); !errors.Is(err, ErrTargetNotHeld) {
			t.Fatalf("err = %v, want target_not_held", err)
		}
	})

	t.Run("junk at the pointer is replaced", func(t *testing.T) {
		hctx, cs, li := fresh()
		junk, _ := entity.NewEntity("app/junk", cbor.RawMessage{0x02})
		_, _ = cs.Put(junk)
		_ = li.Set(path, junk.ContentHash)
		if got, err := hctx.KeepSignature(genuine, signerID); err != nil || !got.Stored {
			t.Fatalf("keep = %+v, %v", got, err)
		}
		if h, _ := li.Get(path); h != genuine.ContentHash {
			t.Fatal("junk stayed at the pointer")
		}
	})

	t.Run("a verifying occupant of another type is left alone (F189)", func(t *testing.T) {
		hctx, cs, li := fresh()
		other, _ := entity.NewEntity("app/not-a-signature", genuine.Data)
		_, _ = cs.Put(other)
		_ = li.Set(path, other.ContentHash)
		if got, err := hctx.KeepSignature(genuine, signerID); err != nil || got.Stored {
			t.Fatalf("keep = %+v, %v; the type is not compared at a pointer", got, err)
		}
	})
}

// TestKeepCapabilityKeepsEveryLinkAndItsGranterSignatures pins companion
// DRAFT 4 item 20 (§4 "stored authority keeps its chain", "two keepers"): a
// handler that stores a delegated capability keeps every link, the identities
// they name, and each link's granter signature at its pointer, so a later
// verification reads them with nothing carried. A second keeper of the same
// chain changes nothing and is not an error. A carried signature over a link
// by someone other than its granter is not kept.
func TestKeepCapabilityKeepsEveryLinkAndItsGranterSignatures(t *testing.T) {
	local, _ := crypto.Generate()
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	c, _ := crypto.Generate()
	stranger, _ := crypto.Generate()
	aID, _ := a.IdentityEntity()
	bID, _ := b.IdentityEntity()
	cID, _ := c.IdentityEntity()
	sID, _ := stranger.IdentityEntity()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"app/x"}}}}
	root, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(aID.ContentHash), Grantee: bID.ContentHash, Grants: grants}.ToEntity()
	parent := root.ContentHash
	leaf, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(bID.ContentHash), Grantee: cID.ContentHash, Grants: grants, Parent: &parent}.ToEntity()
	carried := func(kp crypto.Keypair, id, over entity.Entity) CarriedSignature {
		sig, _ := types.SignatureData{Target: over.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(over.ContentHash.Bytes())}.ToEntity()
		return CarriedSignature{Signature: sig, Signer: id}
	}
	rootSig, leafSig, strangerSig := carried(a, aID, root), carried(b, bID, leaf), carried(stranger, sID, leaf)

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	hctx := &HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		Included: map[hash.Hash]entity.Entity{root.ContentHash: root, aID.ContentHash: aID, bID.ContentHash: bID, cID.ContentHash: cID},
		CarriedSignatures: map[hash.Hash][]CarriedSignature{
			root.ContentHash: {rootSig}, leaf.ContentHash: {strangerSig, leafSig}}}

	if err := hctx.KeepCapability(leaf, "test"); err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{root, leaf, aID, bID} {
		if !cs.Has(e.ContentHash) {
			t.Errorf("%s is not stored", e.Type)
		}
	}
	// The leaf's grantee signs no link: keep stores the identities of the
	// signers it keeps, and nothing else from included is stored (companion
	// DRAFT 5 dropped item 20's separate identity step).
	if cs.Has(cID.ContentHash) {
		t.Error("the leaf grantee's identity, carried but signing nothing, was stored")
	}
	// The stored chain is a declared retention, so each link is held (C
	// DRAFT 6) with nothing bound at any path.
	for _, l := range []entity.Entity{root, leaf} {
		if !noStoreErr(store.Retained(cs, l.ContentHash)) || !noStoreErr(store.Held(cs, li, l.ContentHash)) {
			t.Errorf("link %s is not retained, so keep would refuse its signatures", l.ContentHash)
		}
	}
	for _, k := range []struct {
		kp  crypto.Keypair
		on  entity.Entity
		sig CarriedSignature
	}{{a, root, rootSig}, {b, leaf, leafSig}} {
		if h, ok := li.Get(types.InvariantSignaturePath(string(k.kp.PeerID()), k.on.ContentHash)); !ok || h != k.sig.Signature.ContentHash {
			t.Errorf("the granter's signature over a link is not at its pointer")
		}
	}
	if li.Has(types.InvariantSignaturePath(string(stranger.PeerID()), leaf.ContentHash)) {
		t.Error("a carried signature by someone other than the link's granter was kept")
	}
	// A second keeper of the same chain: unchanged, never an error.
	if err := hctx.KeepCapability(leaf, "second"); err != nil {
		t.Fatalf("a second keeper: %v", err)
	}
	// Companion DRAFT 8 item 20: each keeper's end event releases its own
	// retention. The first ending leaves the chain held for the second (§4
	// "two keepers, one signature"); the second ending ends it, and keep then
	// refuses a signature over a link, 404 target_not_held.
	if err := hctx.ReleaseEffect("test"); err != nil {
		t.Fatal(err)
	}
	for _, l := range []entity.Entity{root, leaf} {
		if !noStoreErr(store.Held(cs, li, l.ContentHash)) {
			t.Fatalf("one keeper ended: link %s is no longer held for the other", l.ContentHash)
		}
	}
	if err := hctx.ReleaseEffect("second"); err != nil {
		t.Fatal(err)
	}
	for _, l := range []entity.Entity{root, leaf} {
		if noStoreErr(store.Held(cs, li, l.ContentHash)) {
			t.Fatalf("every keeper ended: link %s is still held", l.ContentHash)
		}
	}
	if _, err := hctx.KeepSignature(leafSig.Signature, leafSig.Signer); !errors.Is(err, ErrTargetNotHeld) {
		t.Fatalf("keep over a released link = %v, want ErrTargetNotHeld", err)
	}
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
