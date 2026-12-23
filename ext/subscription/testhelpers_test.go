package subscription

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// registerTestSub registers d as subscribe would have armed it. A test that
// does not name a disclosure level gets `hashes`: these tests model a
// subscriber that may read what it watches. One that names no subscriber
// capability gets a live one, held in the engine's store with its issuance
// record, so delivery-time liveness passes.
func registerTestSub(t *testing.T, e *Engine, d types.SubscriptionData) {
	t.Helper()
	if d.Disclosure == "" {
		d.Disclosure = types.SubscriptionDisclosureHashes
	}
	if d.SubscriberCapability.IsZero() {
		d.SubscriberCapability = MintSubscriberCap(t, e.store, e.locationIndex, d.SubscriberIdentity, []string{"*"}, "get").ContentHash
	}
	// A local delivery is live only while its deliver token is (liveAtDelivery):
	// a stored token named here is a root this peer issued, so it carries the
	// issuance record the peer writes for one (core -K K3).
	if tok, ok := e.store.Get(d.DeliverToken); ok && !d.DeliverToken.IsZero() {
		if !capability.HoldsIssuanceRecord(e.locationIndex, tok.ContentHash) {
			if err := capability.RecordIssuance(e.store, e.locationIndex.Set, tok); err != nil {
				t.Fatal(err)
			}
		}
	}
	bindTestSubRecord(t, e, d)
	e.Register(d)
}

// bindTestSubRecord binds d at system/subscription/{id} as subscribe does: its
// retention generation under the delivery authority and the written mark on
// the record, so the delivery-time proof (recordArmed) reads it as armed.
func bindTestSubRecord(t *testing.T, e *Engine, d types.SubscriptionData) {
	t.Helper()
	if e.store == nil || e.locationIndex == nil {
		t.Fatal("rig: registerTestSub needs an engine with a store and a tree")
	}
	ent, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.store.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	path := handlerPattern + "/" + d.SubscriptionID
	ret, err := handler.BeginBoundRetentionIn(e.store, e.locationIndex, e.localPeer, path, handler.DeliveryAuthority(d.DeliverToken, d.SubscriberCapability))
	if err != nil {
		t.Fatal(err)
	}
	// subscribe keeps the deliver token's and the subscriber capability's
	// chains under the generation; a generation retaining nothing is none.
	for _, kept := range []hash.Hash{d.DeliverToken, d.SubscriberCapability} {
		if !kept.IsZero() {
			if err := store.Retain(store.DurableContent(e.store), kept, ret.Effect()); err != nil {
				t.Fatal(err)
			}
		}
	}
	mark, err := handler.BeginWrittenRecordIn(e.store, e.locationIndex, e.localPeer, path, h)
	if err != nil {
		t.Fatal(err)
	}
	e.locationIndex.Set(path, h)
	if err := mark.Bound(); err != nil {
		t.Fatal(err)
	}
	if err := ret.Bound(); err != nil {
		t.Fatal(err)
	}
}

// MintSubscriberCap mints the capability a subscriber carries into subscribe:
// a root by identity, `subscribe` on system/subscription over resources, and
// treeOps (get, list, …) on system/tree over the same resources. It is put in
// cs and, as the peer does for every root it issues (core -K K3), its issuance
// record is bound in li. Exported for the external integration tests.
func MintSubscriberCap(t *testing.T, cs store.ContentStore, li store.LocationIndex, identity hash.Hash, resources []string, treeOps ...string) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: []string{"subscribe", "unsubscribe"}},
	}}
	if len(treeOps) > 0 {
		grants = append(grants, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: resources},
			Operations: types.CapabilityScope{Include: treeOps},
		})
	}
	ent, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(identity),
		Grantee:   identity,
		CreatedAt: now,
		ExpiresAt: &expires,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if cs != nil && li != nil {
		if err := capability.RecordIssuance(cs, li.Set, ent); err != nil {
			t.Fatal(err)
		}
	}
	return ent
}

// signHeld signs c as its granter kp (whose identity is granterID) and binds
// the signature at its invariant pointer (core §3.5), with the identity, as
// subscribe keeps a carried chain (KeepCapability) and as a peer holds a root
// it issued. A loading engine re-verifies a stored subscriber capability from
// exactly these (A-67 DRAFT 3 Amendment 2 §14.1).
func signHeld(t *testing.T, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, granterID, c entity.Entity) {
	t.Helper()
	sig, err := types.SignatureData{
		Target: c.ContentHash, Signer: granterID.ContentHash, Signature: kp.Sign(c.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{c, granterID, sig} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := li.Set(types.InvariantSignaturePath(string(kp.PeerID()), c.ContentHash), sig.ContentHash); err != nil {
		t.Fatal(err)
	}
}

// signFor is kp's signature over c, as the identity granterID (core §3.5).
func signFor(t *testing.T, kp crypto.Keypair, granterID, c entity.Entity) entity.Entity {
	t.Helper()
	sig, err := types.SignatureData{
		Target: c.ContentHash, Signer: granterID.ContentHash, Signature: kp.Sign(c.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// MintDeliveryToken mints a deliver_token: a root by kp (whose identity is
// granterID) granting grantee `receive` (deliverOp) on deliverURI on the
// system/inbox handler (the handler an arrival there resolves to), signed by
// kp. It is one kp's peer minted for grantee, which is what subscribe's
// provenance check asks of a token whose inbox is on kp's peer
// (deliver-token DRAFT 2 §2). With cs and li it is also held as
// HoldDeliveryToken holds it.
//
// It returns the token and the included a subscribe carries it in: the
// token, its signature, and the granter and grantee identities. Exported for
// the external integration tests.
func MintDeliveryToken(t *testing.T, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, granterID, grantee entity.Entity, deliverURI, deliverOp string) (entity.Entity, map[hash.Hash]entity.Entity) {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000 // 1 hour
	return HoldDeliveryToken(t, cs, li, kp, granterID, grantee, types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{deliverURI}},
			Operations: types.CapabilityScope{Include: []string{deliverOp}},
		}},
		CreatedAt: now,
		ExpiresAt: &expires,
	})
}

// HoldDeliveryToken is MintDeliveryToken over grants and interval the caller
// writes (d's granter and grantee are set here). With cs and li the root is
// held as a peer holds one it issued — signature bound at its invariant
// pointer, both identities stored, its issuance record bound (core -K K3) —
// which is what this peer's dispatch chain checks on a local arrival
// (deliver-token DRAFT 2 §2.4). Exported for the external tests.
func HoldDeliveryToken(t *testing.T, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, granterID, grantee entity.Entity, d types.CapabilityTokenData) (entity.Entity, map[hash.Hash]entity.Entity) {
	t.Helper()
	d.Granter = types.SingleSigGranter(granterID.ContentHash)
	d.Grantee = grantee.ContentHash
	tok, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig := signFor(t, kp, granterID, tok)
	if cs != nil && li != nil {
		signHeld(t, cs, li, kp, granterID, tok)
		if _, err := cs.Put(grantee); err != nil {
			t.Fatal(err)
		}
		if err := capability.RecordIssuance(cs, li.Set, tok); err != nil {
			t.Fatal(err)
		}
	}
	return tok, map[hash.Hash]entity.Entity{
		tok.ContentHash: tok, sig.ContentHash: sig,
		granterID.ContentHash: granterID, grantee.ContentHash: grantee,
	}
}

// DelegateDeliveryToken re-attenuates parent, held by the identity
// granterID (kp), to grantee: parent's grants and interval, signed by kp. With cs and li its signature is bound at its invariant pointer and both
// identities are stored, as a peer holds a link it received (a delegated link
// has no issuance record of its own: the root's is the one checked). It
// returns the link and its signature. Exported for the external tests.
func DelegateDeliveryToken(t *testing.T, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, granterID, grantee, parent entity.Entity) (entity.Entity, entity.Entity) {
	t.Helper()
	pd, err := types.CapabilityTokenDataFromEntity(parent)
	if err != nil {
		t.Fatal(err)
	}
	parentHash := parent.ContentHash
	link, err := types.CapabilityTokenData{
		Grants:    pd.Grants,
		Granter:   types.SingleSigGranter(granterID.ContentHash),
		Grantee:   grantee.ContentHash,
		Parent:    &parentHash,
		CreatedAt: pd.CreatedAt,
		ExpiresAt: pd.ExpiresAt,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if cs != nil && li != nil {
		signHeld(t, cs, li, kp, granterID, link)
		if _, err := cs.Put(grantee); err != nil {
			t.Fatal(err)
		}
	}
	return link, signFor(t, kp, granterID, link)
}

// remoteInboxToken is a subscriber on another peer naming its own inbox
// there: deliverURI is entity://{subscriber peer}/system/inbox/{name}, and
// the token is a root the subscriber (subKP, subID) minted for the local peer
// (localID) over it — the self-delivery shape deliver-token DRAFT 2 §2
// accepts. It returns the uri, the token, and the included it rides in.
func remoteInboxToken(t *testing.T, subKP crypto.Keypair, subID, localID entity.Entity, name string) (string, entity.Entity, map[hash.Hash]entity.Entity) {
	t.Helper()
	deliverURI := entity.Scheme + string(subKP.PeerID()) + "/system/inbox/" + name
	tok, included := MintDeliveryToken(t, nil, nil, subKP, subID, localID, deliverURI, "receive")
	return deliverURI, tok, included
}

// setupSigningEngine is setupEngine with the local keypair, for tests that
// restart an engine over records whose capabilities must verify.
func setupSigningEngine(t *testing.T) (store.ContentStore, store.LocationIndex, crypto.Keypair, entity.Entity) {
	t.Helper()
	engine, kp, identity := setupTestEngine(t)
	return engine.store, engine.locationIndex, kp, identity
}

// armAsSubscribed gives a record bound at path by hand the proof subscribe
// leaves (binding-admission §20.1, §24.1): a generation under its delivery
// authority, and the written mark on the record. A test that plants a record
// to exercise Load's re-decision calls it, so that what fails is the
// re-decision and not the proof.
func armAsSubscribed(t *testing.T, cs store.ContentStore, local crypto.PeerID, path string, ent entity.Entity) {
	t.Helper()
	d, err := types.SubscriptionDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	abs := capability.Canonicalize(path, local)
	durable := store.DurableContent(cs)
	if err := store.Retain(durable, d.DeliverToken, store.BoundEffect(abs, handler.DeliveryAuthority(d.DeliverToken, d.SubscriberCapability))); err != nil {
		t.Fatal(err)
	}
	if err := store.Retain(durable, ent.ContentHash, store.WrittenEffect(abs, ent.ContentHash)); err != nil {
		t.Fatal(err)
	}
}
