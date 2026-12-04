package subscription

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// Re-decide at load — A-67 DRAFT 3 Amendment 2 §14.1 (arch
// ROUTING-2026-11-21-r §4): a stored record is armed only if its stored
// capability is held, decodes, verifies and is live; its leaf grantee equals
// subscriber_identity; it grants subscribe over the record's pattern; and the
// pattern is absolute. If any fails, nothing is armed. Each case below plants
// a record failing exactly one of these, beside a control that is armed. The
// grantee, subscribe and absolute-pattern cases are stored_verdict_load_test.go's.

// subscribeGrant is a subscribe grant over the whole local peer.
func subscribeGrant() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"subscribe"}},
	}}
}

// mintCap builds a capability from granter to grantee with a subscribe grant,
// live for an hour unless edit changes it, and puts it in r's store. It is
// neither signed nor recorded: each case says which it gets.
func mintCap(t *testing.T, r *leanRig, granter, grantee hash.Hash, edit func(*types.CapabilityTokenData)) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	d := types.CapabilityTokenData{
		Grants: subscribeGrant(), Granter: types.SingleSigGranter(granter), Grantee: grantee,
		CreatedAt: now - 1, ExpiresAt: &exp,
	}
	if edit != nil {
		edit(&d)
	}
	c, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.engine.store.Put(c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoadRedecide_EachFailedConditionArmsNothing(t *testing.T) {
	r := newLeanRig(t)
	subscriber := attackerIdentity(t, r)

	// Control: signed by this peer, its issuance record held, live, granting
	// subscribe over the pattern to the record's subscriber.
	control := mintCap(t, r, r.identity.ContentHash, subscriber, nil)
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, control)
	r.record(t, control)
	plantSlot(t, r, "sub-control", subscriber, control.ContentHash, types.SubscriptionDisclosureEvent)

	// Does not decode: the named entity is held, and is no capability.
	junkRaw, _ := ecf.Encode("not a capability")
	junk, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(junkRaw))
	if err != nil {
		t.Fatal(err)
	}
	r.engine.store.Put(junk)
	plantSlot(t, r, "sub-undecodable", subscriber, junk.ContentHash, types.SubscriptionDisclosureEvent)

	// Does not verify (1): no signature by its granter is held.
	unsigned := mintCap(t, r, r.identity.ContentHash, subscriber, func(d *types.CapabilityTokenData) { d.CreatedAt-- })
	r.record(t, unsigned)
	plantSlot(t, r, "sub-unsigned", subscriber, unsigned.ContentHash, types.SubscriptionDisclosureEvent)

	// Does not verify (2): the signature at its pointer names this peer as
	// signer and is by another key.
	other, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	forged := mintCap(t, r, r.identity.ContentHash, subscriber, func(d *types.CapabilityTokenData) { d.CreatedAt -= 2 })
	sig, err := types.SignatureData{Target: forged.ContentHash, Signer: r.identity.ContentHash, Signature: other.Sign(forged.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.engine.store.Put(sig)
	if err := r.engine.locationIndex.Set(types.InvariantSignaturePath(string(r.kp.PeerID()), forged.ContentHash), sig.ContentHash); err != nil {
		t.Fatal(err)
	}
	r.record(t, forged)
	plantSlot(t, r, "sub-forged", subscriber, forged.ContentHash, types.SubscriptionDisclosureEvent)

	// Does not verify (3): validly signed, but rooted at another peer.
	otherID, err := other.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	// Its resources name this peer absolutely, so the subscribe check alone
	// would pass it: only the root's verification refuses it.
	foreign := mintCap(t, r, otherID.ContentHash, subscriber, func(d *types.CapabilityTokenData) {
		d.Grants[0].Resources.Include = []string{"/" + string(r.kp.PeerID()) + "/*"}
	})
	signHeld(t, r.engine.store, r.engine.locationIndex, other, otherID, foreign)
	r.record(t, foreign)
	plantSlot(t, r, "sub-foreign-root", subscriber, foreign.ContentHash, types.SubscriptionDisclosureEvent)

	// Not live (1): revoked.
	revoked := mintCap(t, r, r.identity.ContentHash, subscriber, func(d *types.CapabilityTokenData) { d.CreatedAt -= 3 })
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, revoked)
	r.record(t, revoked)
	if err := r.engine.locationIndex.Set(capability.RevocationPathFor(revoked.ContentHash), revoked.ContentHash); err != nil {
		t.Fatal(err)
	}
	plantSlot(t, r, "sub-revoked", subscriber, revoked.ContentHash, types.SubscriptionDisclosureEvent)

	// Not live (2): expired.
	expired := mintCap(t, r, r.identity.ContentHash, subscriber, func(d *types.CapabilityTokenData) {
		past, end := uint64(time.Now().Add(-48*time.Hour).UnixMilli()), uint64(time.Now().Add(-24*time.Hour).UnixMilli())
		d.CreatedAt, d.ExpiresAt = past, &end
	})
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, expired)
	r.record(t, expired)
	plantSlot(t, r, "sub-expired", subscriber, expired.ContentHash, types.SubscriptionDisclosureEvent)

	// Not live (3): this peer holds no issuance record of its root (-K K2).
	unrecorded := mintCap(t, r, r.identity.ContentHash, subscriber, func(d *types.CapabilityTokenData) { d.CreatedAt -= 4 })
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, unrecorded)
	plantSlot(t, r, "sub-unrecorded", subscriber, unrecorded.ContentHash, types.SubscriptionDisclosureEvent)

	e := restart(r)
	if _, ok := armed(e, "sub-control"); !ok {
		t.Fatal("control: a record whose capability is held, verifies and is live was not armed")
	}
	for id, why := range map[string]string{
		"sub-undecodable":  "names an entity that does not decode as a capability",
		"sub-unsigned":     "names a capability no signature by its granter is held for",
		"sub-forged":       "names a capability whose signature is not by its granter's key",
		"sub-foreign-root": "names a capability rooted at another peer",
		"sub-revoked":      "names a revoked capability",
		"sub-expired":      "names an expired capability",
		"sub-unrecorded":   "names a capability whose root this peer holds no issuance record of",
	} {
		if got, ok := armed(e, id); ok {
			t.Errorf("%s was armed at %q: it %s", id, got, why)
		}
	}
}

// The honest road end to end: a remote subscriber's capability, rooted here,
// arrives with its signature carried in the request and the subscriber's
// identity in `included` alone. What subscribe keeps is what the load
// re-verifies from, so the subscription survives a restart.
func TestLoadRedecide_ARemoteSubscribersSubscriptionSurvivesARestart(t *testing.T) {
	r := newLeanRig(t)
	remoteKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := remoteKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.engine.store.Put(r.identity)
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	c, err := types.CapabilityTokenData{
		Grants: subscribeGrant(), Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: remote.ContentHash,
		CreatedAt: now - 1, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.record(t, c)
	sig, err := types.SignatureData{Target: c.ContentHash, Signer: r.identity.ContentHash, Signature: r.kp.Sign(c.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	// The remote subscriber names its own inbox, under a token it minted
	// for this peer (deliver-token DRAFT 2 §2): a token it minted names no
	// inbox here.
	deliverURI, token, included := remoteInboxToken(t, remoteKP, remote, r.identity, "n")
	included[c.ContentHash] = c
	included[sig.ContentHash] = sig
	params, _ := types.SubscriptionRequestData{
		DeliverTo: types.DeliverySpec{URI: deliverURI, Operation: "receive"}, DeliverToken: token.ContentHash,
	}.ToEntity()
	hctx := &handler.HandlerContext{
		AuthorHash: remote.ContentHash, LocalPeerID: r.kp.PeerID(), LocalIdentityHash: r.identity.ContentHash,
		Store: r.engine.store, LocationIndex: r.engine.locationIndex,
		Resource:         &types.ResourceTarget{Targets: []string{"local/data/*"}},
		Included:         included,
		CallerCapability: c,
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{c.ContentHash: {{
			Path:      types.InvariantSignaturePath(string(r.kp.PeerID()), c.ContentHash),
			Signature: sig, Signer: r.identity,
		}}},
	}
	resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d", resp.Status)
	}
	if r.engine.store.Has(remote.ContentHash) == false {
		t.Error("subscribe did not keep the subscriber's identity, which re-verifying its capability resolves")
	}
	id := onlySubscription(t, r)
	if _, ok := armed(restart(r), id); !ok {
		t.Fatal("an honest remote subscription was not armed after a restart")
	}
}
