package subscription_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/subscription"

	"github.com/fxamacker/cbor/v2"
)

// Deliver-token provenance — the deliver-token proposal, DRAFT 2 §2 and §2.4.
// A deliver_token is a credential the peer its deliver_to.uri names minted
// for the peer that delivers: its chain verifies to a single-signature root
// whose granter is that peer, and its leaf grantee is the delivering peer.
// Subscribe refuses any other 403 deliver_token_insufficient. A delivery into
// a local inbox is then judged on arrival by this peer's own dispatch chain,
// under the deliver token, as any arrival is; a refused arrival binds a
// `lost` marker.
//
// Until DRAFT 2 a remote subscriber could name an inbox on the publisher's
// own peer under a token it minted itself, and every notification was
// written there under the publisher's authority: subscribe read only the
// token's scopes, and a local delivery was authorized by the subscription
// handler's own grant.

// provenanceRig is a real peer (inbox + subscription, a real dispatcher)
// and a subscribe driver over it.
type provenanceRig struct {
	p        *peer.Peer
	engine   *subscription.Engine
	kp       crypto.Keypair
	identity entity.Entity
}

func newProvenanceRig(t *testing.T) *provenanceRig {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p, engine := newTestPeer(t, kp)
	t.Cleanup(func() { p.Close() })
	return &provenanceRig{p: p, engine: engine, kp: kp, identity: p.Identity()}
}

// subscribe drives HandleSubscribe as author, watching local/watched/*, with
// deliver_to = deliverURI under token carried in included.
func (r *provenanceRig) subscribe(t *testing.T, author hash.Hash, deliverURI string, token entity.Entity, included map[hash.Hash]entity.Entity) *handler.Response {
	t.Helper()
	params, err := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: token.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := r.p.Store(), r.p.LocationIndex()
	hctx := &handler.HandlerContext{
		AuthorHash:        author,
		LocalPeerID:       r.kp.PeerID(),
		LocalIdentityHash: r.identity.ContentHash,
		Store:             cs,
		LocationIndex:     li,
		Resource:          &types.ResourceTarget{Targets: []string{"local/watched/*"}},
		CallerCapability:  subscription.MintSubscriberCap(t, cs, li, author, []string{"local/watched/*"}, "get"),
		Included:          included,
	}
	resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// change binds an entity at local/watched/{name} and waits for the delivery
// worker.
func (r *provenanceRig) change(t *testing.T, name string) {
	t.Helper()
	raw, _ := ecf.Encode(map[string]string{"n": name})
	ent, err := entity.NewEntity("test/provenance-doc", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.p.Store().Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.p.LocationIndex().Set("local/watched/"+name, h); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
}

// inboxCount is how many entries are bound under the local inbox at path.
func (r *provenanceRig) inboxCount(path string) int {
	return len(r.p.LocationIndex().List(path + "/"))
}

// lostCount is how many §4.7 `lost` markers are bound with reason.
func (r *provenanceRig) lostCount(reason string) int {
	n := 0
	for _, e := range r.p.LocationIndex().List("system/runtime/chain-errors/lost/") {
		if strings.Contains(e.Path, "/"+reason+"/") {
			n++
		}
	}
	return n
}

func subscriptionsBound(r *provenanceRig) int {
	return len(r.p.LocationIndex().List("system/subscription/"))
}

func errorCode(t *testing.T, resp *handler.Response) string {
	t.Helper()
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return ed.Code
}

// The hole (DRAFT 2 §2.4): a remote subscriber S mints a token rooted at
// itself, granted to this peer, over an inbox on THIS peer. Its scopes cover
// the inbox; it is not a token this peer minted. Subscribe refuses it and
// stores nothing.
func TestDeliverTokenProvenance_ASelfRootedTokenNamingALocalInboxIsRefusedAtSubscribe(t *testing.T) {
	r := newProvenanceRig(t)
	sKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sID, err := sKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	const inbox = "system/inbox/victim"
	token, included := subscription.MintDeliveryToken(t, nil, nil, sKP, sID, r.identity, inbox, "receive")

	resp := r.subscribe(t, sID.ContentHash, inbox, token, included)
	if resp.Status != 403 {
		t.Fatalf("subscribe under a token S minted for a local inbox: %d (%s), want 403 deliver_token_insufficient", resp.Status, errorCode(t, resp))
	}
	if code := errorCode(t, resp); code != "deliver_token_insufficient" {
		t.Fatalf("code %q, want deliver_token_insufficient", code)
	}
	if n := subscriptionsBound(r); n != 0 {
		t.Fatalf("%d subscriptions stored on a refused subscribe", n)
	}
	r.change(t, "a")
	if n := r.inboxCount(inbox); n != 0 {
		t.Fatalf("%d notifications written into the local inbox", n)
	}
}

// Coverage is the inbox peer's to judge on each arrival (DRAFT 2 §2.4), and
// for a local inbox that is this peer's dispatch chain. The token is rooted
// here and covers every local inbox but Y — X among them — and deliver_to
// names Y. Subscribe judges no coverage (§3.1's MUST NOT), and provenance
// holds (rooted here, granted to this peer), so it accepts. The arrival is
// refused by the dispatch chain's scope check, which reads the exclude:
// nothing reaches Y, and the refusal binds a `lost` marker (§4).
func TestDeliverTokenProvenance_ATokenRootedHereForXNamingLocalYIsRefusedOnArrival(t *testing.T) {
	r := newProvenanceRig(t)
	const inboxY = "system/inbox/y"
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	// Every local inbox — system/inbox/x among them — except Y.
	token, included := subscription.HoldDeliveryToken(t, r.p.Store(), r.p.LocationIndex(), r.kp, r.identity, r.identity, types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{"system/inbox/*"}, Exclude: []string{inboxY}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}},
		CreatedAt: now,
		ExpiresAt: &expires,
	})

	resp := r.subscribe(t, r.identity.ContentHash, inboxY, token, included)
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d (%s), want 200: provenance holds and coverage is judged on arrival", resp.Status, errorCode(t, resp))
	}
	r.change(t, "a")
	if n := r.inboxCount(inboxY); n != 0 {
		t.Fatalf("%d notifications written into Y under a token that does not cover it", n)
	}
	if n := r.lostCount("delivery_failed"); n != 1 {
		t.Fatalf("%d lost markers bound for the refused arrival, want 1", n)
	}
}

// Control (i): self-delivery across two peers. S names its OWN inbox, on its
// own peer, under a token it minted for this peer: that is the shape DRAFT 2
// §2 accepts.
func TestDeliverTokenProvenance_ASubscriberNamingItsOwnInboxUnderItsOwnTokenSubscribes(t *testing.T) {
	r := newProvenanceRig(t)
	sKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sID, err := sKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	inbox := entity.Scheme + string(sKP.PeerID()) + "/system/inbox/mine"
	token, included := subscription.MintDeliveryToken(t, nil, nil, sKP, sID, r.identity, inbox, "receive")

	resp := r.subscribe(t, sID.ContentHash, inbox, token, included)
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d (%s), want 200", resp.Status, errorCode(t, resp))
	}
	if n := subscriptionsBound(r); n != 1 {
		t.Fatalf("%d subscriptions stored, want 1", n)
	}
}

// Control (ii): a local principal P holds a credential this peer issued it
// for its own inbox here, and delegates it back to this peer as its deliver
// token (local peer → P → local peer). Subscribe accepts it, and the
// notification arrives: this peer's dispatch chain accepts the token it
// rooted.
func TestDeliverTokenProvenance_ALocalPrincipalsTokenRootedHereSubscribesAndIsDelivered(t *testing.T) {
	r := newProvenanceRig(t)
	pKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pID, err := pKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := r.p.Store(), r.p.LocationIndex()
	// The inbox is named by its absolute uri so the scope reads the same
	// under both links' granters, and the leaf attenuates the root.
	const inboxPath = "system/inbox/principal"
	inbox := entity.Scheme + string(r.kp.PeerID()) + "/" + inboxPath
	root, included := subscription.MintDeliveryToken(t, cs, li, r.kp, r.identity, pID, inbox, "receive")
	leaf, leafSig := subscription.DelegateDeliveryToken(t, cs, li, pKP, pID, r.identity, root)
	included[leaf.ContentHash] = leaf
	included[leafSig.ContentHash] = leafSig
	if _, err := cs.Put(leaf); err != nil {
		t.Fatal(err)
	}

	resp := r.subscribe(t, pID.ContentHash, inbox, leaf, included)
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d (%s), want 200", resp.Status, errorCode(t, resp))
	}
	r.change(t, "a")
	if n := r.inboxCount(inboxPath); n != 1 {
		t.Fatalf("%d notifications delivered to the principal's inbox, want 1", n)
	}
	if n := r.lostCount("delivery_failed"); n != 0 {
		t.Fatalf("%d lost markers bound for a delivery the inbox accepted", n)
	}
}

// A local delivery lives only as long as its deliver token: the principal's
// root, issued here, is revoked after it subscribed, and the next change
// reaches nothing and ends the subscription with a lost marker naming the
// revocation. A local delivery runs under the subscription handler's own
// grant, so until 2026-11-24 nothing re-read the token after subscribe but
// its leaf's own expiry, and a revoked root kept delivering.
func TestDeliverTokenProvenance_ARevokedDeliverTokenEndsALocalDelivery(t *testing.T) {
	r := newProvenanceRig(t)
	pKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pID, err := pKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := r.p.Store(), r.p.LocationIndex()
	const inboxPath = "system/inbox/principal"
	inbox := entity.Scheme + string(r.kp.PeerID()) + "/" + inboxPath
	root, included := subscription.MintDeliveryToken(t, cs, li, r.kp, r.identity, pID, inbox, "receive")
	leaf, leafSig := subscription.DelegateDeliveryToken(t, cs, li, pKP, pID, r.identity, root)
	included[leaf.ContentHash] = leaf
	included[leafSig.ContentHash] = leafSig
	if _, err := cs.Put(leaf); err != nil {
		t.Fatal(err)
	}
	if resp := r.subscribe(t, pID.ContentHash, inbox, leaf, included); resp.Status != 200 {
		t.Fatalf("subscribe: %d (%s), want 200", resp.Status, errorCode(t, resp))
	}
	r.change(t, "a")
	if n := r.inboxCount(inboxPath); n != 1 {
		t.Fatalf("control: %d notifications delivered while the token is live, want 1", n)
	}

	marker, err := types.CapabilityRevocationData{Token: root.ContentHash, RevokedAt: uint64(time.Now().UnixMilli())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(marker); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(capability.RevocationPathFor(root.ContentHash), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	r.change(t, "b")
	if n := r.inboxCount(inboxPath); n != 1 {
		t.Fatalf("%d notifications in the inbox after its deliver token's root was revoked, want still 1", n)
	}
	if n := r.lostCount("capability_revoked"); n != 1 {
		t.Fatalf("%d capability_revoked lost markers, want 1", n)
	}
}

// A leaf names its patterns in its own granter's frame (core §5.5a). This
// peer grants S receive on S's own inbox paths here (/S/system/inbox/*); S
// delegates back a leaf naming the bare system/inbox/* — in S's frame the
// same paths, so it attenuates — and names this peer's system/inbox/y as
// deliver_to. The spelling matched, the chain held, and every notification
// went into an inbox this peer never authorized S to reach. Provenance holds
// (rooted here, granted to this peer), so subscribe accepts; the arrival
// check canonicalizes every link in its granter's frame (§5.5a), the root
// covers nothing under this peer's own system/inbox/, and the arrival is
// refused with a lost marker (DRAFT 2 Amendment 1, row 3).
func TestDeliverTokenProvenance_ALeafInItsGrantersFrameCannotReachAnInboxTheRootDoesNotCover(t *testing.T) {
	r := newProvenanceRig(t)
	sKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sID, err := sKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	scope := func(resource string) []types.GrantEntry {
		return []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}}
	}
	root, included := subscription.HoldDeliveryToken(t, r.p.Store(), r.p.LocationIndex(), r.kp, r.identity, sID, types.CapabilityTokenData{
		Grants: scope("/" + string(sKP.PeerID()) + "/system/inbox/*"), CreatedAt: now, ExpiresAt: &expires,
	})
	rootHash := root.ContentHash
	leaf, leafIncluded := subscription.HoldDeliveryToken(t, nil, nil, sKP, sID, r.identity, types.CapabilityTokenData{
		Grants: scope("system/inbox/*"), Parent: &rootHash, CreatedAt: now, ExpiresAt: &expires,
	})
	for h, e := range leafIncluded {
		included[h] = e
	}
	const inboxY = "system/inbox/y"
	resp := r.subscribe(t, sID.ContentHash, inboxY, leaf, included)
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d (%s), want 200: provenance holds and coverage is judged on arrival", resp.Status, errorCode(t, resp))
	}
	r.change(t, "a")
	if n := r.inboxCount(inboxY); n != 0 {
		t.Fatalf("%d notifications written into this peer's inbox under S's frame", n)
	}
	if n := r.lostCount("delivery_failed"); n != 1 {
		t.Fatalf("%d lost markers bound for the refused arrival, want 1", n)
	}
}
