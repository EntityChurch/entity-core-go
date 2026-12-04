package subscription

import (
	"context"
	"sync"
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

// Lean notifications — A-67 DRAFT 3 Amendment 1 §13.1 (SUBSCRIPTION §2.3,
// §4.2) and its §13.3 conformance rows. Each notification field reaches only a
// subscriber whose capability would reveal it, decided at subscribe over the
// pattern: the hashes with get, the uri with list or get, and otherwise
// subscription_id and event only. Partial coverage takes the narrower answer.
//
// This was TestHoleA67_SubscriptionNotificationHashesWithoutGet, the red test
// behind `-tags holes`: a subscriber holding subscribe and no get was
// delivered the hash now bound and the one it replaced. The ruling is wider
// than that test asserted: the uri is withheld too, because under a content
// namespace or a signature slot the path's leaf is the hash.

type leanRig struct {
	engine    *Engine
	kp        crypto.Keypair
	identity  entity.Entity
	mu        sync.Mutex
	delivered []DeliveryRequest
}

func newLeanRig(t *testing.T) *leanRig {
	t.Helper()
	engine, kp, identity := setupTestEngine(t)
	r := &leanRig{engine: engine, kp: kp, identity: identity}
	engine.Deliver = func(_ context.Context, req DeliveryRequest) error {
		r.mu.Lock()
		r.delivered = append(r.delivered, req)
		r.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	engine.StartDelivery(ctx)
	return r
}

// subscribe drives HandleSubscribe on pattern under callerCap and returns the
// response status. The handler context reads the engine's own store and tree,
// as the peer's does.
func (r *leanRig) subscribe(t *testing.T, pattern string, callerCap entity.Entity, includePayload bool) uint {
	t.Helper()
	const deliverURI = "system/inbox/n"
	// Held and recorded in the engine's own store, as a root this peer
	// issued is: a local delivery is live only while its deliver token is.
	token, included := MintDeliveryToken(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, r.identity, deliverURI, "receive")
	included[callerCap.ContentHash] = callerCap
	params, _ := types.SubscriptionRequestData{
		DeliverTo:      types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken:   token.ContentHash,
		IncludePayload: includePayload,
	}.ToEntity()
	r.engine.store.Put(r.identity)
	hctx := &handler.HandlerContext{
		AuthorHash: r.identity.ContentHash, LocalPeerID: r.kp.PeerID(), LocalIdentityHash: r.identity.ContentHash,
		Store: r.engine.store, LocationIndex: r.engine.locationIndex,
		Resource:         &types.ResourceTarget{Targets: []string{pattern}},
		Included:         included,
		CallerCapability: callerCap,
	}
	resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	r.engine.store.Put(token)
	return resp.Status
}

// record binds c's issuance record, as the peer does for every root it
// issues (core -K K3), so delivery-time liveness can hold.
func (r *leanRig) record(t *testing.T, c entity.Entity) {
	t.Helper()
	if err := capability.RecordIssuance(r.engine.store, r.engine.locationIndex.Set, c); err != nil {
		t.Fatal(err)
	}
}

var (
	leanNewH = hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{9})}
	leanOldH = hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{8})}
)

// change binds path (peer-relative) and waits for the delivery worker.
func (r *leanRig) change(path string) {
	r.engine.OnTreeChange(store.TreeChangeEvent{Path: "/" + string(r.kp.PeerID()) + "/" + path, Hash: leanNewH, PreviousHash: leanOldH, ChangeType: store.ChangeModified})
	time.Sleep(50 * time.Millisecond)
}

func (r *leanRig) notifications(t *testing.T) []types.SubscriptionNotificationData {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []types.SubscriptionNotificationData
	for _, d := range r.delivered {
		n, err := types.SubscriptionNotificationDataFromEntity(d.Params)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func TestLeanNotification_FieldsFollowTheSubscribersRead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		resources []string // the caller capability's resources
		treeOps   []string // its tree operations over them
		wantURI   bool
		wantHash  bool
		wantLevel string
	}{
		// §14.3 withdrew §13.3's "with list and not get: a uri and no hash"
		// (G-20d-3): no tree operation is `list`, so a grant naming one reads
		// nothing, and its holder receives event only.
		{"list and not get", []string{"local/data/*"}, []string{"list"}, false, false, types.SubscriptionDisclosureEvent},
		// §13.3: "With neither: event only." The former hole test's case.
		{"neither", []string{"local/data/*"}, nil, false, false, types.SubscriptionDisclosureEvent},
		{"get", []string{"local/data/*"}, []string{"get"}, true, true, types.SubscriptionDisclosureHashes},
		{"get and list", []string{"local/data/*"}, []string{"get", "list"}, true, true, types.SubscriptionDisclosureHashes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newLeanRig(t)
			callerCap := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, tc.resources, tc.treeOps...)
			if st := r.subscribe(t, "local/data/*", callerCap, false); st != 200 {
				t.Fatalf("subscribe: %d", st)
			}
			r.change("local/data/doc")
			ns := r.notifications(t)
			if len(ns) != 1 {
				t.Fatalf("delivered %d notifications, want 1", len(ns))
			}
			n := ns[0]
			if n.SubscriptionID == "" || n.Event != "updated" {
				t.Errorf("subscription_id %q, event %q: both are always carried", n.SubscriptionID, n.Event)
			}
			if got := n.URI != ""; got != tc.wantURI {
				t.Errorf("uri carried = %v (%q), want %v", got, n.URI, tc.wantURI)
			}
			if got := n.Hash == leanNewH || n.PreviousHash == leanOldH; got != tc.wantHash {
				t.Errorf("a hash carried = %v, want %v (hash %v, previous_hash %v)", got, tc.wantHash, n.Hash == leanNewH, n.PreviousHash == leanOldH)
			}
			if !tc.wantHash && (!n.Hash.IsZero() || !n.PreviousHash.IsZero()) {
				t.Errorf("no hash field may be carried: hash %v previous_hash %v", n.Hash, n.PreviousHash)
			}
			r.engine.mu.RLock()
			for _, s := range r.engine.subscriptions {
				if s.data.Disclosure != tc.wantLevel {
					t.Errorf("stored disclosure %q, want %q", s.data.Disclosure, tc.wantLevel)
				}
			}
			r.engine.mu.RUnlock()
		})
	}
}

// Partial coverage takes the narrower answer: get over one subtree of the
// pattern is `event`, with or without a `list` over all of it (G-20d-3: there
// is no paths level for it to reach), and a change inside the readable
// subtree still carries no hash and no uri.
func TestLeanNotification_PartialCoverageIsTheNarrowerAnswer(t *testing.T) {
	t.Run("get on part, list on all", func(t *testing.T) {
		r := newLeanRig(t)
		now := uint64(time.Now().UnixMilli())
		exp := now + 3600000
		callerCap, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{
				{Handlers: types.CapabilityScope{Include: []string{"system/subscription"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"subscribe"}}},
				{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"local/data/open/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
				{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"list"}}},
			},
			Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: r.identity.ContentHash,
			CreatedAt: now, ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		r.record(t, callerCap)
		if st := r.subscribe(t, "local/data/*", callerCap, false); st != 200 {
			t.Fatalf("subscribe: %d", st)
		}
		r.change("local/data/open/doc")
		ns := r.notifications(t)
		if len(ns) != 1 || ns[0].URI != "" || !ns[0].Hash.IsZero() || !ns[0].PreviousHash.IsZero() {
			t.Fatalf("want one event-only notification, got %+v", ns)
		}
	})
	t.Run("get on part only", func(t *testing.T) {
		r := newLeanRig(t)
		now := uint64(time.Now().UnixMilli())
		exp := now + 3600000
		callerCap, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{
				{Handlers: types.CapabilityScope{Include: []string{"system/subscription"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"subscribe"}}},
				{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"local/data/open/*"}}, Operations: types.CapabilityScope{Include: []string{"get", "list"}}},
			},
			Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: r.identity.ContentHash,
			CreatedAt: now, ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		r.record(t, callerCap)
		if st := r.subscribe(t, "local/data/*", callerCap, false); st != 200 {
			t.Fatalf("subscribe: %d", st)
		}
		r.change("local/data/open/doc")
		ns := r.notifications(t)
		if len(ns) != 1 || ns[0].URI != "" || !ns[0].Hash.IsZero() || !ns[0].PreviousHash.IsZero() {
			t.Fatalf("want one event-only notification, got %+v", ns)
		}
	})
}

// include_payload still requires get: list alone is refused 403
// payload_unauthorized.
func TestLeanNotification_IncludePayloadStillRequiresGet(t *testing.T) {
	r := newLeanRig(t)
	listOnly := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/data/*"}, "list")
	if st := r.subscribe(t, "local/data/*", listOnly, true); st != 403 {
		t.Fatalf("include_payload under list alone: %d, want 403", st)
	}
}

// The serve bound is get only, as SUBSCRIPTION declares it (A-67 §14.1,
// G-20d-3): a `list` entry in it named an operation the tree handler does not
// have.
func TestLeanNotification_ServeBoundIsGetOnly(t *testing.T) {
	for _, g := range NewHandler(nil).Manifest().MaxScope {
		if ops := g.Operations.Include; len(ops) != 1 || ops[0] != "get" || len(g.Operations.Exclude) != 0 {
			t.Errorf("max_scope grant on %v names operations %v (exclude %v), want get alone", g.Handlers.Include, ops, g.Operations.Exclude)
		}
	}
}
