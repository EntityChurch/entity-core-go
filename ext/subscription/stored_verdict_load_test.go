package subscription

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The stored verdict is an optimisation, never authority (py SA-PY-136; A-67
// DRAFT 3 Amendment 1 §13.1's stored-verdict row, §4's direct-put row).
// system/subscription/{id} can be written by tree:put as well as by
// subscribe, so a slot record's `disclosure` and `subscriber_capability` are
// whatever its writer chose. A loading engine re-decides the verdict from the
// stored capability, as subscribe decides it, and arms the narrower answer —
// or nothing, when the capability is not the subscriber's own or does not
// authorize subscribe over the pattern.

// plantSlot binds a subscription record at its own slot, as a principal with
// tree:put over system/subscription/* could: no subscribe ran.
func plantSlot(t *testing.T, r *leanRig, id string, subscriber, subCap hash.Hash, disclosure string) {
	t.Helper()
	r.engine.store.Put(r.identity) // the granter's identity, as subscribe keeps it
	tok := storeDeliveryToken(t, r.engine.store, r.identity)
	ent, err := types.SubscriptionData{
		SubscriptionID:       id,
		Pattern:              "/" + string(r.kp.PeerID()) + "/*",
		Events:               []string{"created", "updated", "deleted"},
		DeliverURI:           "/attacker/system/inbox/loot",
		DeliverOperation:     "receive",
		SubscriberIdentity:   subscriber,
		DeliverToken:         tok,
		CreatedAt:            uint64(time.Now().UnixMilli()),
		IncludePayload:       true,
		Disclosure:           disclosure,
		SubscriberCapability: subCap,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.engine.store.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.engine.locationIndex.Set("system/subscription/"+id, h); err != nil {
		t.Fatal(err)
	}
}

// restart is a fresh engine over the same store and tree, loaded.
func restart(r *leanRig) *Engine {
	e := NewEngine(r.engine.store, r.engine.locationIndex, nil)
	e.Load(r.kp.PeerID())
	return e
}

func armed(e *Engine, id string) (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s, ok := e.subscriptions[id]
	if !ok {
		return "", false
	}
	return s.data.Disclosure, true
}

// grantedTo mints a live capability rooted at the local peer for grantee:
// subscribe over the whole peer, and treeOps on system/tree over it.
func grantedTo(t *testing.T, r *leanRig, grantee hash.Hash, ops ...string) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"subscribe"}},
	}}
	if len(ops) > 0 {
		grants = append(grants, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: ops},
		})
	}
	c, err := types.CapabilityTokenData{
		Grants: grants, Granter: types.SingleSigGranter(r.identity.ContentHash),
		Grantee: grantee, CreatedAt: now - 1, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.engine.store.Put(c); err != nil {
		t.Fatal(err)
	}
	r.record(t, c)
	return c
}

func attackerIdentity(t *testing.T) hash.Hash {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	return id.ContentHash
}

// (a) A planted record claims `hashes` with include_payload. Its capability is
// the planter's own and live, but grants no `get` over the pattern: the
// restart arms it at most at what that capability re-decides to — `paths`
// with list, `event` with neither — and not at all when it does not grant
// subscribe.
func TestStoredVerdictLoad_APlantedHashesClaimIsReArmedAtTheReDecidedLevel(t *testing.T) {
	r := newLeanRig(t)
	attacker := attackerIdentity(t)
	listOnly := grantedTo(t, r, attacker, "list")
	noRead := grantedTo(t, r, attacker)
	plantSlot(t, r, "sub-list", attacker, listOnly.ContentHash, types.SubscriptionDisclosureHashes)
	plantSlot(t, r, "sub-noread", attacker, noRead.ContentHash, types.SubscriptionDisclosureHashes)

	// put-only: no subscribe grant over the pattern, so subscribe could never
	// have stored this record.
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	putOnly, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/subscription/*"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		}},
		Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: attacker,
		CreatedAt: now - 1, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.engine.store.Put(putOnly)
	r.record(t, putOnly)
	plantSlot(t, r, "sub-putonly", attacker, putOnly.ContentHash, types.SubscriptionDisclosureHashes)

	e := restart(r)
	if got, ok := armed(e, "sub-list"); !ok || got != types.SubscriptionDisclosurePaths {
		t.Errorf("list-only capability: armed=%v at %q, want armed at %q (the stored `hashes` claim is not authority)",
			ok, got, types.SubscriptionDisclosurePaths)
	}
	if got, ok := armed(e, "sub-noread"); !ok || got != types.SubscriptionDisclosureEvent {
		t.Errorf("no-read capability: armed=%v at %q, want armed at %q", ok, got, types.SubscriptionDisclosureEvent)
	}
	if got, ok := armed(e, "sub-putonly"); ok {
		t.Errorf("a put-only capability armed a planted subscription at %q: subscribe never authorized it", got)
	}
}

// (b) A planted record names a live capability that is someone else's — here
// one granting `get` everywhere to another principal. Its grantee is not the
// record's subscriber, so it is not armed at any level.
func TestStoredVerdictLoad_ACapabilityWhoseGranteeIsNotTheSubscriberArmsNothing(t *testing.T) {
	r := newLeanRig(t)
	attacker := attackerIdentity(t)
	victim := attackerIdentity(t)
	victimsCap := grantedTo(t, r, victim, "get", "list")
	plantSlot(t, r, "sub-borrowed", attacker, victimsCap.ContentHash, types.SubscriptionDisclosureHashes)
	// Control: the same capability under its own grantee is armed.
	plantSlot(t, r, "sub-own", victim, victimsCap.ContentHash, types.SubscriptionDisclosureHashes)
	// And a capability hash that is not held at all.
	plantSlot(t, r, "sub-unheld", attacker, hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{7})},
		types.SubscriptionDisclosureHashes)

	e := restart(r)
	if got, ok := armed(e, "sub-borrowed"); ok {
		t.Errorf("a record naming another principal's capability was armed at %q", got)
	}
	if _, ok := armed(e, "sub-unheld"); ok {
		t.Error("a record naming a capability that is not held was armed")
	}
	if got, ok := armed(e, "sub-own"); !ok || got != types.SubscriptionDisclosureHashes {
		t.Errorf("control: the capability under its own grantee: armed=%v at %q, want %q", ok, got, types.SubscriptionDisclosureHashes)
	}
}

// (c) No regression: subscriptions made by subscribe survive a restart at the
// level subscribe stored — `hashes` with get, `paths` with list — and a stored
// verdict narrower than the capability would allow is not widened.
func TestStoredVerdictLoad_AnHonestSubscriptionSurvivesARestartAtItsLevel(t *testing.T) {
	r := newLeanRig(t)
	withGet := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/data/*"}, "get")
	withList := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/feed/*"}, "list")
	if st := r.subscribe(t, "local/data/*", withGet, true); st != 200 {
		t.Fatalf("subscribe with get: %d", st)
	}
	if st := r.subscribe(t, "local/feed/*", withList, false); st != 200 {
		t.Fatalf("subscribe with list: %d", st)
	}
	before := map[string]string{}
	r.engine.mu.RLock()
	for id, s := range r.engine.subscriptions {
		before[id] = s.data.Disclosure
	}
	r.engine.mu.RUnlock()
	if len(before) != 2 {
		t.Fatalf("%d subscriptions armed by subscribe, want 2", len(before))
	}
	// Stored narrower than the capability: re-deciding never widens it.
	plantSlot(t, r, "sub-narrow", r.identity.ContentHash,
		grantedTo(t, r, r.identity.ContentHash, "get").ContentHash, types.SubscriptionDisclosureEvent)

	e := restart(r)
	for id, want := range before {
		if got, ok := armed(e, id); !ok || got != want {
			t.Errorf("%s: after restart armed=%v at %q, want %q as subscribe stored it", id, ok, got, want)
		}
	}
	if got, ok := armed(e, "sub-narrow"); !ok || got != types.SubscriptionDisclosureEvent {
		t.Errorf("a stored `event` verdict: armed=%v at %q, want it kept at %q", ok, got, types.SubscriptionDisclosureEvent)
	}
}

// A load with no local peer id cannot re-decide anything, so it arms nothing.
func TestStoredVerdictLoad_NoLocalPeerIDArmsNothing(t *testing.T) {
	r := newLeanRig(t)
	plantSlot(t, r, "sub-own", r.identity.ContentHash,
		grantedTo(t, r, r.identity.ContentHash, "get").ContentHash, types.SubscriptionDisclosureHashes)
	e := NewEngine(r.engine.store, r.engine.locationIndex, nil)
	e.Load("")
	if _, ok := armed(e, "sub-own"); ok {
		t.Error("Load with no local peer id armed a subscription")
	}
}
