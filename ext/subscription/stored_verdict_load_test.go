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

// plantSlot binds a subscription record at its own slot with the proof
// subscribe leaves (armAsSubscribed), so what Load judges is the record's
// re-decision: a capability that no longer holds, or never did.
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
	armAsSubscribed(t, r.engine.store, r.kp.PeerID(), "system/subscription/"+id, ent)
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
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, c)
	r.record(t, c)
	return c
}

// attackerIdentity is a fresh principal whose system/peer is held in r's
// store, as dispatch would have seen it: so a record naming it fails its load
// for the reason a test names, never for an unresolvable grantee.
func attackerIdentity(t *testing.T, r *leanRig) hash.Hash {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.engine.store.Put(id); err != nil {
		t.Fatal(err)
	}
	return id.ContentHash
}

// (a) A planted record claims `hashes` with include_payload. Its capability is
// the planter's own and live, but grants no `get` over the pattern: the
// restart arms it at most at what that capability re-decides to — `event`,
// with or without a `list` grant (G-20d-3: there is no such read) — and not
// at all when it does not grant subscribe.
func TestStoredVerdictLoad_APlantedHashesClaimIsReArmedAtTheReDecidedLevel(t *testing.T) {
	r := newLeanRig(t)
	attacker := attackerIdentity(t, r)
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
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, putOnly)
	r.record(t, putOnly)
	plantSlot(t, r, "sub-putonly", attacker, putOnly.ContentHash, types.SubscriptionDisclosureHashes)

	e := restart(r)
	if got, ok := armed(e, "sub-list"); !ok || got != types.SubscriptionDisclosureEvent {
		t.Errorf("list-only capability: armed=%v at %q, want armed at %q (the stored `hashes` claim is not authority)",
			ok, got, types.SubscriptionDisclosureEvent)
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
	attacker := attackerIdentity(t, r)
	victim := attackerIdentity(t, r)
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
// level subscribe stored — `hashes` with get, `event` with list — and a stored
// verdict narrower than the capability would allow is not widened.
func TestStoredVerdictLoad_AnHonestSubscriptionSurvivesARestartAtItsLevel(t *testing.T) {
	r := newLeanRig(t)
	withGet := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/data/*"}, "get")
	withList := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/feed/*"}, "list")
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, withGet)
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, withList)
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

// (d) A planted record whose pattern is not absolute. subscribe qualifies
// every pattern, so it never stores one; the matcher reads a bare "*" as
// every peer's paths while the capability check reads it as this peer's, so
// a subscribe grant over this peer alone would arm a subscription matching
// other peers' namespaces (py ROUTING-2026-11-20-a §3.1's bare-* arm).
func TestStoredVerdictLoad_ANonAbsolutePatternArmsNothing(t *testing.T) {
	r := newLeanRig(t)
	attacker := attackerIdentity(t, r)
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	localOnly, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + string(r.kp.PeerID()) + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"subscribe"}},
		}},
		Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: attacker,
		CreatedAt: now - 1, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	signHeld(t, r.engine.store, r.engine.locationIndex, r.kp, r.identity, localOnly)
	r.record(t, localOnly)
	r.engine.store.Put(r.identity)
	ent, err := types.SubscriptionData{
		SubscriptionID: "sub-bare", Pattern: "*", Events: []string{"created"},
		DeliverURI: "/attacker/system/inbox/loot", DeliverOperation: "receive",
		SubscriberIdentity: attacker, DeliverToken: storeDeliveryToken(t, r.engine.store, r.identity),
		CreatedAt: now, Disclosure: types.SubscriptionDisclosureEvent, SubscriberCapability: localOnly.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.engine.store.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.engine.locationIndex.Set("system/subscription/sub-bare", h); err != nil {
		t.Fatal(err)
	}
	armAsSubscribed(t, r.engine.store, r.kp.PeerID(), "system/subscription/sub-bare", ent)

	e := restart(r)
	if got, ok := armed(e, "sub-bare"); ok {
		t.Errorf("a planted bare-* pattern armed at %q under a grant over this peer alone", got)
	}
	if n := len(e.matchSubscriptions("/someotherpeer/data/x")); n != 0 {
		t.Errorf("%d subscriptions match another peer's path after the restart", n)
	}
}
