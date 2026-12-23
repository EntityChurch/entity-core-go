package subscription

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DeliveryRequest describes a notification delivery for the peer to dispatch.
type DeliveryRequest struct {
	RequestID    string
	DeliverURI   string
	DeliverToken entity.Entity
	Params       entity.Entity
	Resource     *types.ResourceTarget
	ChainID      string
	CascadeDepth *uint64 // Cascade depth from emission context (G-3, SUB §4.5)
	// Included carries entities bundled with the delivery envelope's
	// `included` map (EXTENSION-SUBSCRIPTION v3.14, §4.2). Populated when the
	// subscription opted into `include_payload` and the engine successfully
	// resolved the changed entity at delivery time. On source-side resolution
	// failure the engine delivers hash-only (Included nil/empty) with a
	// debug log — never fail-stop. Receivers MAY fall back to a cross-peer
	// GET in that case.
	Included map[hash.Hash]entity.Entity
}

// DeliverFunc dispatches a notification delivery. Injected by the peer to
// avoid importing the protocol package.
type DeliverFunc func(ctx context.Context, req DeliveryRequest) error

// activeSubscription is the runtime state for a registered subscription.
type activeSubscription struct {
	data           types.SubscriptionData
	deliveredCount uint64
	lastDelivery   time.Time
	createdAt      time.Time
	// peerOwn marks the peer's own subscription (A-67 Amendment 3 §15.6):
	// armed for this process by the peer's own act, with no record and no
	// capability, so delivery checks no capability's liveness for it.
	peerOwn bool
}

// Engine manages active subscriptions and delivers notifications on tree changes.
type Engine struct {
	mu            sync.RWMutex
	subscriptions map[string]*activeSubscription // id -> state
	// localPeer is this peer's id, recorded by Load and by HandleSubscribe:
	// what localDelivery compares a delivery uri's peer against. Guarded by mu.
	localPeer crypto.PeerID
	pathIndex map[string][]string // qualified pattern -> []subscription_id

	store         store.ContentStore
	locationIndex store.LocationIndex
	debugLog      *log.Logger

	// own is SUBSCRIPTION's own-code index (core -C Am. 8 §14): the engine's
	// own writes (a lost marker, a termination, the marker sweep) go through
	// it, judged against SUBSCRIPTION's grant. Built for ownPeer; ownIdentity
	// is what the grant is verified under (SetOwnCodeIdentity, else derived
	// from the peer id). Guarded by ownMu.
	ownMu       sync.Mutex
	own         *handler.OwnCode
	ownPeer     crypto.PeerID
	ownIdentity hash.Hash

	// lastMarkerCollect throttles the bind-time chain-error marker sweep
	// (see maybeCollectMarkers, chain_error_lost.go). Guarded by mu.
	lastMarkerCollect time.Time

	// Inspect hooks (GUIDE-INSPECTABILITY v1.1 §2.1 #6 + #7). Append-only via
	// AddEmitHook / AddDeliverHook; readers are inline on the hot path with no
	// lock — callers MUST register before the peer starts accepting traffic.
	emitHooks    []namedEmitHook
	deliverHooks []namedDeliverHook

	// maxSubscribersPerPrefix limits how many active subscriptions a single
	// pattern/prefix can have. 0 means no limit (default).
	maxSubscribersPerPrefix uint64

	// Deliver is injected after construction — dispatches notification via callback.
	Deliver DeliverFunc

	// deliveryShards is a fixed-size pool of per-shard delivery queues, each
	// drained by its own goroutine (started by StartDelivery). Delivery
	// requests are routed to a shard by FNV-32 hash of the subscription_id —
	// every delivery for a given subscription lands in the same shard, so its
	// goroutine drains them in tree-change order (EXTENSION-SUBSCRIPTION
	// v3.15 §5.2 within-subscription ordering MUST). Across subscriptions
	// the shards parallelize (v3.15 §5.2 SHOULD; §11.2). Workbench-go's
	// Stage 5 K-worker microbench measured K=4 → 3.8×; default shard count
	// is runtime.NumCPU() capped at maxDeliveryShards.
	//
	// Per-shard queues are intentionally non-blocking on the OnTreeChange
	// producer side (drop-on-full). Blocking here would create a deadlock
	// cycle when Deliver triggers cross-peer signature ingestion that writes
	// back to the local tree: OnTreeChange (under Set) blocks → fanOut
	// blocks → emit blocks → the next Set within Deliver's call stack
	// hangs → the shard's drain goroutine never advances.
	deliveryShards []chan pendingDelivery

	// deliveryQueueSize is the total buffer capacity across all shards.
	// Configurable via SetDeliveryQueueSize; defaults to
	// defaultDeliveryQueueSize. Per-shard capacity = deliveryQueueSize /
	// len(deliveryShards), with a floor of 1.
	deliveryQueueSize int

	// deliveryWorkers is the configured shard count. Set via
	// SetDeliveryWorkers; default 0 → resolved at StartDelivery to
	// min(runtime.NumCPU(), maxDeliveryShards).
	deliveryWorkers int

	// deliveryWG counts the shard goroutines StartDelivery spawned, and
	// stopDelivery cancels the context they run under. Stop uses both: a
	// cancel alone is a request, and a shard mid-iteration keeps reading and
	// binding into the store until it next reaches its select. Guarded by mu.
	deliveryWG   sync.WaitGroup
	stopDelivery context.CancelFunc

	// droppedDeliveries counts notifications dropped when a shard queue was
	// full. Exposed via DroppedDeliveries() for monitoring. Operators should
	// alert on growth — a non-zero rate means a shard is undersized for the
	// workload or that Deliver is too slow.
	droppedDeliveries atomic.Uint64
}

// defaultDeliveryQueueSize is the total buffer capacity across all delivery
// shards. The previous single-queue default (256) dropped notifications
// during bursty workloads; 65536 × ~256 bytes per pendingDelivery ≈ 16 MiB
// worst-case is acceptable for a peer process. Split evenly across shards.
const defaultDeliveryQueueSize = 65536

// maxDeliveryShards caps the auto-resolved shard count when
// SetDeliveryWorkers is not called. K=4 → 3.8× and K=8 → 5× per
// workbench-go's Stage 5 microbench; returns diminish past CPU count.
const maxDeliveryShards = 8

// pendingDelivery pairs a delivery request with the subscription ID so the
// delivery goroutine can update tracking state after successful delivery.
type pendingDelivery struct {
	req            DeliveryRequest
	subscriptionID string
}

// NewEngine creates a subscription engine.
func NewEngine(cs store.ContentStore, li store.LocationIndex, logger *log.Logger) *Engine {
	return &Engine{
		subscriptions: make(map[string]*activeSubscription),
		pathIndex:     make(map[string][]string),
		store:         cs,
		locationIndex: li,
		debugLog:      logger,
	}
}

// SetLocationIndex replaces the engine's location index. Call this after peer
// construction to ensure the engine uses the peer's wrapped index (with
// namespace and notification layers) rather than the raw underlying index.
func (e *Engine) SetLocationIndex(li store.LocationIndex) {
	e.locationIndex = li
	e.ownMu.Lock()
	e.own = nil // the own-code index wraps the index it was built on
	e.ownMu.Unlock()
}

// SetMaxSubscribersPerPrefix configures the maximum number of direct subscribers
// allowed per pattern/prefix. A value of 0 means no limit (default).
func (e *Engine) SetMaxSubscribersPerPrefix(n uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.maxSubscribersPerPrefix = n
}

// MaxSubscribersPerPrefix returns the configured capacity limit.
func (e *Engine) MaxSubscribersPerPrefix() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.maxSubscribersPerPrefix
}

// Watching reports whether a live subscription on this peer would deliver a
// change at the qualified path: its pattern covers the path, its record is
// still the one subscribe wrote (or it is the peer's own), no limit has ended
// it, and the capability it was made under is live. It changes nothing and
// grants nothing: it is the question a bridge asks before it hangs up a
// process somebody is watching (host/process §5.4).
func (e *Engine) Watching(path string) bool {
	for _, id := range e.matchSubscriptions(path) {
		e.mu.RLock()
		sub, ok := e.subscriptions[id]
		var data types.SubscriptionData
		var action limitAction
		var own bool
		if ok {
			data, own = sub.data, sub.peerOwn
			action, _ = e.checkLimits(sub)
		}
		e.mu.RUnlock()
		if !ok || action == limitTerminate {
			continue
		}
		if own {
			return true
		}
		if e.recordArmed(id) && e.subscriberLive(data) == nil {
			return true
		}
	}
	return false
}

// SubscriberCountForPrefix counts active subscriptions for a given qualified pattern.
func (e *Engine) SubscriberCountForPrefix(pattern string) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.pathIndex[pattern])
}

// SubscriberIdentitiesForPrefix returns the identity hashes of subscribers for
// a given qualified pattern. Used by the redirect response to provide
// alternatives. Returns at most maxCount entries in randomized order.
// Excludes the given excludeIdentity (the requesting subscriber).
func (e *Engine) SubscriberIdentitiesForPrefix(pattern string, excludeIdentity hash.Hash, maxCount int) []hash.Hash {
	e.mu.RLock()
	defer e.mu.RUnlock()

	ids := e.pathIndex[pattern]
	if len(ids) == 0 {
		return nil
	}

	// Collect unique subscriber identities, excluding the requester.
	seen := make(map[hash.Hash]struct{})
	var identities []hash.Hash
	for _, id := range ids {
		sub, ok := e.subscriptions[id]
		if !ok {
			continue
		}
		ident := sub.data.SubscriberIdentity
		if ident == excludeIdentity {
			continue
		}
		if _, dup := seen[ident]; dup {
			continue
		}
		seen[ident] = struct{}{}
		identities = append(identities, ident)
	}

	// Randomize order to distribute load across alternatives.
	// Use a simple Fisher-Yates shuffle with time-based seed.
	if len(identities) > 1 {
		seed := time.Now().UnixNano()
		for i := len(identities) - 1; i > 0; i-- {
			j := int(seed>>uint(i)) % (i + 1)
			if j < 0 {
				j = -j
			}
			identities[i], identities[j] = identities[j], identities[i]
		}
	}

	if maxCount > 0 && len(identities) > maxCount {
		identities = identities[:maxCount]
	}
	return identities
}

// logf is for what an operator must see: it writes to the engine's logger,
// or the standard one when none was given.
func (e *Engine) logf(format string, args ...any) {
	if e.debugLog != nil {
		e.debugLog.Printf("subscription: "+format, args...)
		return
	}
	log.Printf("subscription: "+format, args...)
}

func (e *Engine) debugf(format string, args ...any) {
	if e.debugLog != nil {
		e.debugLog.Printf("subscription: "+format, args...)
	}
}

// Load scans the location index for subscription entities at
// system/subscription/* and rebuilds the engine's in-memory routing maps.
// Required after restart with persistent storage: subscription entities live
// in the tree (TreeSet at handle_subscribe time) but the engine's
// subscriptions/pathIndex maps are runtime-only and start empty on cold boot.
// Without this Load(), tree changes after restart would not match any
// subscription and no deliveries would fire — subscribers would silently
// stop receiving notifications.
//
// Must be called after SetLocationIndex and before StartDelivery. Safe to
// call multiple times — Register is idempotent on (SubscriptionID).
//
// Rationale: subscriptions are classified as PERSISTENT extension state, so
// the durable copy in the tree is authoritative and the runtime index is a
// derived cache that must be rebuilt on boot.
//
// localPeerID is this peer's id: each stored verdict is re-decided under it
// (rederiveDisclosure), as subscribe decided it under hctx.LocalPeerID. An
// empty one arms nothing — a load that cannot re-decide does not trust.
func (e *Engine) Load(localPeerID crypto.PeerID) {
	e.mu.RLock()
	li := e.locationIndex
	cs := e.store
	e.mu.RUnlock()
	if li == nil || cs == nil {
		return
	}
	if localPeerID == "" {
		e.logf("not loading subscriptions: no local peer id to re-decide their disclosure under")
		return
	}
	e.noteLocalPeer(localPeerID)
	// Only what is bound at system/subscription/{subscription_id} is armed
	// (SUBSCRIPTION §1.1, §2.1, §5.6). A subscription-typed entity bound
	// anywhere else was written by whoever could write that path, never went
	// through §3.1, and is not live before a restart: arming it after one is
	// S-3 (an exfiltration plant by any caller holding tree:put somewhere).
	// The record at a slot must also name that slot, so one slot cannot arm
	// a second id.
	loaded := 0
	for _, entry := range li.List(handlerPattern + "/") {
		id := entry.Path[strings.LastIndex(entry.Path, "/")+1:]
		if !strings.HasSuffix(strings.TrimSuffix(entry.Path, "/"+id), handlerPattern) {
			continue
		}
		ent, ok := cs.Get(entry.Hash)
		if !ok || ent.Type != types.TypeSubscription {
			continue
		}
		sub, err := types.SubscriptionDataFromEntity(ent)
		if err != nil || sub.SubscriptionID != id {
			continue
		}
		// The stored verdict and the capability it was reached under (A-67
		// DRAFT 3 Amendment 1 §13.1): a record lacking either is not armed,
		// and no default is guessed for it. A record subscribe wrote before
		// the pair existed does not re-arm; its subscriber subscribes again.
		if !types.ValidSubscriptionDisclosure(sub.Disclosure) || sub.SubscriberCapability.IsZero() {
			e.logf("not arming subscription %s at %s: no stored disclosure verdict (%q) or subscriber capability (zero=%v)",
				id, entry.Path, sub.Disclosure, sub.SubscriberCapability.IsZero())
			continue
		}
		// subscribe stores only an absolute pattern (qualifyPattern), and the
		// matcher reads a pattern as written: a bare "*" matches every peer's
		// paths, while the capability check below reads the same "*" as
		// peer-relative and admits it under a grant over this peer alone. So a
		// planted non-absolute pattern is not armed (py -20-a §3.1's bare-*
		// arm, at go's load road).
		if !strings.HasPrefix(sub.Pattern, "/") {
			e.logf("not arming subscription %s at %s: pattern %q is not absolute, and subscribe stores none that is not",
				id, entry.Path, sub.Pattern)
			continue
		}
		// Only a record subscribe wrote, and still the one it wrote last,
		// arms (binding-admission §20.1, §24.1): a generation under its
		// delivery authority, and the written mark on this exact record. A
		// record unsubscribe consumed or a renewal replaced, bound again by
		// a put, carries no mark and is not re-armed by a restart.
		if ok, err := e.subscribeWrote(cs, localPeerID, entry.Path, entry.Hash, sub); err != nil || !ok {
			e.logf("not arming subscription %s at %s: not the record subscribe last wrote there (binding-admission §24.1; %v)", id, entry.Path, err)
			continue
		}
		// The stored verdict is an optimisation, never authority (SA-PY-136).
		// system/subscription/{id} can be written by tree:put as well as by
		// subscribe, and a slot record names whatever capability hash its
		// writer chose. So the capability is re-decided (A-67 DRAFT 3
		// Amendment 2 §14.1): held, decodes, verifies and is live, its leaf
		// grantee the subscriber, granting subscribe over the pattern; and the
		// verdict is re-decided from it as subscribe decides it, the narrower
		// of stored and re-decided armed. An entry naming authority subscribe
		// never stored is never armed (Amendment 1 §4's direct-put row).
		disclosure, err := e.rederiveDisclosure(sub, localPeerID)
		if err != nil {
			e.debugf("not arming subscription %s at %s: %v", id, entry.Path, err)
			continue
		}
		if disclosure != sub.Disclosure {
			e.debugf("subscription %s at %s: stored disclosure %q narrowed to %q, re-decided from its capability",
				id, entry.Path, sub.Disclosure, disclosure)
			sub.Disclosure = disclosure
		}
		e.Register(sub)
		loaded++
	}
	if loaded > 0 {
		e.debugf("loaded %d subscriptions from tree", loaded)
	}
}

// disclosureRank orders the levels by what a notification carries.
func disclosureRank(d string) int {
	if d == types.SubscriptionDisclosureHashes {
		return 1
	}
	return 0
}

// subscriptionServeBound is this handler's serve bound (core §6.3
// serve_bound) as dispatch hands it to subscribe in hctx.ServeBound: the
// manifest's declared max_scope (capability.ServeBound). Load has no request
// context, and the bound is declared, so it is read from the declaration.
func subscriptionServeBound() []types.GrantEntry {
	return capability.ServeBound(NewHandler(nil).Manifest().MaxScope, types.CapabilityTokenData{}).Grants
}

// rederiveDisclosure re-decides at load what a stored subscription may
// disclose, from the capability it names, as subscribe decided it (A-67 DRAFT
// 3 Amendment 2 §14.1: "the stored verdict is never authority"). The
// capability must be held and decode; its leaf grantee must be the record's
// subscriber (subscribe's caller capability is the author's: core §5.2 binds
// the leaf grantee to the author, and SubscriberIdentity is the author); it
// must verify — every link's signature, its linkage and attenuation, a root
// this peer granted — from what subscribe kept; it must be live, as at
// delivery (subscriberLive); it must grant subscribe on system/subscription
// over the pattern, which dispatch checked before subscribe ran; and
// decideDisclosure — the function subscribe calls — runs over the pattern
// under the same serve bound. The result is the narrower of that and the
// stored verdict. Any check that fails, or a read that does, is an error, and
// nothing is armed on it.
func (e *Engine) rederiveDisclosure(sub types.SubscriptionData, localPeerID crypto.PeerID) (string, error) {
	capEnt, ok, err := store.GetEntityChecked(e.store, sub.SubscriberCapability)
	if err != nil {
		return "", fmt.Errorf("subscriber capability %s: read: %w", sub.SubscriberCapability, err)
	}
	if !ok {
		return "", fmt.Errorf("subscriber capability %s: not held", sub.SubscriberCapability)
	}
	capData, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil {
		return "", fmt.Errorf("subscriber capability %s: decode: %w", sub.SubscriberCapability, err)
	}
	if capData.Grantee.IsZero() || capData.Grantee != sub.SubscriberIdentity {
		return "", fmt.Errorf("subscriber capability %s: grantee %s is not the subscriber %s",
			sub.SubscriberCapability, capData.Grantee, sub.SubscriberIdentity)
	}
	// Verify (§14.1): the chain as dispatch verifies a presented one, from the
	// links, identities and signatures subscribe kept (KeepCapability). A
	// record naming a capability whose signatures are not held, or whose root
	// another peer granted, names authority this peer never verified.
	bundle, err := capability.CollectChainBundle(capEnt, e.store, e.locationIndex)
	if err != nil {
		return "", fmt.Errorf("subscriber capability %s: chain: %w", sub.SubscriberCapability, err)
	}
	if err := capability.VerifyChainStructure(capEnt, bundle, localPeerID); err != nil {
		return "", fmt.Errorf("subscriber capability %s: does not verify: %w", sub.SubscriberCapability, err)
	}
	// Root trust's record half (-K K2), as every local chain check reads it.
	// subscriberLive below reads the same record from the durable tree; at
	// load there is no request overlay, so the two agree.
	if err := capability.IssuedHere(capEnt, bundle, e.store, e.locationIndex); err != nil {
		return "", fmt.Errorf("subscriber capability %s: %w", sub.SubscriberCapability, err)
	}
	// Live (§14.1, "as at delivery"): not revoked, every link in its interval,
	// the root's issuance record held.
	if err := e.subscriberLive(sub); err != nil {
		return "", fmt.Errorf("subscriber capability %s: not live (%s): %w", sub.SubscriberCapability, livenessCode(err), err)
	}
	granter, err := capability.ResolveGranterPeerID(capData.Granter, e.store, localPeerID)
	if err != nil {
		return "", fmt.Errorf("subscriber capability %s: granter: %w", sub.SubscriberCapability, err)
	}
	if !capability.CheckPathPermission("subscribe", sub.Pattern, capData, handlerPattern, localPeerID, granter) {
		return "", fmt.Errorf("subscriber capability %s does not grant subscribe over %s", sub.SubscriberCapability, sub.Pattern)
	}
	derived := decideDisclosure(capEnt, e.store, subscriptionServeBound(), localPeerID, sub.Pattern)
	if disclosureRank(sub.Disclosure) < disclosureRank(derived) {
		return sub.Disclosure, nil
	}
	return derived, nil
}

// Register adds a subscription to the engine's index.
// sub.Pattern must be a qualified path pattern (e.g. "{peerID}/data/*").
func (e *Engine) Register(sub types.SubscriptionData) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.subscriptions[sub.SubscriptionID] = &activeSubscription{
		data:      sub,
		createdAt: time.UnixMilli(int64(sub.CreatedAt)),
	}
	e.pathIndex[sub.Pattern] = append(e.pathIndex[sub.Pattern], sub.SubscriptionID)
	e.debugf("registered subscription %s for pattern=%s", sub.SubscriptionID, sub.Pattern)
}

// RegisterPeerOwn arms the peer's own subscription for this process (A-67
// Amendment 3 §15.6). It is never written as a record, so no Load re-arms
// it; its owner re-makes it at start.
func (e *Engine) RegisterPeerOwn(sub types.SubscriptionData) {
	e.Register(sub)
	e.mu.Lock()
	if s, ok := e.subscriptions[sub.SubscriptionID]; ok {
		s.peerOwn = true
	}
	e.mu.Unlock()
}

// subscribeWrote reports whether the subscription record bound at path is one
// subscribe (or its renewal) wrote and is still the one it wrote last there:
// a retention generation under its delivery authority, and the written mark
// on the record (handler.RecordWritten). A non-nil error is a store failure.
func (e *Engine) subscribeWrote(cs store.ContentStore, local crypto.PeerID, path string, bound hash.Hash, sub types.SubscriptionData) (bool, error) {
	abs := capability.Canonicalize(path, local)
	ok, err := store.RetainsUnder(store.DurableContent(cs), store.BoundEffect(abs, handler.DeliveryAuthority(sub.DeliverToken, sub.SubscriberCapability)))
	if err != nil || !ok {
		return ok, err
	}
	return handler.RecordWritten(cs, abs, bound)
}

// recordArmed reports whether the record bound at system/subscription/{id} is
// one subscribe wrote and still the one it wrote last there (subscribeWrote).
// Anything else, including a store failure, is not armed.
func (e *Engine) recordArmed(id string) bool {
	e.mu.RLock()
	li, cs, local := e.locationIndex, e.store, e.localPeer
	e.mu.RUnlock()
	if li == nil || cs == nil {
		return false
	}
	path := handlerPattern + "/" + id
	bound, ok := li.Get(path)
	if !ok {
		return false
	}
	ent, ok := cs.Get(bound)
	if !ok || ent.Type != types.TypeSubscription {
		return false
	}
	sub, err := types.SubscriptionDataFromEntity(ent)
	if err != nil || sub.SubscriptionID != id {
		return false
	}
	armed, err := e.subscribeWrote(cs, local, path, bound, sub)
	return err == nil && armed
}

// IsPeerOwn reports whether id names an armed subscription of the peer's own.
func (e *Engine) IsPeerOwn(id string) bool {
	_, ok := e.peerOwnSubscriber(id)
	return ok
}

// peerOwnSubscriber returns the subscriber identity of an armed peer-own
// subscription.
func (e *Engine) peerOwnSubscriber(id string) (hash.Hash, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s, ok := e.subscriptions[id]
	if !ok || !s.peerOwn {
		return hash.Hash{}, false
	}
	return s.data.SubscriberIdentity, true
}

// liveAtDelivery is subscriberLive for a recorded subscription. The peer's
// own carries no capability: its authority is the peer's, for this process
// (A-67 Amendment 3 §15.6), and nothing about it can lapse.
//
// A delivery into a local inbox is also judged on the deliver token's own
// lifetime: its chain unexpired and unrevoked, its root recorded here. This
// peer is that inbox's peer, and a local delivery is dispatched under the
// subscription handler's own grant, so nothing else would see a link revoked
// or lapsed after subscribe (deliver-token DRAFT 2 §2.4 has the arrival
// check it; that half is held for the next check set). A remote inbox's peer
// judges its own token on arrival.
func (e *Engine) liveAtDelivery(sub types.SubscriptionData, peerOwn bool) error {
	if peerOwn {
		return nil
	}
	if err := e.subscriberLive(sub); err != nil {
		return err
	}
	if e.localDelivery(sub.DeliverURI) {
		if sub.DeliverToken.IsZero() {
			return fmt.Errorf("%w: no deliver token stored", ecerrors.ErrCapabilityDenied)
		}
		if err := e.storedCapabilityLive(sub.DeliverToken); err != nil {
			return fmt.Errorf("deliver token: %w", err)
		}
	}
	return nil
}

// localDelivery reports whether uri names an inbox on this peer. A bare path
// is this peer's by construction. An absolute one is compared with this
// peer's id, and with none recorded it is local too: the check it gates then
// runs, and fails closed on a token this peer did not root, rather than a
// missing id reading as "remote, not ours to judge".
func (e *Engine) localDelivery(uri string) bool {
	peer, absolute := capability.ExtractPeerStrict(uri)
	if !absolute {
		return true
	}
	e.mu.RLock()
	local := e.localPeer
	e.mu.RUnlock()
	return local == "" || peer == local
}

// noteLocalPeer records this peer's id, the first time one is known.
func (e *Engine) noteLocalPeer(id crypto.PeerID) {
	if id == "" {
		return
	}
	e.mu.Lock()
	if e.localPeer == "" {
		e.localPeer = id
	}
	e.mu.Unlock()
}

// Remove removes a subscription from the engine's index.
func (e *Engine) Remove(subscriptionID string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	sub, ok := e.subscriptions[subscriptionID]
	if !ok {
		return
	}

	// Remove from path index.
	pattern := sub.data.Pattern
	ids := e.pathIndex[pattern]
	for i, id := range ids {
		if id == subscriptionID {
			e.pathIndex[pattern] = append(ids[:i], ids[i+1:]...)
			break
		}
	}
	if len(e.pathIndex[pattern]) == 0 {
		delete(e.pathIndex, pattern)
	}

	delete(e.subscriptions, subscriptionID)
	e.debugf("removed subscription %s", subscriptionID)
}

// FindRenewal checks if a subscription already exists for the same subscriber,
// pattern, and callback URI. Returns the existing subscription ID or empty string.
func (e *Engine) FindRenewal(subscriberIdentity hash.Hash, pattern, callbackURI string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for id, sub := range e.subscriptions {
		if sub.data.SubscriberIdentity == subscriberIdentity &&
			sub.data.Pattern == pattern &&
			sub.data.DeliverURI == callbackURI {
			return id
		}
	}
	return ""
}

// OnTreeChange is the sync hook callback for the emit pipeline. Registered as
// "subscription/notification" at position 6 (after auto-version). Performs
// subscription matching and limit checking synchronously, then queues delivery
// requests for async processing by the delivery goroutine started via
// StartDelivery. Returns nil — subscriptions never halt the cascade.
func (e *Engine) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	// Map change type to event string.
	var eventStr string
	switch evt.ChangeType {
	case store.ChangeCreated:
		eventStr = "created"
	case store.ChangeModified:
		eventStr = "updated"
	case store.ChangeDeleted:
		eventStr = "deleted"
	default:
		return nil
	}

	// Find matching subscriptions against the qualified path.
	matchingIDs := e.matchSubscriptions(evt.Path)
	if len(matchingIDs) == 0 {
		return nil
	}

	notifURI := evt.Path

	e.debugf("event %s at %s matches %d subscriptions", eventStr, evt.Path, len(matchingIDs))

	for _, subID := range matchingIDs {
		e.mu.RLock()
		sub, ok := e.subscriptions[subID]
		e.mu.RUnlock()
		if !ok {
			continue
		}

		// Check event filter.
		if !containsEvent(sub.data.Events, eventStr) {
			continue
		}

		// The trigger reads the proof (binding-admission §25.1, §26): a
		// subscription whose record another writer replaced or removed has
		// ended, and its old bytes bound back do not re-arm it. The running
		// registration is not the proof; the record still being the one
		// subscribe last wrote is. A peer-own subscription has no record.
		if !sub.peerOwn && !e.recordArmed(subID) {
			e.debugf("subscription %s ended: its record is no longer the one subscribe last wrote", subID)
			e.Remove(subID)
			continue
		}

		// Extract chain causality from the triggering tree change for
		// §4.7 lost-marker chain_id inheritance per §4.5.
		chainID := ""
		if evt.Context != nil {
			chainID = evt.Context.ChainID
		}

		// Check limits. §4.7 requires the engine to bind a lost marker for
		// limit-exceeded suppression (rate_limited / max_events_reached /
		// max_duration_reached) — not silently drop.
		action, limitReason := e.checkLimits(sub)
		if action == limitDeny {
			e.bindLostMarker(chainID, sub.data.SubscriptionID, limitReason, sub.data.DeliverURI, 0, "")
			continue
		}
		if action == limitTerminate {
			e.bindLostMarker(chainID, sub.data.SubscriptionID, limitReason, sub.data.DeliverURI, 0, "")
			e.terminateSubscription(sub.data.SubscriptionID, "limit_reached")
			continue
		}

		// Validate delivery token before delivery. Token-side failures are
		// capability rejections per §4.7's three-class taxonomy — bind a
		// marker before terminating.
		deliverTokenEntity, ok := e.store.Get(sub.data.DeliverToken)
		if !ok {
			e.debugf("deliver token %s not found, terminating subscription %s",
				sub.data.DeliverToken, sub.data.SubscriptionID)
			e.bindLostMarker(chainID, sub.data.SubscriptionID, "deliver_token_missing", sub.data.DeliverURI, 0, "")
			e.terminateSubscription(sub.data.SubscriptionID, "deliver_token_missing")
			continue
		}

		// Check delivery token expiry.
		capData, err := types.CapabilityTokenDataFromEntity(deliverTokenEntity)
		if err != nil {
			e.debugf("invalid delivery token for subscription %s: %v", sub.data.SubscriptionID, err)
			e.bindLostMarker(chainID, sub.data.SubscriptionID, "deliver_token_invalid", sub.data.DeliverURI, 0, "")
			e.terminateSubscription(sub.data.SubscriptionID, "deliver_token_invalid")
			continue
		}
		if capability.CapabilityValidNow(capData) == capability.PastEnd { // S-8: one predicate (F ≥ end + S)
			e.debugf("delivery token expired for subscription %s", sub.data.SubscriptionID)
			e.bindLostMarker(chainID, sub.data.SubscriptionID, "deliver_token_expired", sub.data.DeliverURI, 0, "")
			e.terminateSubscription(sub.data.SubscriptionID, "deliver_token_expired")
			continue
		}

		// Each field reaches only a subscriber whose capability would reveal
		// it, as decided at subscribe (A-67 DRAFT 3 Amendment 1 §13.1): the
		// uri and the hashes with get, and otherwise the subscription_id and
		// event alone. No operation reveals a path without its hash, so there
		// is no uri-only level (Amendment 2 §14.1, G-20d-3). A level this
		// engine does not know discloses nothing beyond the event.
		notification := types.SubscriptionNotificationData{
			SubscriptionID: sub.data.SubscriptionID,
			Event:          eventStr,
		}
		if sub.data.Disclosure == types.SubscriptionDisclosureHashes {
			notification.URI = notifURI
			notification.Hash = evt.Hash
			notification.PreviousHash = evt.PreviousHash
		}
		notifEntity, err := notification.ToEntity()
		if err != nil {
			e.debugf("failed to create notification entity: %v", err)
			continue
		}

		// Inspect: emit-event fires here, at the matcher's "decided to
		// notify + built notification" boundary. Distinct from deliver
		// (fired at the wire-attempt boundary in deliveryLoop).
		e.fireEmit(EmitEvent{
			SubscriptionID:   sub.data.SubscriptionID,
			SourceChangeURI:  evt.Path,
			NotificationHash: notifEntity.ContentHash,
			Timestamp:        time.Now(),
		})

		if e.Deliver == nil {
			e.debugf("no deliver function configured, dropping notification")
			continue
		}

		deliveryReq := DeliveryRequest{
			RequestID:    fmt.Sprintf("notif-%s-%d", sub.data.SubscriptionID, time.Now().UnixNano()),
			DeliverURI:   sub.data.DeliverURI,
			DeliverToken: deliverTokenEntity,
			Params:       notifEntity,
			Resource:     &types.ResourceTarget{Targets: []string{sub.data.DeliverURI}},
			ChainID:      chainID, // §4.7: needed at deliveryLoop for lost-marker on transport failure
		}
		// Inherit cascade_depth from emission context (G-3, SUB §4.5).
		if evt.Context != nil && evt.Context.CascadeDepth != nil {
			deliveryReq.CascadeDepth = evt.Context.CascadeDepth
		}
		// EXTENSION-SUBSCRIPTION v3.14 §4.2: when the subscription opted into
		// include_payload, bundle the changed entity into the delivery
		// envelope's `included`. Removed events (Hash zero) bundle nothing.
		// Source-side resolution failure ⇒ hash-only fallback + debug log;
		// never fail-stop (the receiver MAY fall back to GET).
		// The body names more than the hash does, so it rides only a
		// subscription that discloses hashes (include_payload passed get at
		// subscribe, which is that verdict).
		if sub.data.IncludePayload && sub.data.Disclosure == types.SubscriptionDisclosureHashes && !evt.Hash.IsZero() {
			if ent, ok := e.store.Get(evt.Hash); ok {
				deliveryReq.Included = map[hash.Hash]entity.Entity{
					evt.Hash: ent,
				}
			} else {
				e.debugf("include_payload: entity %s unresolvable at delivery (sub=%s); delivering hash-only",
					evt.Hash, sub.data.SubscriptionID)
			}
		}

		// Queue for async delivery on the subscription's shard. Non-blocking:
		// drop if shard full. See `deliveryShards` field doc for the
		// deadlock-avoidance rationale. Drops are counted and exposed via
		// DroppedDeliveries() so operators can monitor saturation without
		// relying on debug logging.
		shard := e.shardFor(sub.data.SubscriptionID)
		select {
		case e.deliveryShards[shard] <- pendingDelivery{req: deliveryReq, subscriptionID: sub.data.SubscriptionID}:
		default:
			e.droppedDeliveries.Add(1)
			e.debugf("delivery shard full, dropping notification for subscription %s (shard=%d cap=%d, total dropped=%d)",
				sub.data.SubscriptionID, shard, cap(e.deliveryShards[shard]), e.droppedDeliveries.Load())
		}
	}
	return nil
}

// shardFor maps a subscription_id to a delivery-shard index via FNV-32 hash.
// Stable: a given subscription always lands in the same shard, which is what
// preserves within-subscription tree-change ordering (v3.15 §5.2 MUST).
func (e *Engine) shardFor(subscriptionID string) int {
	if len(e.deliveryShards) <= 1 {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(subscriptionID))
	return int(h.Sum32() % uint32(len(e.deliveryShards)))
}

// StartDelivery starts the async delivery shard pool that drains queued
// delivery requests from OnTreeChange. Call this after wiring engine.Deliver.
// Spawns one goroutine per shard; each owns its own queue. Within a shard
// (and therefore within a subscription, since FNV(subscription_id) is the
// shard key), deliveries are dispatched strictly in enqueue order — that is
// the EXTENSION-SUBSCRIPTION v3.15 §5.2 within-subscription ordering MUST.
// Across shards, deliveries proceed concurrently (§5.2 cross-subscription
// MAY parallelize; §11.2 SHOULD).
//
// The shards run until ctx is cancelled or Stop is called. Cancelling ctx
// does not wait for them; a host that is about to close the store the engine
// writes into calls Stop, which does.
func (e *Engine) StartDelivery(ctx context.Context) {
	workers := e.resolveDeliveryWorkers()
	perShard := e.resolveShardCapacity(workers)
	ctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	if prev := e.stopDelivery; prev != nil {
		e.stopDelivery = func() { prev(); cancel() }
	} else {
		e.stopDelivery = cancel
	}
	e.mu.Unlock()
	e.deliveryShards = make([]chan pendingDelivery, workers)
	e.deliveryWG.Add(workers)
	for i := range e.deliveryShards {
		e.deliveryShards[i] = make(chan pendingDelivery, perShard)
		go func(shard chan pendingDelivery) {
			defer e.deliveryWG.Done()
			e.deliveryLoop(ctx, shard)
		}(e.deliveryShards[i])
	}
}

// Stop ends the delivery shards and returns once every one of them has
// returned, so that nothing in the engine reads or binds into the store after
// it: the liveness read, the Deliver call and the §4.7 lost-marker bind all
// run inside a shard. A delivery in flight is handed a cancelled context and
// is waited for; notifications still queued are not delivered.
//
// If ctx ends first, Stop returns ctx.Err() and the shards are still
// stopping. Stop is safe to call more than once, and before StartDelivery.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	cancel := e.stopDelivery
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		e.deliveryWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetDeliveryQueueSize configures the total async delivery buffer capacity
// across all shards. Must be called BEFORE StartDelivery. A value <= 0 falls
// back to the default (defaultDeliveryQueueSize). Per-shard capacity = total
// / shard count (floored at 1).
//
// Tune up for high-throughput delivery (mount-time bursts, large peer
// fan-out). Tune down only if memory pressure is a concern; the default
// is sized for 1000+ -file mount bursts.
func (e *Engine) SetDeliveryQueueSize(n int) {
	e.deliveryQueueSize = n
}

// SetDeliveryWorkers configures the number of delivery shards (workers).
// Must be called BEFORE StartDelivery. A value <= 0 resolves to
// min(runtime.NumCPU(), maxDeliveryShards) at StartDelivery time. Each
// shard owns one goroutine and one queue; FNV-32(subscription_id) routes
// deliveries to a shard, which is what preserves within-subscription
// ordering while letting cross-subscription work proceed in parallel
// (EXTENSION-SUBSCRIPTION v3.15 §5.2; workbench-go K=4 → 3.8× microbench).
func (e *Engine) SetDeliveryWorkers(n int) {
	e.deliveryWorkers = n
}

func (e *Engine) resolveDeliveryWorkers() int {
	if e.deliveryWorkers > 0 {
		return e.deliveryWorkers
	}
	n := runtime.NumCPU()
	if n < 1 {
		n = 1
	}
	if n > maxDeliveryShards {
		n = maxDeliveryShards
	}
	return n
}

func (e *Engine) resolveShardCapacity(workers int) int {
	total := e.deliveryQueueSize
	if total <= 0 {
		total = defaultDeliveryQueueSize
	}
	per := total / workers
	if per < 1 {
		per = 1
	}
	return per
}

// DroppedDeliveries returns the running count of notification-delivery drops
// caused by a full delivery shard. Non-zero means a shard is undersized for
// the workload (or that Deliver is too slow). Monitor with an alert: any
// sustained growth indicates silent notification loss.
func (e *Engine) DroppedDeliveries() uint64 {
	return e.droppedDeliveries.Load()
}

// DeliveryQueueDepth returns the current total depth across all delivery
// shards. Useful for ops dashboards alongside DroppedDeliveries — when
// total depth approaches total capacity, drops are imminent. Note: drops
// happen per-shard, so a hot shard can drop while aggregate depth looks
// healthy.
func (e *Engine) DeliveryQueueDepth() int {
	total := 0
	for _, ch := range e.deliveryShards {
		total += len(ch)
	}
	return total
}

func (e *Engine) deliveryLoop(ctx context.Context, shard chan pendingDelivery) {
	for {
		select {
		case <-ctx.Done():
			return
		case pd, ok := <-shard:
			if !ok {
				return
			}
			// Delivery-time liveness (A-67 DRAFT 3 Amendment 1 §13.1): the
			// capability the verdict was reached under must still be live
			// when each notification, and any include_payload body with it,
			// leaves. One that is not ends the subscription, as unsubscribe
			// would, and nothing further is delivered: a notification still
			// queued for an ended subscription is dropped here too. A check
			// that could not be read withholds only this notification.
			e.mu.RLock()
			activeSub, registered := e.subscriptions[pd.subscriptionID]
			var subData types.SubscriptionData
			peerOwn := false
			if registered {
				subData = activeSub.data
				peerOwn = activeSub.peerOwn
			}
			e.mu.RUnlock()
			if !registered {
				e.debugf("subscription %s ended; dropping a queued notification", pd.subscriptionID)
				continue
			}
			if err := e.liveAtDelivery(subData, peerOwn); err != nil {
				// A liveness end binds §4.7's `lost` marker, its {reason}
				// the code the failed check answers (A-67 §14.1, G-20d-3):
				// no new vocabulary, as §4.7 already requires a marker on a
				// capability rejection.
				code := livenessCode(err)
				if code == "storage_error" {
					// A check that could not run is no verdict (§13.1 ends
					// on "not live", §14.1 binds "the code the failed check
					// answers"): this notification is withheld and marked
					// lost, and the subscription stays armed, as Load leaves
					// a record it could not re-decide. Rust's reading, which
					// go recommends to arch (rust R-28f-1, go R-28f-2).
					e.logf("subscription %s: liveness of %s could not be read (%v); withholding this notification", pd.subscriptionID, subData.SubscriberCapability, err)
					e.bindLostMarker(pd.req.ChainID, pd.subscriptionID, code, pd.req.DeliverURI, livenessStatus(code), code)
					continue
				}
				e.logf("subscription %s: subscriber capability %s is not live (%v); ending it", pd.subscriptionID, subData.SubscriberCapability, err)
				e.bindLostMarker(pd.req.ChainID, pd.subscriptionID, code, pd.req.DeliverURI, livenessStatus(code), code)
				e.terminateSubscription(pd.subscriptionID, code)
				continue
			}
			deliverErr := e.Deliver(ctx, pd.req)
			// Inspect: deliver-event fires here regardless of outcome.
			// Status 0 + non-empty ErrorCode = transport error; otherwise
			// the Deliver fn surfaces 2xx success or 4xx/5xx failure
			// inside its own return shape (today: nil/non-nil error only).
			devt := DeliverEvent{
				SubscriptionID:   pd.subscriptionID,
				NotificationHash: pd.req.Params.ContentHash,
				DeliverURI:       pd.req.DeliverURI,
				Timestamp:        time.Now(),
			}
			if deliverErr != nil {
				devt.ErrorCode = deliverErr.Error()
			} else {
				devt.Status = 200
			}
			e.fireDeliver(devt)

			if deliverErr != nil {
				// §4.7 transport-failure marker. Engine — not dispatcher —
				// owns this binding so CAT-CHAIN-COMPLETION sees a uniform
				// path family across impls. Reason "delivery_failed" is a
				// catch-all for transport/handler-rejection failures where
				// the DeliverFunc surfaces only an error (today's contract);
				// when DeliverFunc evolves to surface structured codes (e.g.,
				// capability_denied, recv_timeout), the {reason} should
				// upgrade to the specific code per CONTINUATION §3.10.5.
				e.bindLostMarker(pd.req.ChainID, pd.subscriptionID, "delivery_failed",
					pd.req.DeliverURI, 0, deliverErr.Error())
				e.debugf("notification delivery failed for subscription %s: %v",
					pd.subscriptionID, deliverErr)
				continue
			}
			// Update delivery tracking.
			e.mu.Lock()
			if activeSub, ok := e.subscriptions[pd.subscriptionID]; ok {
				activeSub.deliveredCount++
				activeSub.lastDelivery = time.Now()
			}
			e.mu.Unlock()
		}
	}
}

// subscriberLive reports, as an error, why the capability a subscription was
// made under is no longer live (A-67 DRAFT 3 Amendment 1 §13.1: "not revoked,
// not expired, its record held under -K"); nil means live. Every read goes
// through the checked channels, and a read that fails is not live: a failed
// marker or record read is never "not revoked" or "held" (core -K DRAFT 3
// §3.3, Amendment 1 item 3). The chain resolves from the store, where
// subscribe kept it.
//
// The error carries the code the failed check answers (livenessCode): a
// revocation is ecerrors.ErrCapabilityRevoked, a link outside its interval
// ErrCapabilityExpired / ErrCapabilityNotYetValid (from ChainValidity), a read
// that failed ecerrors.ErrStorage, and anything else ErrCapabilityDenied — a
// capability or chain not held, or a root with no issuance record, which is
// what dispatch answers for each (execute.go's IssuedHere step).
func (e *Engine) subscriberLive(sub types.SubscriptionData) error {
	if sub.SubscriberCapability.IsZero() {
		return fmt.Errorf("%w: no subscriber capability stored", ecerrors.ErrCapabilityDenied)
	}
	return e.storedCapabilityLive(sub.SubscriberCapability)
}

// storedCapabilityLive is subscriberLive's predicate over any capability the
// subscription stored with its chain: held, every link a
// system/capability/token (-H Amendment 2) and in its interval, not revoked,
// its root's issuance record held (capability.StoredAuthorityLive).
func (e *Engine) storedCapabilityLive(capHash hash.Hash) error {
	return capability.StoredAuthorityLive(e.store, e.locationIndex, capHash)
}

// livenessCode is the wire code of the check subscriberLive failed, which is
// the {reason} of the `lost` marker a liveness end binds (A-67 §14.1). The
// specific codes are tested first: ErrCapabilityExpired and
// ErrCapabilityNotYetValid travel wrapped together with ErrCapabilityDenied.
func livenessCode(err error) string {
	switch {
	case errors.Is(err, ecerrors.ErrStorage):
		return "storage_error"
	case errors.Is(err, ecerrors.ErrCapabilityRevoked):
		return "capability_revoked"
	case errors.Is(err, ecerrors.ErrCapabilityExpired):
		return "capability_expired"
	case errors.Is(err, ecerrors.ErrCapabilityNotYetValid):
		return "capability_not_yet_valid"
	}
	return "capability_denied"
}

// livenessStatus is the status that code is answered with (core §3.3).
func livenessStatus(code string) uint {
	if code == "storage_error" {
		return 500
	}
	return 403
}

type limitAction int

const (
	limitAllow     limitAction = iota
	limitDeny                  // Drop notification, don't terminate.
	limitTerminate             // Terminate subscription.
)

// checkLimits returns the action plus the canonical §4.7 marker reason for
// non-allow outcomes. Reason is empty for limitAllow. The reason vocabulary
// matches EXTENSION-SUBSCRIPTION §4.7: rate_limited / max_events_reached /
// max_duration_reached.
func (e *Engine) checkLimits(sub *activeSubscription) (limitAction, string) {
	limits := sub.data.Limits
	if limits == nil {
		return limitAllow, ""
	}

	if limits.MaxEvents != nil {
		if sub.deliveredCount >= *limits.MaxEvents {
			return limitTerminate, "max_events_reached"
		}
	}

	if limits.MaxDurationMs != nil {
		elapsed := uint64(time.Since(sub.createdAt).Milliseconds())
		if elapsed >= *limits.MaxDurationMs {
			return limitTerminate, "max_duration_reached"
		}
	}

	if limits.RateLimit != nil && *limits.RateLimit > 0 {
		// Simple rate limiting: check if last delivery was within the rate window.
		// Rate limit is max notifications per minute.
		if !sub.lastDelivery.IsZero() {
			minInterval := time.Minute / time.Duration(*limits.RateLimit)
			if time.Since(sub.lastDelivery) < minInterval {
				return limitDeny, "rate_limited"
			}
		}
	}

	return limitAllow, ""
}

// SetOwnCodeIdentity names this peer's system/peer hash, which SUBSCRIPTION's
// own grant is verified under. Without it the hash is derived from the peer
// id, which a SHA-256-form peer id cannot give.
func (e *Engine) SetOwnCodeIdentity(identity hash.Hash) {
	e.ownMu.Lock()
	e.ownIdentity, e.own = identity, nil
	e.ownMu.Unlock()
}

// ownIndex is the index the engine's own code writes through: the peer's,
// judged against SUBSCRIPTION's grant (handler.OwnCode). nil before the
// engine has an index.
func (e *Engine) ownIndex() store.LocationIndex {
	e.mu.RLock()
	li, local := e.locationIndex, e.localPeer
	e.mu.RUnlock()
	if li == nil {
		return nil
	}
	e.ownMu.Lock()
	defer e.ownMu.Unlock()
	if e.own == nil || e.ownPeer != local {
		identity := e.ownIdentity
		if identity.IsZero() && local != "" {
			identity, _ = types.ComputePeerIdentityHashFromPeerID(local)
		}
		e.own, e.ownPeer = handler.NewOwnCode(e.store, li, local, identity, handlerPattern), local
	}
	return e.own.Index()
}

func (e *Engine) terminateSubscription(subscriptionID, reason string) {
	e.debugf("terminating subscription %s: %s", subscriptionID, reason)

	// Remove from engine index.
	e.Remove(subscriptionID)

	// Remove subscription entity from tree: SUBSCRIPTION's own code, under
	// its grant (core -C Am. 8 §14). A refusal leaves the entity bound, and
	// Load re-arms it at the next start; it is logged, never dropped.
	path := "system/subscription/" + subscriptionID
	if w := e.ownIndex(); w != nil {
		if _, _, err := w.Remove(path); err != nil {
			log.Printf("[subscription] terminating %s: the removal of %s failed: %v", subscriptionID, path, err)
		}
	}

	// Any end §3 gives a subscription ends its retention of the delivery
	// token's chain (companion DRAFT 8 item 20), and with it the proof that
	// subscribe wrote the record (binding-admission §24.1, §25.1): every
	// written mark and every generation at its path, by this ender itself,
	// whatever index the engine has and whether or not a commit observer is
	// wired; and the pre-generation effect. A release that depended on the
	// index re-armed the entry at the next start when its bytes were bound
	// back.
	e.mu.RLock()
	abs := capability.Canonicalize(path, e.localPeer)
	e.mu.RUnlock()
	for _, prefix := range []string{store.WrittenPrefix(abs), store.BoundPrefix(abs)} {
		if err := store.ReleaseExcept(store.DurableContent(e.store), prefix, ""); err != nil {
			e.debugf("terminating subscription %s: release: %v", subscriptionID, err)
		}
	}
	if err := store.Release(store.DurableContent(e.store), subscriptionEffect(subscriptionID)); err != nil {
		e.debugf("terminating subscription %s: release: %v", subscriptionID, err)
	}
}

// subscriptionEffect names the declared effect that retains a subscription's
// delivery token chain: the subscription, by its id.
func subscriptionEffect(subscriptionID string) string {
	return store.EffectAt("subscription", "system/subscription/"+subscriptionID)
}

// matchSubscriptions finds all subscription IDs whose pattern matches the qualified path.
func (e *Engine) matchSubscriptions(path string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var matched []string
	for pattern, ids := range e.pathIndex {
		if matchPattern(pattern, path) {
			matched = append(matched, ids...)
		}
	}

	return matched
}

// matchPattern checks if a path matches a subscription pattern. SUBSCRIPTION
// §4.3: "Subscription patterns use the same matching rules as capability
// patterns (ENTITY-CORE-PROTOCOL.md §5.4)", so it is §5.4's matcher, not a
// copy of it. The copy had no peer-wildcard arm, so a subscription to
// /*/data/* was accepted and never matched (G-3). It rides with -M's fix,
// never alone: with G-3 alone a /*/-patterned subscription starts delivering
// through an exclude PatternsOverlap still skipped.
func matchPattern(pattern, path string) bool {
	return capability.MatchesPattern(path, pattern)
}

func containsEvent(events []string, event string) bool {
	for _, e := range events {
		if e == event {
			return true
		}
	}
	return false
}
