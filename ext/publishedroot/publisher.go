// Package publishedroot owns the publishing half of
// `system/peer/published-root` per PROPOSAL-PEER-MANIFEST-STATIC-HANDSHAKE §4
// (NORMATIVE-LOCKED). It is the §1.1 tree anchor: the publisher
// signs the current tree-root hash so a consumer reaching the manifest by an
// untrusted path (e.g., a CDN intermediary) can verify the root claim against
// the publisher's identity key, walk TREE_GET from that signed root, and
// reject every off-chain binding the host might fabricate.
//
// The Publisher watches a configured prefix's RootTracker output via a sync
// hook (position 6/7 — after rootTracker writes the new root, before async
// emit). On every observed change it mints a new system/peer/published-root
// entity with a monotonic Seq, binds it at the canonical storage path, and
// binds its signature at the V7 §5.2/§975 invariant-pointer
// `system/signature/{published_root_hash_hex}`. The most-recently-bound
// entity is exposed via `Current()` so the http-poll publisher
// (ext/httplive PollHandler.Manifest) can serve it as MANIFEST_GET's body.
//
// Authority (keypair + identity) is wired post-construction via
// SetupAuthority — same lifecycle as historyRecorder / identityH / etc. so
// the hook registration order in entity-peer/main.go does not change.
package publishedroot

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PrefixForLocalPeer is the conventional root-tracker prefix the publisher
// follows when the operator wants "publish whatever lives under
// `system/`." RootTracker rejects the empty prefix (its reloadConfigsLocked
// drops `prefix == ""`), so we pick a meaningful umbrella that covers the
// peer's authored content. Operators wanting a narrower or wider domain
// pass their own prefix via NewPublisher.
//
// `system/` covers the peer's complete authored state: handlers, identity
// certs, role assignments, content bindings under `system/content/...`,
// signatures, and everything else this peer signs into its own tree.
// `local/files/...` (operator file mounts) is intentionally excluded —
// those bindings live outside `system/` and are local-shape state, not
// part of the published self-description.
const PrefixForLocalPeer = "system/"

// publishedPrefix renders a tracker prefix in the form EXTENSION-TREE §3.3a
// requires on the wire: a non-empty prefix MUST end with "/", and "/" is the
// universal tree.
//
// The tracker stores prefixes without a guaranteed trailing slash (its config
// path derivation trims one), so normalize here rather than at every call site
// — a prefix that reaches the wire without its slash is not a cosmetic defect:
// `absolute_prefix + relative_key` would concatenate straight into a wrong
// path, and §3.3's trim would not be its inverse.
func publishedPrefix(prefix string) string {
	if prefix == "" {
		return "/"
	}
	if strings.HasSuffix(prefix, "/") {
		return prefix
	}
	return prefix + "/"
}

// PublisherHandlerPattern is the MutationContext.HandlerPattern tag the
// publisher stamps on its own LI writes (published-root binding + signature
// invariant pointer), naming the writer of each. tree.RootTracker keeps both
// out of the tracked root by PATH (tree.summaryExcludes), not by this tag, so
// a full rebuild excludes them too; otherwise publisher writes inside the
// tracked prefix would advance the trie root and fire the publisher again.
const PublisherHandlerPattern = "publishedroot/publisher"

// Publisher mints and binds successive system/peer/published-root entities
// in response to RootTracker writes. It is safe for concurrent use; the
// internal mutex serializes Publish so seq monotonicity holds even when
// two cascades race the same root path.
type Publisher struct {
	cs       store.ContentStore
	tracker  *tree.RootTracker
	prefix   string
	debugLog *log.Logger
	// trackerWrote is the tracker's Wrote: whether a root the tree-change
	// event carries is one the tracker itself wrote. A field so this
	// package's tests can drive the coalescing path with synthetic roots.
	trackerWrote func(prefix string, root hash.Hash) bool

	mu         sync.Mutex
	li         store.LocationIndex
	kp         *crypto.Keypair
	identity   *entity.Entity
	peerIDHash hash.Hash // content_hash of the publisher's system/peer entity (for signature.signer)
	peerID     string    // Base58 peer-id per V7 §1.5 (for published-root.peer_id, Ruling-1)
	lastSeq    uint64
	lastHash   *hash.Hash // content_hash of the most-recently-bound published-root
	lastEntity *entity.Entity
	// rootPath is the LI path RootTracker writes the tracked root to:
	// tree.RootStoragePath, keyed by the absolute prefix (H-5), so it is known
	// only once SetupAuthority names the peer. Atomic because OnTreeChange
	// reads it on every binding before taking mu; empty matches nothing.
	rootPath    atomic.Pointer[string]
	authorityOK bool
	publishing  bool // re-entry guard: exactly one publish drain runs at a time

	// dirty is the SINGLE coalescing slot: the newest tracked root observed
	// since it was last published, or nil when the published root is caught
	// up. Every OnTreeChange overwrites it UNDER p.mu, and because that hook
	// fires synchronously and in tracked-root order (RootTracker serializes
	// root advances under its per-prefix mutex and emits inline), this slot
	// always holds the genuinely NEWEST root — never a stale midpoint. The
	// publish drain consumes it, and the "consume-or-clear-publishing"
	// decision happens under one lock hold, so a root recorded during a
	// publish is never lost (the classic lost-wakeup this structure prevents).
	//
	// This one slot is why convergence (§6.5.6) holds under adversarial
	// goroutine scheduling. The earlier undebounced design spawned one
	// goroutine PER advance, each carrying a CAPTURED evt.Hash, and let them
	// race: under CPU starvation a late goroutine holding an OLD root could
	// publish last, leaving the published root behind the tracked root forever
	// — a convergence FAILURE, not merely a slow one. It was reproducible at
	// GOMAXPROCS=1 over a 5000-write burst, and the signature of the bug was
	// seq>writes with converged=false: the work was done, the wrong root
	// landed last. Routing every advance through this newest-wins slot removes
	// the captured hashes, and the race with them. The debounced path was
	// always immune for exactly this reason — it already used the slot.
	//
	// Debounce coalescing (§6.5.6: "coalescing / debouncing is explicitly
	// permitted — a signature per tree:put is write-amplifying and is not the
	// intent; a cascade SHOULD produce one republish, not one per binding").
	// timerArmed guards a single scheduled flush; debounce>0 delays the flush,
	// a zero/negative debounce fires it immediately on its own goroutine.
	// Either way the flush publishes whatever `dirty` holds when it runs.
	debounce   time.Duration
	dirty      *hash.Hash
	timerArmed bool
}

// DefaultDebounce is the trailing-edge coalescing window.
//
// Chosen against the two numbers that bound it. §6.5.6 permits up to a
// 30 s maximum convergence delay, and measured publish cost is ~21 µs
// with post-burst convergence ~1 ms — so a window of tens of ms collapses
// a burst into a single signature while leaving convergence three-plus
// orders of magnitude inside the ceiling. 25 ms is also far below every
// consumer-visible wait in the suite (serving_mode polls for 10 s), so it
// is invisible to conformance timing while removing most of the
// amplification.
//
// It is a trailing-edge debounce, not a rate limit: the timer measures
// quiet, and the LAST root observed is the one published. A burst of any
// length therefore costs one signature, and the value published is always
// the newest — never a stale midpoint.
const DefaultDebounce = 25 * time.Millisecond

// PublisherOption configures a Publisher at construction.
type PublisherOption func(*Publisher)

// WithDebounce sets the coalescing window. Zero or negative disables
// debouncing entirely — every tracked-root advance publishes immediately,
// which is the maximum-freshness / maximum-amplification end of the trade
// §6.5.6 describes. Convergence holds either way: both settings feed the
// same newest-wins `dirty` slot, differing only in WHEN the flush fires.
func WithDebounce(d time.Duration) PublisherOption {
	return func(p *Publisher) { p.debounce = d }
}

// NewPublisher builds a publisher that watches the rootTracker for prefix
// and is ready to publish once SetupAuthority is called. cs / tracker are
// captured at construction so the hook closure can be registered with the
// peer.WithNamedSyncHook builder option before peer.New runs; the
// location-index (which only exists in its namespaced form after peer
// construction) is supplied later via SetupAuthority.
//
// debugLog may be nil. The publisher silently no-ops (with debug log if
// set) until SetupAuthority lands the LI + keypair + identity entity.
func NewPublisher(cs store.ContentStore, tracker *tree.RootTracker, prefix string, debugLog *log.Logger, opts ...PublisherOption) *Publisher {
	p := &Publisher{
		cs:       cs,
		tracker:  tracker,
		prefix:   prefix,
		debugLog: debugLog,
		debounce: DefaultDebounce,
	}
	if tracker != nil {
		p.trackerWrote = tracker.Wrote
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// SetupAuthority wires the publisher's location index + signing identity.
// Must be called after peer construction (li comes from p.LocationIndex(),
// which is the NamespacedIndex; kp + identity from peer.New). Performs an
// initial Publish against the tracker's current root if any is present.
//
// EnableTracking, when true, writes a system/tree/tracking-config that
// enables incremental trie-root maintenance for the publisher's prefix.
// This is what makes MANIFEST_GET serve a non-empty manifest on a fresh
// peer that hasn't yet had a TrackingConfig declared; without it, the
// RootTracker has no root and Publish has nothing to sign.
func (p *Publisher) SetupAuthority(li store.LocationIndex, kp crypto.Keypair, identity entity.Entity, enableTracking bool) error {
	p.mu.Lock()
	p.li = li
	p.kp = &kp
	p.identity = &identity
	// V7 §1.5 / v7.65 Amendment 1: peer identity hash is the content_hash of
	// the canonical system/peer entity (the same hash IdentityEntity() emits).
	// Kept for the signature entity's signer field (V7 §5.2 — signer is a hash).
	p.peerIDHash = identity.ContentHash
	// Ruling-1 (cross-impl-run absorption): published-root.peer_id is
	// the Base58 peer-id per V7 §1.5, not a hash. Derived once at authority-
	// setup time and reused for every Publish.
	p.peerID = string(crypto.PeerIDFromKeypair(kp))
	rootPath := tree.RootStoragePath(p.prefix, p.peerID)
	p.rootPath.Store(&rootPath)
	p.authorityOK = true

	// Recover seq + predecessor from the store so a restart CONTINUES the
	// monotonic chain instead of restarting at seq=1 from zeroed process
	// memory. §6.5.3.1 makes seq monotonicity a rollback defense: a publisher
	// that restarts at 1 makes every consumer that already saw seq=N reject
	// the new head as a rollback — the defense working as designed against a
	// bug. The bound head is the content hash at the canonical head-pointer
	// path, so it is also the predecessor for the next publish. (Found by
	// workbench-go's cross-impl run; ROUTING-2026-08-18-p §6.)
	if h, ok := li.Get(types.PublishedRootStoragePath()); ok {
		if ent, ok := p.cs.Get(h); ok {
			if pr, err := types.PublishedRootDataFromEntity(ent); err == nil {
				p.lastSeq = pr.Seq
				recovered := h
				p.lastHash = &recovered
			}
		}
	}
	p.mu.Unlock()

	if enableTracking {
		if err := p.enableTrackingConfig(); err != nil {
			return fmt.Errorf("enable tracking-config: %w", err)
		}
	}

	// Initial publish if the tracker already has a root for our prefix
	// (peer constructed with seed-data already, or restart from sqlite).
	// When enableTracking just fired a cascade that's already spawned an
	// async publish, this call races against that spawned goroutine and
	// the re-entry guard fires errPublishInProgress — that's the right
	// state; the spawned publish covers this root.
	if root, ok := p.tracker.Root(p.prefix); ok && !root.IsZero() {
		if _, err := p.Publish(root); err != nil && err != errPublishInProgress {
			return fmt.Errorf("initial publish: %w", err)
		}
	}
	return nil
}

// enableTrackingConfig writes a system/tree/tracking-config entity for
// p.prefix at the conventional naming path system/tree/tracking-config/
// publishedroot. Per EXTENSION-TREE v3.8 §3.4.1a the RootTracker scans
// these on every binding-cascade and enables / disables tracking; writing
// one now means the next root-bearing tree change emits at
// system/tree/root/{prefix}, which our OnTreeChange picks up.
func (p *Publisher) enableTrackingConfig() error {
	cfg := types.TrackingConfigData{
		Prefix:  p.prefix,
		Enabled: true,
	}
	ent, err := cfg.ToEntity()
	if err != nil {
		return err
	}
	h, err := p.cs.Put(ent)
	if err != nil {
		return err
	}
	// The conventional path; "publishedroot" labels who installed it so it
	// can be removed cleanly by name. Multiple TrackingConfigs CAN coexist
	// per RootTracker; ours doesn't displace operator-installed ones.
	cfgPath := "system/tree/tracking-config/publishedroot"
	if err := p.li.Set(cfgPath, h); err != nil {
		return err
	}
	return nil
}

// Current returns the most recently bound published-root entity (and true)
// or nil/false if no publish has happened yet. http-poll's MANIFEST_GET
// route reads this and serves the ECF-encoded entity body.
func (p *Publisher) Current() (*entity.Entity, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastEntity == nil {
		return nil, false
	}
	cp := *p.lastEntity
	return &cp, true
}

// Publish mints a new system/peer/published-root binding rootHash, signs it
// with the publisher's keypair, binds both at their canonical storage paths,
// and then drains any newer root the coalescing slot has accumulated. Seq
// monotonicity is enforced internally: every mint uses lastSeq+1. Returns the
// last bound published-root entity.
//
// This is the DIRECT entry point — SetupAuthority's initial publish and the
// fixture / benchmark drivers use it to publish an exact root. The sync-hook
// path (OnTreeChange) does NOT come through here with a captured per-event
// hash; it feeds the newest-wins slot and lets flushDirty run the drain. That
// separation is the fix for the §6.5.6 convergence failure — see the `dirty`
// field comment and publishPending.
func (p *Publisher) Publish(rootHash hash.Hash) (entity.Entity, error) {
	return p.publishPending(&rootHash)
}

// maxTrailingRepublishes bounds the drain loop so a pathological feedback
// loop degrades into a visible stall rather than a spinning goroutine. The
// RootTracker keeps our own bindings out of the tracked root, so they do
// not advance the tracked root, and a burst-that-stopped drains in one or
// two rounds.
const maxTrailingRepublishes = 64

// publishPending runs the single publish drain. At most one runs at a time
// (the `publishing` guard); a concurrent caller records its root in the
// coalescing slot and returns errPublishInProgress, leaving the work to the
// in-flight drain. If seed is non-nil it is published first (the direct
// Publish entry point); the drain then publishes successive NEWEST roots from
// `dirty` until the published root is caught up.
//
// The convergence-critical invariant lives at the loop head: reading `dirty`
// (or finding it empty) and clearing `publishing` happen under ONE lock hold.
// Split across two, a root recorded between "dirty is empty" and
// "publishing = false" would see publishing still set, park itself in
// `dirty`, and then be dropped by a drain that has already decided to exit —
// the exact lost wakeup this structure exists to prevent.
func (p *Publisher) publishPending(seed *hash.Hash) (entity.Entity, error) {
	p.mu.Lock()
	if !p.authorityOK {
		p.mu.Unlock()
		return entity.Entity{}, fmt.Errorf("publishedroot.Publish: authority not configured")
	}
	if p.publishing {
		// A drain is in flight (a concurrent caller, or our own LI-write
		// cascade re-entering us). Record this root as the newest pending
		// edge rather than discarding it: the in-flight drain republishes it
		// before it returns. Newest-wins, because the drain always reads the
		// latest value of the slot — and dropping it is exactly the lost
		// wakeup that broke convergence when the burst had already stopped.
		if seed != nil {
			s := *seed
			p.dirty = &s
		}
		p.mu.Unlock()
		return entity.Entity{}, errPublishInProgress
	}
	p.publishing = true
	p.timerArmed = false
	next := seed
	p.mu.Unlock()

	var last entity.Entity
	var lastTarget hash.Hash
	have := false
	for round := 0; round < maxTrailingRepublishes; round++ {
		p.mu.Lock()
		if next == nil {
			next = p.dirty
			p.dirty = nil
		}
		if next == nil || (have && *next == lastTarget) {
			// Caught up. Clearing `publishing` here, under the SAME lock hold
			// that just found the slot empty (or unchanged), is what closes
			// the lost-wakeup window: a concurrent OnTreeChange either set
			// `dirty` before this read (so we see it and loop) or runs after
			// this unlock (so it sees publishing=false and arms a fresh flush).
			p.publishing = false
			p.mu.Unlock()
			return last, nil
		}
		target := *next
		next = nil
		p.mu.Unlock()

		ent, err := p.publishOnce(target)
		if err != nil {
			p.clearPublishing()
			return entity.Entity{}, err
		}
		last = ent
		lastTarget = target
		have = true
	}
	p.clearPublishing()
	if p.debugLog != nil {
		p.debugLog.Printf("[publishedroot] trailing republish bound (%d) hit; tracked root may still be ahead",
			maxTrailingRepublishes)
	}
	return last, nil
}

func (p *Publisher) clearPublishing() {
	p.mu.Lock()
	p.publishing = false
	p.mu.Unlock()
}

// publishOnce mints, signs and binds exactly one published-root for
// rootHash. It assumes the caller holds the `publishing` flag.
func (p *Publisher) publishOnce(rootHash hash.Hash) (entity.Entity, error) {
	p.mu.Lock()
	p.lastSeq++
	pr := types.PublishedRootData{
		PeerID:   p.peerID,
		RootHash: rootHash,
		// EXTENSION-TREE §3.3a: REQUIRED, and MUST end with "/". We publish the
		// prefix we actually track, so a consumer reconstructs paths as
		// `absolute_prefix + relative_key` against the same operand we trimmed
		// with — never a default and never an inference.
		Prefix:      publishedPrefix(p.prefix),
		Seq:         p.lastSeq,
		PublishedAt: uint64(time.Now().UnixMilli()),
		Predecessor: p.lastHash,
	}
	li := p.li
	kp := *p.kp
	cs := p.cs
	peerIDHash := p.peerIDHash
	p.mu.Unlock()

	prEntity, err := pr.ToEntity()
	if err != nil {
		return entity.Entity{}, fmt.Errorf("encode published-root: %w", err)
	}

	sigBytes := kp.Sign(prEntity.ContentHash.Bytes())
	sigData := types.SignatureData{
		Target: prEntity.ContentHash,
		Signer: peerIDHash,

		Signature: sigBytes,
	}
	sigEntity, err := sigData.ToEntity()
	if err != nil {
		return entity.Entity{}, fmt.Errorf("encode published-root signature: %w", err)
	}

	if _, err := cs.Put(prEntity); err != nil {
		return entity.Entity{}, fmt.Errorf("store published-root: %w", err)
	}

	// Self-tagging so the rootTracker can break the publish-feedback loop.
	// Without this, the publisher's own writes (published-root entity at
	// system/peer/published-root/{peer_id}, signature at system/signature/{hex})
	// land inside the tracked prefix system/, the rootTracker rebuilds the trie
	// to include the new entity hash, the trie-root path advances, that fires
	// publisher.OnTreeChange, which Publishes again — ad infinitum. Seq counter
	// runs away (observed at ~55/s with no external traffic), and ClosureScope's
	// memoized closure for the previous head is invalidated before any consumer
	// CONTENT_GET can complete, producing the 404 storm that caused
	// published_root.v4/v5/v7 to SKIP under the orchestrator.
	publisherCtx := &store.MutationContext{
		AuthorHash:     peerIDHash,
		HandlerPattern: PublisherHandlerPattern,
		Operation:      "publish",
	}
	// ORDER IS LOAD-BEARING: bind the SIGNATURE first, the published-root
	// second.
	//
	// The published-root binding is what makes a new head VISIBLE, and
	// ClosureScope memoizes its member set per head. Binding the head first
	// opens a window in which a consumer can observe head H, build and cache
	// a snapshot for H, and miss the signature that had not yet been bound —
	// and because the snapshot is keyed by head, it stays wrong until the
	// head advances again. The manifest is then served but unverifiable.
	//
	// Rapid republishing hid this: the head advanced within milliseconds and
	// the next snapshot picked the signature up. Adding a debounce made the
	// head sit still, and v5_outbound_dial began failing 2/2 with a 404 on
	// the signature pointer. The debounce exposed the flaw; it did not
	// create it.
	//
	// Signature-before-pointer is the same discipline SUBSTITUTE §7.3 states
	// for publishing (upload content first, the manifest that references it
	// last): bind what is referenced before the reference that makes it
	// reachable.
	//
	// The publisher keeps its signature through system/signature:keep
	// (companion DRAFT 8 item 25), ahead of the head binding by the order
	// above: KeepAhead retains the published root until the head holds it.
	identityEnt, err := kp.IdentityEntity()
	if err != nil {
		return entity.Entity{}, fmt.Errorf("published-root signer identity: %w", err)
	}
	bind := func(path string, h hash.Hash) error {
		// keep names the pointer absolutely. An index that is not the peer's
		// namespace (a harness's bare index) binds its own paths bare, as
		// every reader of it spells them (types.LocalSignaturePath).
		if _, namespaced := li.(*store.NamespacedIndex); !namespaced {
			if ns, bare := store.SplitNamespace(path); ns == string(kp.PeerID()) {
				path = bare
			}
		}
		if cw, ok := li.(store.ContextualWriter); ok {
			_, err := cw.SetWithContext(path, h, publisherCtx)
			return err
		}
		return li.Set(path, h)
	}
	_, release, err := handler.KeepAhead(store.DurableContent(cs), store.DurableIndex(li), bind, sigEntity, identityEnt)
	defer release()
	if err != nil {
		return entity.Entity{}, fmt.Errorf("keep published-root signature: %w", err)
	}
	storagePath := types.PublishedRootStoragePath()
	if cw, ok := li.(store.ContextualWriter); ok {
		if _, err := cw.SetWithContext(storagePath, prEntity.ContentHash, publisherCtx); err != nil {
			return entity.Entity{}, fmt.Errorf("bind published-root at %s: %w", storagePath, err)
		}
	} else {
		if err := li.Set(storagePath, prEntity.ContentHash); err != nil {
			return entity.Entity{}, fmt.Errorf("bind published-root at %s: %w", storagePath, err)
		}
	}

	hashCopy := prEntity.ContentHash
	p.mu.Lock()
	p.lastHash = &hashCopy
	p.lastEntity = &prEntity
	p.mu.Unlock()
	if p.debugLog != nil {
		p.debugLog.Printf("[publishedroot] seq=%d root=%s entity=%s",
			pr.Seq, rootHash, prEntity.ContentHash)
	}
	return prEntity, nil
}

// errPublishInProgress is the sentinel returned by Publish/publishPending
// when a drain is already in flight. Callers (notably OnTreeChange and
// flushDirty) ignore it — the in-flight drain already covers the new root,
// which was recorded in the coalescing slot.
var errPublishInProgress = fmt.Errorf("publishedroot: publish already in progress")

// OnTreeChange is the sync-hook entry point. Registered via
// peer.WithNamedSyncHook("publishedroot/publisher", pub.OnTreeChange).
// Fires for every LI binding; the hook fast-paths events that are not the
// tracked-root path before any locking work happens.
func (p *Publisher) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	// Filter to the tracker's tracked-root path ONLY. The qualified path
	// comes back as "/{peerID}/system/tree/root/{prefix}" because the
	// namespaced location index prepends the local peer's id. Splitting
	// the namespace off and exact-matching the bare path is the precise
	// shape; HasSuffix matching is unsafe because history records head
	// pointers at "system/history/head/{peerID}/system/tree/root/{prefix}",
	// which has the same suffix but a completely different hash. With the
	// loose match the publisher would re-publish history's transition hash
	// AS the trie root, breaking v7 CONTENT_GET(root_hash) — the entity
	// resolves to a system/history/transition instead of a snapshot-node.
	_, bare := store.SplitNamespace(evt.Path)
	if rp := p.rootPath.Load(); rp == nil || bare != *rp {
		return nil
	}
	// Skip our own re-bindings (when Publish writes back the published-root
	// path, that fires another event). Filter by ChangeType: deletes from the
	// tracked-root path mean prefix-disable, not a new root.
	if evt.ChangeType == store.ChangeDeleted {
		return nil
	}
	// Self-write guard: if the event was emitted by Publish itself (the
	// signature/published-root paths), it won't match rootPath above, so we
	// don't double-fire.
	//
	// The root path is a tree path like any other, so a principal holding put
	// over it can bind there too. Only a root the tracker wrote is signed:
	// until 2026-11-24 this read "the rootPath suffix can only be written by
	// RootTracker", nothing enforced it, and a writer could bind a node naming
	// any hash this peer holds and have the peer sign it and serve its closure
	// (arch -24-a §2.4).
	if p.trackerWrote == nil || !p.trackerWrote(p.prefix, evt.Hash) {
		if p.debugLog != nil {
			p.debugLog.Printf("[publishedroot] not publishing %s at %s: not a root the tracker wrote", evt.Hash, evt.Path)
		}
		return nil
	}

	p.mu.Lock()
	ready := p.authorityOK
	p.mu.Unlock()
	if !ready {
		// Authority will publish initial root once SetupAuthority lands.
		if p.debugLog != nil {
			p.debugLog.Printf("[publishedroot] tree change observed before authority ready (path=%s)", evt.Path)
		}
		return nil
	}

	if evt.Hash.IsZero() {
		return nil
	}

	// Record the newest tracked root in the single coalescing slot and,
	// unless a drain is already running or a flush already scheduled, arm one.
	// Recording UNDER the lock and in hook order is what guarantees the slot
	// holds the genuinely newest root; the debounced and undebounced paths
	// differ only in WHEN the flush fires, never in WHAT it publishes.
	//
	// The publish itself runs OUT-OF-BAND (flush goroutine or debounce timer).
	// Publishing synchronously here would deadlock against rootTracker's
	// per-prefix mutex: this hook fires INSIDE rootTracker's
	// applyEventWithDepth (holding prefixMu for our prefix), and publishOnce's
	// own li.Set re-triggers applyEventWithDepth, which would try to
	// re-acquire the same prefix mutex. Deferring the publish lets the outer
	// rootTracker call return and release the lock first.
	//
	// Deliberately NOT `go Publish(evt.Hash)` per event: that spawned one
	// goroutine per advance carrying a captured hash, and under load a late
	// goroutine could publish a stale root last — the §6.5.6 convergence
	// failure the `dirty` field comment describes. One newest-wins slot, one
	// flush, removes the race.
	p.mu.Lock()
	root := evt.Hash
	p.dirty = &root
	if p.publishing || p.timerArmed {
		// A drain is running or a flush is already scheduled; it will pick up
		// the newest `dirty` we just set. Nothing to arm.
		p.mu.Unlock()
		return nil
	}
	p.timerArmed = true
	debounce := p.debounce
	p.mu.Unlock()

	if debounce > 0 {
		time.AfterFunc(debounce, p.flushDirty)
	} else {
		go p.flushDirty()
	}
	return nil
}

// flushDirty runs the publish drain for whatever root the coalescing slot
// holds. It is the trailing edge of the debounce window (the timer measures
// QUIET, so this runs once the writes stop rather than on a fixed cadence)
// and, when debouncing is disabled, the immediate publish path.
//
// Convergence (§6.5.6) rests on two things this relies on: the slot always
// holds the NEWEST tracked root (set synchronously and in order by
// OnTreeChange), and the drain consumes it under the same lock that clears
// the publishing guard (see publishPending). errPublishInProgress is not an
// error here — it means a drain is already in flight and will carry the root
// we just recorded.
func (p *Publisher) flushDirty() {
	if _, err := p.publishPending(nil); err != nil && err != errPublishInProgress {
		if p.debugLog != nil {
			p.debugLog.Printf("[publishedroot] flush publish error: %v", err)
		}
	}
}

// Flush publishes any root still sitting in the coalescing slot, without
// waiting for the debounce timer. Call it before shutting a publisher down so
// a burst that ended inside the window is not left unpublished.
//
// Not calling it is recoverable rather than fatal: SetupAuthority publishes
// the tracker's current root on startup, so a peer that dies with a pending
// debounce re-converges on its next boot. Flush turns that from "fixed on
// restart" into "never wrong".
func (p *Publisher) Flush() {
	p.flushDirty()
}
