package peer

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	coderws "github.com/coder/websocket"
)

// defaultMaxInboundConns is the V7 §4.10(c) concurrent-connection admission
// bound a peer ships with. §4.10 names recommended defaults for (a) 16 MiB and
// (b) 64 and deliberately names NONE for (c) — "values are informative
// recommended defaults, not normative constants" — so this number is ours to
// choose and to justify:
//
// 128 is a conservative fraction of the 1024 open-file limit that is the
// common default on Linux, leaving headroom for the peer's own outbound dials,
// listeners, and file handles. A peer that wants more should raise it
// explicitly (WithMaxInboundConnections), which is also the honest way to
// state a deployment's real capacity.
//
// The value is a bound, not a target: exceeding it is a refusal, not a
// degradation. What §4.10(c) actually requires of us is that the bound be
// FINITE and the refusal CLEAN — "an unbounded substrate is a self-DoS
// surface." Before this existed, a bare entity-peer had no bound at all and
// the resource_bounds gate said so, permanently, as a WARN nobody read.
const defaultMaxInboundConns = 128

// Peer is the top-level construct that ties together identity, handlers,
// storage, and network connections.
type Peer struct {
	keypair         crypto.Keypair
	peerID          crypto.PeerID
	identity        entity.Entity
	store           store.ContentStore
	locationIndex   store.LocationIndex
	namespacedIndex *store.NamespacedIndex
	registry        *handler.Registry
	dispatcher      *protocol.Dispatcher
	connectHandler  *protocol.ConnectHandler // exposed via SetGrantResolver for post-construction policy wiring
	debugLog        *log.Logger

	contextFields *store.ContextFieldRegistry

	treeEvents     chan store.TreeChangeEvent
	treeEventsDone chan struct{}
	fanOutStats    *FanOutStats
	notifyingIndex *store.NotifyingLocationIndex // direct ref for observability

	listenAddr string
	listener   net.Listener
	wsListen   []net.Listener // ListenWebSocketReady's, in bind order, while bound (WebSocketAddrs)
	floorWS    string         // the floor WebSocket URL this peer serves and publishes (B §3); "" until ListenReady binds it

	remote remoteState // connection pool for remote peers

	// keepalive is the §5 application-level keepalive machinery (Amendment
	// 12 rung 2): per-peer ping loops over the outbound pool + the activity
	// timestamps for §5.4 adaptive suppression. keepaliveCfg is fixed at
	// construction (WithKeepaliveConfig); zero value = §2.3 spec defaults.
	keepalive    keepaliveState
	keepaliveCfg types.KeepaliveConfigData

	// maxInboundConns is the V7 §4.10(c) admission bound: the number of
	// concurrently-served INBOUND connections above which the listener
	// refuses by closing. Outbound dials are not counted — they are this
	// peer's own resource decisions, not admitted load. 0 disables
	// self-limiting (the external-admission carve-out). Fixed at
	// construction via WithMaxInboundConnections.
	maxInboundConns int
	// session is WithSession: every connection runs over an encrypted
	// session (core post-0.8.3.25 S-1).
	session bool
	// acceptPlain is WithAcceptPlain: a listener answers a plain open.
	acceptPlain bool
	// acceptTLS13 is WithAcceptTLS13: a listener answers a tls13 ClientHello.
	acceptTLS13 bool
	// discardedResponses counts responses discarded by §3a's caller test
	// (carried-request DRAFT 2): the one sign that someone on the path, or a
	// carrier, is forging or replaying answers.
	discardedResponses atomic.Uint64
	// unestablished counts session handshakes in progress — §4.10(e).
	unestablished atomic.Int64
	// handshakes is §4.10(h)'s rate bound.
	handshakes handshakeRate
	// inboundConns is the live count, held as an atomic rather than derived
	// from p.connections because that slice mixes inbound and outbound and
	// is walked under p.mu on every add/remove — the admission decision sits
	// in the accept path and must not contend with it.
	inboundConns atomic.Int64

	closeFuncs      []func()
	finalCloseFuncs []func()
	mu              sync.Mutex
	connections     []*Connection
	closed          bool

	// serveCtx scopes the lifetime of spawned per-connection serve()
	// goroutines. Created at peer construction time, cancelled only by
	// Peer.Close. Deliberately independent of the ctx passed to
	// ListenReady — the listener ctx bounds the Accept loop (callers
	// expect cancellation to stop accepting new connections), but
	// already-accepted serve loops MUST outlive the listener ctx so
	// short-timeout test contexts don't silently kill connections
	// the test is still using. F18 root cause (HANDOFF-STAGE-6-2026-
	// 05-31): the prior `go c.serve(ctx)` passed the listener ctx
	// straight through; workbench-go's reproducer used a 90s test
	// ctx for a 231s burn, which killed every conn at 90s and made
	// post-burn fetch-diff fail with EPIPE.
	serveCtx    context.Context
	serveCancel context.CancelFunc

	// wireHooks fire on every envelope crossing the network boundary, per
	// GUIDE-INSPECTABILITY v1.1 §2.1 #7. Registered at peer construction;
	// readers are inline on the wire hot path with no lock — append after
	// Build is unsafe.
	wireHooks []NamedWireHook

	// dispatchFallback is the NETWORK §10 step-4 sender-side seam per
	// PROPOSAL-DISPATCH-FALLBACK-SEAM-SENDER-SIDE-STORE-AND-FORWARD
	// (DRAFT — Tier 2 / v1.x). Consulted by remoteExecute
	// when getRemoteConnection fails (no live session, no transport
	// profile, dial failed), AFTER the §6.11 reentry fallback and
	// BEFORE returning the unreachable error. RELAY plugs the inbox-
	// relay-resolve + Mode-S/Mode-F policy in behind this field;
	// non-RELAY peers leave it nil and behave byte-identical to v1.
	dispatchFallback DispatchFallbackFunc

	// establishLive is the NETWORK §10.3 step-3b live-establishment seam
	// (Amendment 14). Consulted by remoteExecute when getRemoteConnection
	// fails (no durable profile connected) and BEFORE dispatchFallback (§10.2)
	// — the normative ordering: live first, store-and-forward last. A
	// traversal extension (EXTENSION-SIGNALING §7, the rendezvous-coordinated
	// hole punch) plugs the algorithm in behind this field; peers with no
	// traversal extension leave it nil and behave byte-identical to the
	// pre-seam ladder. See SetLiveEstablish / LiveEstablishFunc.
	establishLive LiveEstablishFunc
}

// New creates a new Peer with the given options.
// startClockWait bounds how long New waits for the clock to pass its start
// instant (one millisecond on a working clock).
const startClockWait = 2 * time.Second

func New(opts ...Option) (*Peer, error) {
	cfg := &config{}
	for _, opt := range opts {
		opt(cfg)
	}

	// Keypair is required.
	if cfg.keypair == nil {
		kp, err := crypto.Generate()
		if err != nil {
			return nil, fmt.Errorf("generate keypair: %w", err)
		}
		cfg.keypair = &kp
	}

	kp := *cfg.keypair
	identity, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}

	// Core -K DRAFT 3 §3.4 (K5, second branch): every root minted after a start
	// differs from every root minted before it. Each mint stamps created_at from
	// the clock, and every root the previous run minted was minted no later than
	// its stop, so nothing is minted until the clock reads later than this start
	// instant. Without it, a holder re-authenticated in the restart's first
	// millisecond is issued the pre-restart root's exact bytes, and the new record
	// re-admits it and every child delegated from it (keystone F280).
	if err := capability.AwaitClockPast(capability.FreshnessNow(), startClockWait); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}

	// Default store.
	rawCS := cfg.store
	if rawCS == nil {
		rawCS = store.NewMemoryContentStore()
	}
	// Wrap content store with NotifyingContentStore for content-store events.
	// Wrapping order: MemoryCS → NotifyingCS → all callers (handlers, seed, etc.)
	// Content-store events fire when a new hash enters the store (SYSTEM-COMPOSITION
	// v1.2 section 1.1). Hooks registered via WithNamedContentHook are wired here.
	notifyingCS := store.NewNotifyingContentStore(rawCS)
	for _, hook := range cfg.namedContentHooks {
		notifyingCS.AddNamedContentHook(hook.Name, hook.Fn)
	}
	var cs store.ContentStore = notifyingCS

	li := cfg.locationIndex
	if li == nil {
		li = store.NewMemoryLocationIndex()
	}

	// Create tree event channels and wrap location index.
	// Wrapping order: MemoryLI → NotifyingLI → NamespacedIndex → handlers
	// Events carry fully qualified paths ({peerID}/path) — the canonical form.
	// NS writes (SetNS) also fire events since they pass through NotifyingLI.
	eventBufSize := cfg.treeEventBuffer
	if eventBufSize == 0 {
		eventBufSize = 256
	}
	treeEvents := make(chan store.TreeChangeEvent, eventBufSize)
	treeEventsDone := make(chan struct{})

	notifyingLI := store.NewNotifyingLocationIndex(li, treeEvents, treeEventsDone)
	// Suppress emit during the seed phase. Construction does hundreds of
	// seed writes (type entities, handler entities, handler grants) before
	// any consumer of the events channel is wired. Emitting those would
	// either fill the channel (with nobody draining) or drop them as
	// ErrEventBufferFull losses under tight buffers.
	// Neither is correct — seed writes are not application events. Cleared
	// below before fanOut takes over.
	notifyingLI.SetEmitSuppressed(true)
	if cfg.debugLog != nil {
		notifyingLI.SetDebugLog(cfg.debugLog)
	}
	if cfg.maxCascadeDepth != nil {
		notifyingLI.SetMaxCascadeDepth(*cfg.maxCascadeDepth)
	}
	// A stored authority's retention ends at the write that unbinds it — its
	// own operation, a plain tree:put removal, or a replacement (companion
	// DRAFT 9 item 6). Infrastructure, not a consumer: it runs on every
	// committed change, before the sync hooks, so no hook's halt skips it.
	notifyingLI.AddCommitObserver(handler.RetentionEndObserver(cs))
	for _, hook := range cfg.preBindHooks {
		notifyingLI.AddPreBindHook(hook.Name, hook.Fn)
	}
	for _, hook := range cfg.namedSyncHooks {
		if hook.Pattern == "" {
			notifyingLI.AddNamedSyncHook(hook.Name, hook.Fn)
		} else {
			// Patterns pass through verbatim. Coordinate-space semantics
			// are decided in pathMatchesPattern:
			//   peer-relative ("system/foo/*")  → suffix match across ANY
			//                                     peer namespace (default
			//                                     gives full visibility)
			//   "/PID/foo/*"                    → that specific peer only
			//   "/*/foo/*"                      → explicit any-peer (same
			//                                     effect as peer-relative)
			// Observation defaults to namespace-agnostic so a watcher does
			// not silently miss events from non-local peer namespaces that
			// sync/revision/cache populated in the local tree.
			notifyingLI.AddNamedSyncHookWithPattern(hook.Name, hook.Pattern, hook.Fn)
		}
	}
	namespacedLI := store.NewNamespacedIndex(notifyingLI, string(kp.PeerID()))

	// Create type registry and register core types.
	typeReg := types.NewTypeRegistry()
	types.RegisterCoreTypes(typeReg)

	reg := handler.NewRegistry()

	// Register connect handler.
	ch, err := protocol.NewConnectHandler(kp, cfg.protocols)
	if err != nil {
		return nil, err
	}
	if cfg.connectionGrants != nil {
		ch.SetConnectionGrants(cfg.connectionGrants)
	}
	if cfg.grantResolver != nil {
		ch.SetGrantResolver(cfg.grantResolver)
	}
	ch.HelloIncluded = cfg.helloIncluded
	// V7 v7.62 §3 advertisement discipline: connect handler filters
	// advertised grants against the registry's installed handlers at
	// authenticate-time. The closure binds `reg` so registrations that
	// land later in the builder (extension handlers below) are visible.
	ch.SetHandlerRegisteredFn(func(pattern string) bool {
		_, _, ok := reg.Resolve(pattern)
		return ok
	})
	ch.SetAdvertisedScopeFn(func() []types.GrantEntry {
		return advertisedServedScope(reg)
	})
	registerHandler(reg, typeReg, "system/protocol/connect", ch)

	// Register tree handler.
	th := tree.NewHandler()
	if cfg.rootTracker != nil {
		th.SetRootTracker(cfg.rootTracker)
	}
	registerHandler(reg, typeReg, "system/tree", th)

	// Register custom handlers (includes extension handlers like
	// system/callback). Iteration is in insertion order — extension types
	// reflect via cross-package struct fields and the registration depends
	// on prior types being known. See handlerEntry doc in builder.go.
	for _, e := range cfg.handlers {
		registerHandler(reg, typeReg, e.pattern, e.h)
	}

	// Populate tree from registries (uses namespaced index — events fire during seed).
	if err := seedFromRegistries(typeReg, reg, cs, namespacedLI); err != nil {
		return nil, fmt.Errorf("seed system tree: %w", err)
	}

	// B C-2: a peer holds no system/connection entry at boot. A crash is a
	// failure no close ran for, so a persistent store may still carry one.
	protocol.SweepConnectionState(namespacedLI, string(kp.PeerID()))

	// Create handler grants for each registered handler.
	if err := createHandlerGrants(reg, kp, identity, cs, namespacedLI); err != nil {
		return nil, fmt.Errorf("create handler grants: %w", err)
	}

	// -K DRAFT 2 §3.2: a record whose root expired more than S ago decides
	// nothing and SHOULD be dropped. At boot for what a persistent store
	// carried over; ListenReady sweeps on an interval while the peer serves.
	// A failure drops nothing and does not stop the boot.
	_, _ = capability.SweepIssuanceRecords(cs, namespacedLI, capability.FreshnessNow())

	// V7 v7.74 Phase 2 §6.9a: materialize the principal-level self-owner
	// seed entry (and any operator-declared seed policy) at L0. Coexists
	// with per-handler self-grants above per §6.9a.4. The owner identity
	// defaults to the peer's own identity hash; WithOwnerIdentity overrides
	// for multi-key / operator models.
	ownerHash := identity.ContentHash
	if cfg.ownerIdentityHash != nil {
		ownerHash = *cfg.ownerIdentityHash
	}
	if err := createSeedPolicyEntries(ownerHash, cfg.seedPolicy, cs, namespacedLI); err != nil {
		return nil, fmt.Errorf("create seed policy entries: %w", err)
	}

	// Initialize context field registry (SYSTEM-COMPOSITION §1.5).
	contextFields := store.NewContextFieldRegistry()
	for _, reg := range cfg.contextFields {
		if err := contextFields.Register(reg); err != nil {
			return nil, fmt.Errorf("register context field: %w", err)
		}
	}

	// End the seed-suppression window. From here on, emit fires events
	// normally; fanOut takes over the channel below. No straggler events
	// to discard (suppression means none were emitted to the channel).
	notifyingLI.SetEmitSuppressed(false)

	dispatcher := protocol.NewDispatcher(reg, cs, namespacedLI, kp, cfg.debugLog)
	dispatcher.CapabilityIndex = capability.NewMemoryCapabilityIndex()
	// The dispatcher's own identity, wired here and not only by
	// cmd/entity-peer: a library-built peer left it zero, so the PD-2 gate's
	// grantee test (`grantee == local identity`, §1.4) failed for every
	// presented credential and no outbound sub-dispatch could be relaxed past
	// Dimension 4 — and handler-grant verification skipped (§S2).
	dispatcher.LocalIdentityHash = identity.ContentHash
	if cfg.identityBindingChecker != nil {
		dispatcher.IdentityBindingChecker = cfg.identityBindingChecker
	}
	if len(cfg.dispatchHooks) > 0 {
		dispatcher.SetDispatchHooks(cfg.dispatchHooks)
	}
	// Wire hooks are owned by the peer (passed to each Connection at construction).
	wireHooks := cfg.wireHooks

	// Set up event routing. Each sink runs with per-sink isolation: a slow or
	// un-drained sink fills its OWN buffer and drops with metric, without
	// stalling other sinks (per the event-delivery-backpressure design). The internal `externalEvents` channel is always
	// created so peer.TreeEvents() works; if no caller drains it, it fills
	// and drops with its drop count visible via fanOutStats.
	externalEvents := make(chan store.TreeChangeEvent, eventBufSize)
	allSinks := make([]chan<- store.TreeChangeEvent, 0, len(cfg.treeEventSinks)+1)
	sinkNames := make([]string, 0, len(cfg.treeEventSinks)+1)
	allSinks = append(allSinks, cfg.treeEventSinks...)
	for i := range cfg.treeEventSinks {
		sinkNames = append(sinkNames, fmt.Sprintf("user-sink[%d]", i))
	}
	allSinks = append(allSinks, externalEvents)
	sinkNames = append(sinkNames, "peer.TreeEvents()")
	fanOutStats := fanOut(treeEvents, treeEventsDone, cfg.treeEventSinkLoss, allSinks...)
	// An event the head of the pipeline drops is lost to every sink.
	var lossHooks []func()
	for _, fn := range cfg.treeEventSinkLoss {
		if fn != nil {
			lossHooks = append(lossHooks, fn)
		}
	}
	if len(lossHooks) > 0 {
		notifyingLI.SetDropHook(func() {
			for _, fn := range lossHooks {
				fn()
			}
		})
	}
	fanOutStats.SetSinkNames(sinkNames)
	if cfg.debugLog != nil {
		fanOutStats.SetLogger(cfg.debugLog)
	}

	serveCtx, serveCancel := context.WithCancel(context.Background())
	p := &Peer{
		keypair:         kp,
		peerID:          kp.PeerID(),
		identity:        identity,
		store:           cs,
		locationIndex:   namespacedLI,
		namespacedIndex: namespacedLI,
		registry:        reg,
		dispatcher:      dispatcher,
		connectHandler:  ch,
		debugLog:        cfg.debugLog,
		contextFields:   contextFields,
		treeEvents:      externalEvents,
		treeEventsDone:  treeEventsDone,
		fanOutStats:     fanOutStats,
		notifyingIndex:  notifyingLI,
		listenAddr:      cfg.listenAddr,
		closeFuncs:      cfg.closeFuncs,
		finalCloseFuncs: cfg.finalCloseFuncs,
		remote:          remoteState{conns: make(map[crypto.PeerID]remoteEndpoint)},
		keepalive: keepaliveState{
			loops:        make(map[crypto.PeerID]bool),
			lastActivity: make(map[crypto.PeerID]time.Time),
		},
		keepaliveCfg:    cfg.keepaliveCfg,
		maxInboundConns: defaultMaxInboundConns,
		serveCtx:        serveCtx,
		serveCancel:     serveCancel,
		wireHooks:       wireHooks,
	}
	if cfg.maxInboundConns != nil {
		p.maxInboundConns = *cfg.maxInboundConns
	}
	p.session = cfg.session
	p.acceptPlain = cfg.acceptPlain
	p.acceptTLS13 = cfg.acceptTLS13
	// S-6: connect:renew counts against §4.10(h)'s handshake rate — the same
	// counter the transport accept path admits a handshake through.
	// At the dialing end the source is the session's peer (-M Am. 1 §9.4),
	// counted as itself; at the responder it is an address, keyed as the
	// accept path keys it.
	ch.SetRenewAdmit(func(src string) bool {
		if strings.HasPrefix(src, protocol.PeerSourcePrefix) {
			return p.handshakes.admitSource(src)
		}
		return p.handshakes.admitSource(sourceKeyOf(src))
	})

	// Wire remote execute.
	dispatcher.RemoteExecute = p.remoteExecute
	dispatcher.OpenSession = func(ctx context.Context, id crypto.PeerID) bool { return p.openSessionTo(ctx, id) != nil }

	// Register configured remote peers (seeds transport addresses in tree).
	for _, r := range cfg.remotes {
		if err := p.RegisterRemote(r.peerID, r.addr); err != nil {
			return nil, fmt.Errorf("register remote %s: %w", r.peerID, err)
		}
	}

	return p, nil
}

// PeerID returns the peer's identifier.
func (p *Peer) PeerID() crypto.PeerID {
	return p.peerID
}

// Keypair returns the peer's keypair.
func (p *Peer) Keypair() crypto.Keypair {
	return p.keypair
}

// Identity returns the peer's identity entity.
func (p *Peer) Identity() entity.Entity {
	return p.identity
}

// Store returns the peer's content store.
func (p *Peer) Store() store.ContentStore {
	return p.store
}

// LocationIndex returns the peer's location index.
func (p *Peer) LocationIndex() store.LocationIndex {
	return p.locationIndex
}

// NamespacedIndex returns the peer's namespace-aware location index.
// Use this for explicit namespace operations (remote peer data).
func (p *Peer) NamespacedIndex() *store.NamespacedIndex {
	return p.namespacedIndex
}

// Registry returns the peer's handler registry.
func (p *Peer) Registry() *handler.Registry {
	return p.registry
}

// Dispatcher returns the peer's protocol dispatcher.
// SetGrantResolver sets (or replaces) the dynamic grant resolver consulted
// by the connect handler at AUTHENTICATE time. Used to compose the role-
// extension's policy resolver (which needs post-construction access to the
// peer's store + attestation index) with any static resolver wired via
// WithGrantResolver. See ext/role/policy.go for the role-aware resolver
// and cmd/entity-peer for the typical wiring sequence.
func (p *Peer) SetGrantResolver(r protocol.GrantResolver) {
	if p.connectHandler != nil {
		p.connectHandler.SetGrantResolver(r)
	}
}

func (p *Peer) Dispatcher() *protocol.Dispatcher {
	return p.dispatcher
}

// ContextFields returns the peer's extension-contributed context field registry.
func (p *Peer) ContextFields() *store.ContextFieldRegistry {
	return p.contextFields
}

// Connections returns a snapshot of active connections (inbound + outbound).
// The returned slice is a copy — mutating it does not affect the peer's state.
//
// A pooled outbound connection sits in both p.connections (added at dial time)
// and p.remote.conns (added when promoted to the per-peer-id pool); we dedupe
// by pointer so each connection appears at most once.
func (p *Peer) Connections() []*Connection {
	p.mu.Lock()
	inbound := make([]*Connection, len(p.connections))
	copy(inbound, p.connections)
	p.mu.Unlock()

	p.remote.mu.Lock()
	pooled := make([]*Connection, 0, len(p.remote.conns))
	for _, c := range p.remote.conns {
		// Connections() exposes only TCP *Connection objects — that has
		// always been its contract (per-connection state, wire framing,
		// multiplexed reader, etc.). HTTP endpoints in the pool have no
		// equivalent surface and are skipped here; callers that need
		// HTTP-substrate observability go through a separate path.
		if tcp, ok := c.(*Connection); ok {
			pooled = append(pooled, tcp)
		}
	}
	p.remote.mu.Unlock()

	seen := make(map[*Connection]struct{}, len(inbound)+len(pooled))
	out := make([]*Connection, 0, len(inbound)+len(pooled))
	for _, c := range inbound {
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	for _, c := range pooled {
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

// Listen starts accepting connections on the configured address.
// The ready channel, if non-nil, is closed once the listener is active.
func (p *Peer) Listen(ctx context.Context) error {
	return p.ListenReady(ctx, nil)
}

// ListenReady starts accepting connections. If ready is non-nil, it is closed
// once the listener is bound and accepting.
func (p *Peer) ListenReady(ctx context.Context, ready chan struct{}) error {
	if p.listenAddr == "" {
		return fmt.Errorf("no listen address configured")
	}

	ln, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()

	// The transport floor (PROPOSAL-POST-0.8.3.30-B §3): a listening session
	// peer serves ecs over WebSocket and publishes that address. It is its
	// own listener, on an ephemeral port of the same host, and never this
	// port: S-1 (K-1) closes a byte stream here that is not a Flight 1,
	// an HTTP request line included, with no byte sent.
	if p.session {
		if err := p.listenFloorWebSocket(ctx, ln.Addr()); err != nil {
			ln.Close()
			return fmt.Errorf("floor websocket listener: %w", err)
		}
	}

	if ready != nil {
		close(ready)
	}

	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go p.sweepIssuanceRecords(ctx)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if p.isClosed() {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				continue
			}
		}
		// V7 §4.10(c) admission bound, checked BEFORE any per-connection
		// state is allocated — admitting then tearing down would defeat the
		// purpose. "Rejection is clean, not collapse": the refusal is a
		// close, the accept loop continues, and every already-admitted
		// connection keeps being served.
		if p.maxInboundConns > 0 && p.inboundConns.Load() >= int64(p.maxInboundConns) {
			p.debugf("refusing connection from %s: §4.10(c) admission bound reached (%d/%d inbound)",
				conn.RemoteAddr(), p.inboundConns.Load(), p.maxInboundConns)
			conn.Close()
			continue
		}
		p.debugf("accepted connection from %s", conn.RemoteAddr())
		p.inboundConns.Add(1)
		go func() {
			defer p.inboundConns.Add(-1)
			p.serveAccepted(conn)
		}()
	}
}

// serveAccepted serves one accepted stream-transport socket.
func (p *Peer) serveAccepted(conn net.Conn) {
	if p.session {
		c := p.acceptSession(conn)
		if c == nil {
			return
		}
		p.addConnection(c)
		c.serve(p.serveCtx)
		return
	}
	c := newConnection(p, conn)
	p.addConnection(c)
	// Per-connection serve uses the peer-lifetime ctx, NOT the caller's
	// listener ctx — see Peer.serveCtx doc. F18 fix.
	c.serve(p.serveCtx)
}

// Addr returns the listener address, or nil if not listening.
func (p *Peer) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return nil
	}
	return p.listener.Addr()
}

// WebSocketAddrs returns the bound address of every listener
// ListenWebSocketReady holds, in bind order, or nil if it holds none. Addr
// is the TCP listener's only: a peer may hold both, and a ws listener bound
// to port 0 is learnable here and nowhere else (workbench W-27f-1).
func (p *Peer) WebSocketAddrs() []net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []net.Addr
	for _, ln := range p.wsListen {
		out = append(out, ln.Addr())
	}
	return out
}

// Connect dials a remote peer. An address that names its channel
// (SplitChannelAddress) is dialed over that binding and no other.
func (p *Peer) Connect(ctx context.Context, addr string) (*Connection, error) {
	// The dial-only option (nodial.go): establishRemote refuses first; this
	// is the floor under every dial.
	if handler.OpenConnectionOnlyFrom(ctx) {
		return nil, ErrNoOpenConnection
	}
	channel, hostport, err := SplitChannelAddress(addr)
	if err != nil {
		return nil, err
	}
	// One deadline from here to a verified authenticate response
	// (dialEstablishDeadline); the connect honours ctx as well.
	by := establishDeadline(ctx)
	d := net.Dialer{Deadline: by}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	c, err := p.newOutboundBy(ctx, conn, channel, by)
	if err != nil {
		return nil, err
	}
	p.addConnection(c)
	return c, nil
}

// ConnectVia wraps an ALREADY-ESTABLISHED outbound net.Conn as a *Connection and
// registers it in the peer's connection set — exactly what Connect does after
// its own net.Dial, minus the dial. It performs no handshake; the caller drives
// PerformConnect. This is the client-side substrate seam for a transport the
// peer does not dial itself: the EXTENSION-SIGNALING §7 hole punch dials with
// SO_REUSEPORT from the reflector's local socket (§7.3), hands the punched conn
// here, then runs PerformConnect for the §7.4 identity check before returning it
// through the NETWORK §10.3 live-establishment seam. The punch INITIATOR (the
// side that offered connect-request) takes the client role.
func (p *Peer) ConnectVia(conn net.Conn) *Connection {
	c, err := p.newOutbound(conn)
	if err != nil {
		// The session handshake failed and closed conn; the caller's
		// PerformConnect then fails on the closed transport.
		c = newConnection(p, conn)
	}
	p.addConnection(c)
	return c
}

// ServeConn adopts an already-established INBOUND net.Conn and serves it as a
// server-side connection on a background goroutine — exactly what the Listen
// accept loop does per accepted socket, minus the Accept. It runs the server
// handshake (HELLO_RESPONSE / AUTHENTICATE verify) and, on completion, registers
// the connection for §6.11 reentry reuse. This is the server-side counterpart of
// ConnectVia: in a §7 punch the RESPONDER (the side that answered with
// connect-response) takes the server role on the punched conn, so its peer's
// PerformConnect completes. Serving stops when the connection closes or the
// peer's serveCtx is cancelled.
func (p *Peer) ServeConn(conn net.Conn) *Connection {
	if p.session {
		c := p.acceptSession(conn)
		if c == nil {
			return newConnection(p, conn) // closed: the handshake failed
		}
		p.addConnection(c)
		go c.serve(p.serveCtx)
		return c
	}
	c := newConnection(p, conn)
	p.addConnection(c)
	go c.serve(p.serveCtx)
	return c
}

// ListenWebSocketReady starts an HTTP listener bound to addr that
// upgrades incoming requests at urlPath to WebSocket (V7 §6.5.2b) and
// hands each accepted connection to the same newConnection().serve()
// flow TCP uses. The wire codec is byte-identical to TCP — one
// length-prefixed ECF envelope per binary WS message per §6.5.2c L864.
//
// If ready is non-nil, it is closed once the HTTP listener is bound, and
// WebSocketAddrs then reports its address until it returns.
// Returns when ctx is cancelled or the listener exits.
//
// AcceptOptions sets InsecureSkipVerify=true so browser dev tooling and
// LAN demos do not need Origin negotiation; production wss://
// deployments are expected to terminate TLS at a reverse proxy that
// gates Origin upstream.
func (p *Peer) ListenWebSocketReady(ctx context.Context, addr, urlPath string, ready chan struct{}) error {
	if addr == "" {
		return fmt.Errorf("websocket listen: empty address")
	}
	if urlPath == "" {
		urlPath = "/ws"
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("websocket listen: %w", err)
	}
	p.mu.Lock()
	p.wsListen = append(p.wsListen, ln)
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for i, l := range p.wsListen {
			if l == ln {
				p.wsListen = append(p.wsListen[:i:i], p.wsListen[i+1:]...)
				break
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc(urlPath, p.webSocketHandler(func() string { return "ws://" + ln.Addr().String() + urlPath }, urlPath))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if ready != nil {
		close(ready)
	}

	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
		_ = ln.Close()
	}()

	err = srv.Serve(ln)
	if err != nil && err != http.ErrServerClosed && ctx.Err() == nil {
		return fmt.Errorf("websocket serve: %w", err)
	}
	return nil
}

// webSocketHandler upgrades a request to WebSocket (EXTENSION-NETWORK
// §6.5.2b) and serves the connection exactly as an accepted TCP socket is
// served. localURL names this listener for the connection's LocalAddr.
func (p *Peer) webSocketHandler(localURL func() string, urlPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// V7 §4.10(c): a WebSocket connection is an inbound connection, and
		// counts against the same bound for its whole life.
		if p.maxInboundConns > 0 && p.inboundConns.Load() >= int64(p.maxInboundConns) {
			p.debugf("ws: refusing %s: §4.10(c) admission bound reached", r.RemoteAddr)
			http.Error(w, "connection limit", http.StatusServiceUnavailable)
			return
		}
		p.inboundConns.Add(1)
		defer p.inboundConns.Add(-1)
		c, err := coderws.Accept(w, r, &coderws.AcceptOptions{
			InsecureSkipVerify: true,
		})
		if err != nil {
			p.debugf("ws: accept failed: %v", err)
			return
		}
		// Connection lifetime is bounded by the peer-lifetime serveCtx,
		// NOT the http.Request ctx (which expires after this handler
		// returns — see http.Hijacker note in coder/websocket docs).
		if p.session {
			// §1.6 as amended by S-1: each WebSocket message carries one
			// flight element or one transport message, so the read limit is
			// 65,537 bytes, set before anything is buffered.
			c.SetReadLimit(65_537)
		}
		local := wsAddr{url: localURL()}
		remote := wsAddr{url: "ws://" + r.RemoteAddr + urlPath}
		wConn := newWSConn(p.serveCtx, c, local, remote)
		p.debugf("ws: accepted connection from %s", r.RemoteAddr)
		var conn *Connection
		if p.session {
			if conn = p.acceptSession(wConn); conn == nil {
				return
			}
		} else {
			conn = newConnection(p, wConn)
		}
		p.addConnection(conn)
		// Block until the connection's serve loop returns. http.Server
		// would otherwise close the underlying TCP socket as soon as
		// this handler returns, which collapses the WS session.
		conn.serve(p.serveCtx)
	}
}

// ConnectWebSocket dials a remote peer over WebSocket and returns a
// *Connection that drives the same handshake + Execute paths TCP uses.
// The wire codec is byte-identical (V7 §6.5.2c L864 framing reuse).
func (p *Peer) ConnectWebSocket(ctx context.Context, url string) (*Connection, error) {
	// The dial-only option (nodial.go): the floor under every dial.
	if handler.OpenConnectionOnlyFrom(ctx) {
		return nil, ErrNoOpenConnection
	}
	// One deadline from here to a verified authenticate response, the
	// upgrade included (dialEstablishDeadline).
	by := establishDeadline(ctx)
	dctx, cancel := context.WithDeadline(ctx, by)
	c, _, err := coderws.Dial(dctx, url, nil)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("ws dial %s: %w", url, err)
	}
	if p.session {
		c.SetReadLimit(65_537) // §1.6 as amended by S-1
	}
	local := wsAddr{url: "ws://local"}
	remote := wsAddr{url: url}
	wConn := newWSConn(p.serveCtx, c, local, remote)
	conn, err := p.newOutboundBy(ctx, wConn, session.ChannelECS, by)
	if err != nil {
		return nil, err
	}
	p.addConnection(conn)
	return conn, nil
}

// Close shuts down the peer and all connections.
func (p *Peer) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	conns := p.connections
	p.connections = nil
	p.mu.Unlock()

	// Cancel the peer-lifetime serve ctx so any blocked or about-to-loop
	// serve goroutines exit promptly. The actual conn teardown happens
	// below via c.Close(); cancelling here is the signal for the select
	// branches inside serve() that watch ctx.Done(). F18 fix companion.
	if p.serveCancel != nil {
		p.serveCancel()
	}

	// Run registered close funcs (extension cleanup, engine cancellation, etc.).
	for _, fn := range p.closeFuncs {
		fn()
	}

	// Stop the bounded async-dispatch pool and join in-flight jobs (bounded)
	// before tearing down connections so in-flight deliveries can finish
	// cleanly. Refuses any further submissions.
	if p.dispatcher != nil {
		p.dispatcher.StopAsyncPool()
	}

	// Close cached remote connections.
	p.closeRemoteConnections()

	// Stop event emission first, then close the raw events channel.
	// treeEventsDone signals the notifying index to stop, and also stops the fan-out.
	close(p.treeEventsDone)

	for _, c := range conns {
		c.Close()
	}

	var err error
	if p.listener != nil {
		err = p.listener.Close()
	}
	// Last: the store, once nothing above can still be writing to it.
	for _, fn := range p.finalCloseFuncs {
		fn()
	}
	return err
}

// TreeEvents returns a read-only channel that emits tree change events.
// The channel is closed when the Peer is closed.
//
// **Backpressure contract.** This sink has per-sink isolation: if the
// caller doesn't drain, this sink's buffer fills and starts dropping
// events FOR THIS SINK ONLY. Other sinks and the rest of the peer
// continue uninterrupted. To detect drops, monitor PeerStats().FanOut
// — the last entry is this channel's drop count. A non-zero count
// means events were lost for callers of TreeEvents() because the
// caller wasn't draining fast enough.
//
// **Recommended usage**: spawn a goroutine that drains this channel,
// even if you discard the events (no-op drainer pattern). If you
// don't, you accept silent loss for this sink.
func (p *Peer) TreeEvents() <-chan store.TreeChangeEvent {
	return p.treeEvents
}

// PeerStats is a snapshot of internal queue and saturation counters.
// Use for observability dashboards and health probes.
type PeerStats struct {
	// EventBufferDrops counts tree events dropped because the events
	// channel (the head of the fan-out pipeline) was full when emit
	// fired. Each drop happened after its binding committed; the write
	// carried it on CascadeResult.EventDeliveryErr, never as its error.
	EventBufferDrops uint64

	// FanOutSinks reports per-sink drop counts (in registration order:
	// user-registered sinks first via WithTreeEventSink, then peer.TreeEvents()
	// last). Each is the count of events dropped because that specific sink's
	// buffer was full while fanOut was distributing.
	FanOutSinks []uint64

	// AsyncDispatchRefused counts fire-and-forget async dispatch jobs
	// (continuation-advance + deliver_to delivery) rejected because the
	// bounded async-dispatch pool was saturated or stopped. A growing value
	// means the peer is shedding async load (callers got 429 / messages
	// retained in the durable mailbox) rather than spawning unbounded
	// goroutines — see CONCURRENCY-BACKPRESSURE-REVIEW §7.5.
	AsyncDispatchRefused uint64
}

// Stats returns a snapshot of the peer's observability counters.
// Intended for ops dashboards, health probes, and saturation alerts.
// All counters are monotonic and atomic — safe to call concurrently.
func (p *Peer) Stats() PeerStats {
	stats := PeerStats{}
	if p.notifyingIndex != nil {
		stats.EventBufferDrops = p.notifyingIndex.DroppedEvents()
	}
	if p.fanOutStats != nil {
		stats.FanOutSinks = p.fanOutStats.AllDrops()
	}
	if p.dispatcher != nil {
		stats.AsyncDispatchRefused = p.dispatcher.AsyncDispatchRefused()
	}
	return stats
}

// drainEvents reads and discards all pending events from a channel.
func drainEvents(ch <-chan store.TreeChangeEvent) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func (p *Peer) addConnection(c *Connection) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.connections = append(p.connections, c)
}

func (p *Peer) removeConnection(c *Connection) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, conn := range p.connections {
		if conn == c {
			p.connections = append(p.connections[:i], p.connections[i+1:]...)
			return
		}
	}
}

func (p *Peer) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// IssuanceSweepInterval is how often a serving peer drops the issuance
// records of roots expired past S (-K DRAFT 2 §3.2). A record outliving it is
// harmless: it decides nothing.
var IssuanceSweepInterval = 10 * time.Minute

func (p *Peer) sweepIssuanceRecords(ctx context.Context) {
	t := time.NewTicker(IssuanceSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if p.isClosed() {
				return
			}
			if n, err := capability.SweepIssuanceRecords(p.store, p.locationIndex, capability.FreshnessNow()); err != nil {
				p.debugf("issuance sweep: %v (nothing dropped past the failure)", err)
			} else if n > 0 {
				p.debugf("issuance sweep: dropped %d expired record(s)", n)
			}
		}
	}
}

func (p *Peer) debugf(format string, args ...any) {
	if p.debugLog != nil {
		p.debugLog.Printf(format, args...)
	}
}

// registerHandler registers a handler and has it contribute types.
func registerHandler(reg *handler.Registry, typeReg *types.TypeRegistry, pattern string, h handler.Handler) {
	reg.Register(pattern, h)
	if tp, ok := h.(handler.TypeProvider); ok {
		tp.RegisterTypes(typeReg)
	}
}

// advertisedServedScope builds what this peer advertises it SERVES, as grant
// entries — the parent side of the §3 advertisement-discipline subset check
// (`EXTENSION-SIGNALING.md` §6.5 (b) Contents; arch 977667f).
//
// One entry per registered handler: that handler's pattern exactly, with the
// cross-peer peer-wildcard `/*/*` on resources and `*` on operations — "this
// peer serves this handler, wholly, across the universal address space."
//
// **Why operations is `*` and not the manifest's declared op list.** Narrowing
// it there is tempting, and wrong under "drop, not narrow." A grant of
// `{test/echo, *, *}` — an entirely ordinary shape meaning "anything on
// test/echo" — is not covered by an advertisement of `{test/echo, *, [echo]}`,
// because the child's `*` claims operations the parent does not name. The entry
// is then DROPPED, and the peer hands over nothing rather than the echo it
// plainly serves. The same argument sinks every wildcard grant, one axis at a
// time. So the operations axis stays `*`: the advertisement never silently
// revokes working authority.
//
// **GZ-9 (0.8.3.2): the advertisement does NOT read `max_scope`.** Under 0.8.3.2
// `max_scope` is the §6.3 **serve bound** — the ceiling for how far a caller may
// DIRECT a handler (`serve_bound` / `check_caller_path`), a different concept from
// what this peer advertises to a connecting counterpart. This function used to use
// a manifest's `max_scope` verbatim as the advertised entry, conflating the two: a
// handler that declared its serve-bound ceiling (e.g. compute 3.33's tree get/put)
// would have changed what the peer advertises in that handler's slot. The two are
// now separated — the advertisement is always the derived per-handler entry, and
// `max_scope` feeds only the ceiling. A handler that needs to advertise a scope
// narrower than the derived default gets its own field when a real caller needs it,
// not an overload of the ceiling.
//
// This is deliberately not the narrowest scope expressible. It is the narrowest
// one that does not silently revoke working authority, which is the trade the
// "drop, not narrow" rule forces at every axis. Routed to arch with the
// universal-grant carve-out; see docs/validation/spec-issues/.
func advertisedServedScope(reg *handler.Registry) []types.GrantEntry {
	handlers := reg.Handlers()
	out := make([]types.GrantEntry, 0, len(handlers))
	for pattern := range handlers {
		out = append(out, types.GrantEntry{
			Handlers: types.CapabilityScope{Include: []string{pattern}},
			// Resources IS a path namespace, so the spelling is load-bearing and
			// is NOT bare "*". §5.5 / PR-8 canonicalization (capability.
			// Canonicalize) resolves a bare "*" resource pattern to
			// "/{granter}/*" — OWN NAMESPACE ONLY. This served-scope is the
			// PARENT side of the §3 advertisement subset check (advertisedCovers/
			// coversFourAxes canonicalize the resources axis), so a bare "*" here
			// covers only the local namespace and DROPS every grant whose
			// resource names another peer's namespace — a §1.4 universal-address-
			// space path (a cached-remote entity, a follow mirror at /{them}/...)
			// this peer's store legitimately serves. Under "drop, not narrow" the
			// whole entry is deleted, so an operator who WIDENS a grant by adding
			// a foreign-namespace resource row silently makes it narrower.
			//
			// The peer serves this handler across the universal address space, so
			// the cross-peer peer-wildcard "/*/*" (all peers, all paths) is what
			// it advertises. (The deleted default self-grant had the same spelling
			// trap one function over — the ceiling facing outward with the old
			// spelling.) Operations below stays bare "*": it is not a
			// path axis, MatchesPattern short-circuits "*", and no
			// canonicalization applies.
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		})
	}
	// Deterministic order: this feeds a grant set that gets ECF-encoded and
	// hashed, and Go's map iteration order is randomized per run. Without the
	// sort a peer would mint a different cap content-hash for the same authority
	// on every restart, breaking R3a idempotency.
	sort.Slice(out, func(i, j int) bool {
		return strings.Join(out[i].Handlers.Include, ",") < strings.Join(out[j].Handlers.Include, ",")
	})
	return out
}

// createHandlerGrants creates a self-granted capability token for each handler
// and stores it at system/capability/grants/{pattern} in the tree.
//
// Per spec-gap-handler-grant-authority §S2, dispatch-time grant validation
// resolves the granter's identity entity from the content store to verify
// the signature. We pre-populate the local peer's identity entity here so
// validation can find it for any handler grant we just signed.
func createHandlerGrants(reg *handler.Registry, kp crypto.Keypair, identity entity.Entity, cs store.ContentStore, li store.LocationIndex) error {
	if _, err := cs.Put(identity); err != nil {
		return fmt.Errorf("store local identity entity: %w", err)
	}
	for pattern, h := range reg.Handlers() {
		// Core post-0.8.3.25 rev 14 S-15 deleted the default self-grant: a
		// handler receives exactly the scope its manifest declares. B-2
		// (ruled 2026-10-13) goes one step further: one that declares none —
		// a plain compiled handler, or a manifest with no internal_scope —
		// receives no grant at all (below). It can still be dispatched
		// (CAP-1); it sub-dispatches nothing, and with no max_scope its
		// serve bound admits nothing (§6.8). Until rev 14 these took the
		// whole-store /*/* grant (0.8.2.3).
		var scope []types.GrantEntry
		var name string
		if mp, ok := h.(handler.ManifestProvider); ok {
			manifest := mp.Manifest()
			scope = manifest.InternalScope
			name = manifest.Name
		}
		if name == "" {
			name = pattern
		}

		// A handler grant is installed at start and kept while it is the grant
		// the manifest declares. Handler grants were Class I (install-once,
		// GUIDE-RESTART-AND-PERSISTENCE §2.2), so a store kept the scope it was
		// installed with; core -C Am. 8 §14 makes a handler's own code write
		// under its grant, and a store installed before the handler declared
		// what that code writes would refuse it for good. So the peer's own
		// root self-grant is minted again when it differs from the declared
		// one (below). A grant at the path that is not that, one minted under
		// a caller's capability, is kept as it is.
		grantPath := "system/capability/grants/" + pattern
		// Core post-0.8.3.25 B-2 (ruled 2026-10-13): a handler that declares
		// no scope receives NO grant — not an empty one. Every such grant was
		// byte-identical (SA-PY-90), so one revocation marker named all of
		// them, and it authorized nothing. Dispatch reads the absence as
		// admitting nothing (grantAbsenceDeclared, capability.ServeBound). A
		// persistent store minted before B-2 holds the empty grant at the
		// path; it is unbound here, and only when it is empty.
		if handler.DeclaresNoScope(h) {
			if gh, exists := li.Get(grantPath); exists {
				if ge, ok := cs.Get(gh); ok {
					if gd, err := types.CapabilityTokenDataFromEntity(ge); err == nil && len(gd.Grants) == 0 {
						li.Remove(grantPath)
					}
				}
			}
			continue
		}
		want, err := handlerGrantEntity(scope, identity)
		if err != nil {
			return fmt.Errorf("create handler grant for %s: %w", name, err)
		}
		if existing, exists := li.Get(grantPath); exists {
			ge, ok := cs.Get(existing)
			var gd types.CapabilityTokenData
			selfRoot := ok
			if ok {
				var err error
				gd, err = types.CapabilityTokenDataFromEntity(ge)
				selfRoot = err == nil && gd.Parent == nil && gd.Grantee == identity.ContentHash
			}
			if !selfRoot {
				continue
			}
			if existing == want.ContentHash {
				// Core -K K5: configured authority is issued again by each
				// start, under its own record — a durable store may hold a
				// grant from a start that wrote none.
				if err := capability.RecordIssuance(cs, li.Set, ge); err != nil {
					return fmt.Errorf("record handler grant for %s: %w", name, err)
				}
				continue
			}
			// The peer's own grant, other than the one declared now (core -C
			// Am. 8 §14.4: "an implementation installs the grant its hooks
			// need"; rust -10-d §1). Deterministic, so an unchanged scope is
			// the same hash and was kept above.
		}
		if _, err := InstallHandlerGrant(kp, identity, cs, li, pattern, scope); err != nil {
			return fmt.Errorf("handler grant for %s: %w", name, err)
		}
	}
	return nil
}

// handlerGrantEntity is the self-granted handler grant for scope: CreatedAt
// fixed at zero. Handler grants have no TTL: they live for the peer's identity
// lifetime and are not consulted for time-based validation. Zero keeps the
// content deterministic, so the same scope is the same grant on every start.
func handlerGrantEntity(scope []types.GrantEntry, identity entity.Entity) (entity.Entity, error) {
	return types.CapabilityTokenData{
		Grants:    scope,
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: 0,
	}.ToEntity()
}

// InstallHandlerGrant mints the handler grant for pattern with scope, signed
// by kp as identity, and binds it at handler.GrantPath(pattern) with its
// signature at its invariant pointer and its issuance recorded: what dispatch
// (loadValidatedGrant) and a handler's own code (handler.OwnCodeContext) read.
// createHandlerGrants calls it at start; a test fixture that builds a handler
// on a bare store calls it to give that handler's own code its grant.
func InstallHandlerGrant(kp crypto.Keypair, identity entity.Entity, cs store.ContentStore, li store.LocationIndex, pattern string, scope []types.GrantEntry) (entity.Entity, error) {
	if _, err := cs.Put(identity); err != nil {
		return entity.Entity{}, fmt.Errorf("store local identity entity: %w", err)
	}
	capEntity, err := handlerGrantEntity(scope, identity)
	if err != nil {
		return entity.Entity{}, err
	}
	sigEntity, err := types.SignatureData{
		Target:    capEntity.ContentHash,
		Signer:    identity.ContentHash,
		Signature: kp.Sign(capEntity.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, fmt.Errorf("signature: %w", err)
	}
	capHash, err := cs.Put(capEntity)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("store grant: %w", err)
	}
	sigHash, err := cs.Put(sigEntity)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("store grant signature: %w", err)
	}
	if err := li.Set(handler.GrantPath(pattern), capHash); err != nil {
		return entity.Entity{}, fmt.Errorf("bind grant: %w", err)
	}
	// Core -K K3: a handler grant is a root this peer signs, and this peer
	// presents it to itself (ext/network's selfExecute), so it is recorded
	// like any other root it would honor if presented.
	if err := capability.RecordIssuance(cs, li.Set, capEntity); err != nil {
		return entity.Entity{}, fmt.Errorf("record grant: %w", err)
	}
	// v7.74 v0.4 §3.4: the signature at the invariant-pointer path
	// system/signature/{grant_hash}; dispatch-time validation resolves it
	// from the grant's content_hash.
	if err := li.Set(types.LocalSignaturePath(capEntity.ContentHash), sigHash); err != nil {
		return entity.Entity{}, fmt.Errorf("bind grant signature: %w", err)
	}
	return capEntity, nil
}

// SeedPolicyEntry declares a startup-time capability policy entry per
// V7 v7.74 Phase 2 §6.9a. Each entry materializes at L0 as a
// system/capability/policy-entry stored at
// system/capability/policy/{Pattern} per v7.64 dual-form discipline.
//
// Use SeedPolicyForIdentity (hex form, canonical), SeedPolicyForPeerID
// (Base58 form, pre-contact affordance), or SeedPolicyDefault for the
// fallback entry.
type SeedPolicyEntry struct {
	Pattern string
	Grants  []types.GrantEntry
	TTLMs   *uint64
	Notes   string
}

// SeedPolicyForIdentity builds a v7.64 hex-form seed policy entry keyed
// by the grantee's system/peer entity content_hash.
func SeedPolicyForIdentity(identityHash hash.Hash, grants []types.GrantEntry) SeedPolicyEntry {
	return SeedPolicyEntry{
		Pattern: hex.EncodeToString(identityHash.Bytes()),
		Grants:  grants,
	}
}

// SeedPolicyForPeerID builds a v7.64 Base58-form seed policy entry keyed
// by the grantee's Base58 PeerID. The connect handler canonicalizes
// Base58→hex on first cap-match per v7.64 §2.3.
func SeedPolicyForPeerID(peerID crypto.PeerID, grants []types.GrantEntry) SeedPolicyEntry {
	return SeedPolicyEntry{
		Pattern: string(peerID),
		Grants:  grants,
	}
}

// SeedPolicyDefault builds the fallback seed policy entry at the literal
// "default" segment per v7.64 §2.1.
func SeedPolicyDefault(grants []types.GrantEntry) SeedPolicyEntry {
	return SeedPolicyEntry{
		Pattern: "default",
		Grants:  grants,
	}
}

// createSeedPolicyEntries writes declared seed policy entries at L0 per
// V7 v7.74 Phase 2 §6.9a. Each entry binds a system/capability/policy-entry
// at system/capability/policy/{Pattern} that the connect handler reads
// at authenticate-time via the existing v7.62 §8 union/subset substrate.
//
// The self-owner seed entry (grantee = ownerIdentityHash; scope = full
// over the local namespace) is materialized first per §6.9a A1 (the
// key-holder is owner by construction). Additional declared entries are
// written in order. Coexists with createHandlerGrants per §6.9a.4 — the
// per-handler self-grants stay in place.
func createSeedPolicyEntries(
	ownerIdentityHash hash.Hash,
	extraEntries []SeedPolicyEntry,
	cs store.ContentStore,
	li store.LocationIndex,
) error {
	selfEntry := SeedPolicyForIdentity(ownerIdentityHash, []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*", "/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}})
	selfEntry.Notes = "v7.74 §6.9a self-owner seed entry"

	entries := append([]SeedPolicyEntry{selfEntry}, extraEntries...)
	for _, e := range entries {
		if e.Pattern == "" {
			return fmt.Errorf("seed policy entry has empty pattern")
		}
		path := "system/capability/policy/" + e.Pattern
		if _, exists := li.Get(path); exists {
			// Class I (install-once): if an entry already exists at this
			// path (operator-supplied policy table from a prior run, or
			// a runtime-configured entry persisted across restart), do
			// not clobber it. The self-owner seed is the floor; operator
			// edits via system/capability:configure take precedence.
			continue
		}
		pe := types.CapabilityPolicyEntryData{
			PeerPattern: e.Pattern,
			Grants:      e.Grants,
			TTLMs:       e.TTLMs,
			Notes:       e.Notes,
		}
		ent, err := pe.ToEntity()
		if err != nil {
			return fmt.Errorf("build seed policy entry %s: %w", e.Pattern, err)
		}
		h, err := cs.Put(ent)
		if err != nil {
			return fmt.Errorf("store seed policy entry %s: %w", e.Pattern, err)
		}
		if err := li.Set(path, h); err != nil {
			return fmt.Errorf("bind seed policy entry %s: %w", e.Pattern, err)
		}
	}
	return nil
}

// seedFromRegistries populates the tree from the type registry and handler manifests.
func seedFromRegistries(typeReg *types.TypeRegistry, reg *handler.Registry, cs store.ContentStore, li store.LocationIndex) error {
	// Type definitions → system/type/*
	for _, td := range typeReg.All() {
		ent, err := td.ToEntity()
		if err != nil {
			return fmt.Errorf("create type entity %s: %w", td.Name, err)
		}
		h, err := cs.Put(ent)
		if err != nil {
			return fmt.Errorf("store type entity %s: %w", td.Name, err)
		}
		if err := li.Set(td.TreePath(), h); err != nil {
			return fmt.Errorf("bind type entity %s: %w", td.Name, err)
		}
	}

	// For each handler, store two entities per N5 (handler normalization):
	//   1. system/handler/interface at system/handler/{pattern} — public contract
	//   2. system/handler at {pattern} — dispatch target with interface path ref
	for pattern, h := range reg.Handlers() {
		mp, ok := h.(handler.ManifestProvider)
		if !ok {
			// Compiled handler without a manifest (typical for
			// peer.WithHandler custom handlers). Seed a minimal
			// system/handler entity so V7 §6.6 tree-walk dispatch
			// can resolve it — without this, the handler is reachable
			// only through the in-memory registry, breaking any caller
			// that honors "tree is the source of truth." No grant is
			// emitted; loadValidatedGrant allows the missing-grant
			// fall-through for compiled handlers (dispatch.go:341).
			hd := types.HandlerData{
				Interface:      "system/handler/" + pattern,
				ConstraintKeys: handler.DeclaredConstraintKeys(h),
			}
			ent, err := hd.ToEntity()
			if err != nil {
				return fmt.Errorf("create minimal handler entity %s: %w", pattern, err)
			}
			hh, err := cs.Put(ent)
			if err != nil {
				return fmt.Errorf("store minimal handler entity %s: %w", pattern, err)
			}
			if err := li.Set(pattern, hh); err != nil {
				return fmt.Errorf("bind minimal handler entity %s: %w", pattern, err)
			}
			continue
		}
		manifest := mp.Manifest()
		if len(manifest.ConstraintKeys) == 0 {
			// Core rev 4 S-13: a compiled declaration publishes through the
			// manifest and the stored system/handler, where dispatch reads it.
			manifest.ConstraintKeys = handler.DeclaredConstraintKeys(h)
		}

		// Interface entity (public contract: pattern, name, operations).
		ifacePath := "system/handler/" + pattern
		ifaceEnt, err := manifest.InterfaceData().ToEntity()
		if err != nil {
			return fmt.Errorf("create handler interface %s: %w", manifest.Name, err)
		}
		ifaceHash, err := cs.Put(ifaceEnt)
		if err != nil {
			return fmt.Errorf("store handler interface %s: %w", manifest.Name, err)
		}
		if err := li.Set(ifacePath, ifaceHash); err != nil {
			return fmt.Errorf("bind handler interface %s: %w", manifest.Name, err)
		}

		// Handler entity (dispatch target: interface ref + scope).
		handlerData := types.HandlerData{
			Interface:      ifacePath,
			MaxScope:       manifest.MaxScope,
			InternalScope:  manifest.InternalScope,
			ExpressionPath: manifest.ExpressionPath,
			ConstraintKeys: manifest.ConstraintKeys,
			// core -J J1: this seeding is the handler's register; it
			// records what is bound at expression_path now.
			Expression: handler.BoundExpression(li, "", manifest.ExpressionPath),
		}
		handlerEnt, err := handlerData.ToEntity()
		if err != nil {
			return fmt.Errorf("create handler entity %s: %w", manifest.Name, err)
		}
		handlerHash, err := cs.Put(handlerEnt)
		if err != nil {
			return fmt.Errorf("store handler entity %s: %w", manifest.Name, err)
		}
		if err := li.Set(pattern, handlerHash); err != nil {
			return fmt.Errorf("bind handler entity %s: %w", manifest.Name, err)
		}
	}

	return nil
}

// DiscardedResponses is how many responses this peer, as a caller, has
// discarded because they failed §3a's test (not signed by the peer asked, or
// not naming the request sent). Zero on a healthy path; anything else is the
// sign of a forged or replayed answer, or of a counterpart that does not sign
// over a binding that requires it.
func (p *Peer) DiscardedResponses() uint64 { return p.discardedResponses.Load() }
