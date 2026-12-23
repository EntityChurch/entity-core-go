package network

// In-process two-peer vectors for the §4.1 maintain-peer reconnect
// lifecycle (EXTENSION-NETWORK Amendment 12 rung 3).
//
// These used to double as the Go shape for PROPOSAL-CONTINUATION-LOST-ERROR-
// MARKER-MUST §4's reconnect-chain vectors, on the reading that "the
// reconnect-failure path MUST leave lost-error markers (no-on_error forward
// non-2xx)". That is retired: the on-disconnect continuation now carries
// on_error routing to the managed-namespace backoff seam, so a failed
// reconnect ROUTES instead of binding a marker per attempt. The proposal's §4
// needs a different natural subject — a chain that fails with no on_error by
// design, rather than one whose missing on_error was the defect. Routed to
// arch 2026-07-16 with the §4.1 one-shot backoff clobber.

import (
	"context"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	"go.entitychurch.org/entity-core-go/ext/subscription"

	"github.com/fxamacker/cbor/v2"
)

// opRecorder collects dispatched operation names (entry phase).
type opRecorder struct {
	mu  sync.Mutex
	ops []string
}

func (r *opRecorder) record(evt handler.DispatchEvent) {
	if evt.Phase != handler.DispatchEntry {
		return
	}
	r.mu.Lock()
	r.ops = append(r.ops, evt.Operation)
	r.mu.Unlock()
}

func (r *opRecorder) count(op string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, o := range r.ops {
		if o == op {
			n++
		}
	}
	return n
}

// lifecyclePeer is one full-featured test peer: inbox + continuation +
// subscription (engine + delivery) + network, listening on TCP.
type lifecyclePeer struct {
	p       *peer.Peer
	h       *Handler
	rec     *opRecorder
	stopped bool
	stop    func()
}

// startLifecyclePeer builds and starts a peer with the whole reactive stack
// wired — the same composition cmd/entity-peer ships, minus the unrelated
// extensions. listenAddr may be "127.0.0.1:0" or a fixed address (restart
// vectors reuse the port and keypair). extra adds options after the base set.
func startLifecyclePeer(t *testing.T, kp crypto.Keypair, listenAddr string, kcfg *types.KeepaliveConfigData, extra ...peer.Option) *lifecyclePeer {
	t.Helper()

	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	engine := subscription.NewEngine(cs, li, nil)
	engineCtx, cancelEngine := context.WithCancel(context.Background())

	networkH := NewHandler()
	if os.Getenv("NETDEBUG") != "" {
		networkH.SetDebugLog(log.New(os.Stderr, "[net] ", log.Ltime|log.Lmicroseconds))
	}
	rec := &opRecorder{}

	opts := []peer.Option{
		peer.WithIdentity(kp),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
		peer.WithListenAddr(listenAddr),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithTreeEventBuffer(64),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler("system/subscription", subscription.NewHandler(engine)),
		peer.WithHandler(HandlerPattern, networkH),
		peer.WithNamedSyncHook("subscription/notification", engine.OnTreeChange),
		peer.WithDispatchHook("test/op-recorder", rec.record),
		peer.WithCloseFunc(cancelEngine),
	}
	if kcfg != nil {
		opts = append(opts, peer.WithKeepaliveConfig(*kcfg))
	}
	opts = append(opts, extra...)

	p, err := peer.New(opts...)
	if err != nil {
		t.Fatal(err)
	}

	engine.SetLocationIndex(p.LocationIndex())
	engine.Deliver = subscription.MakeDeliveryFunc(
		p.Keypair(), p.Identity(), p.Store(), p.LocationIndex(), p.Dispatcher())
	engine.StartDelivery(engineCtx)

	networkH.Bind(p)

	listenCtx, cancelListen := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { p.ListenReady(listenCtx, ready) }()
	<-ready

	lp := &lifecyclePeer{p: p, h: networkH, rec: rec}
	lp.stop = func() {
		if lp.stopped {
			return
		}
		lp.stopped = true
		cancelListen()
		p.Close()
	}
	t.Cleanup(lp.stop)
	return lp
}

// execNetworkOp drives a system/network operation on lp through the full
// wire-entry dispatch path (self-authored; §3.2 admin posture).
func execNetworkOp(t *testing.T, lp *lifecyclePeer, operation string, params entity.Entity) (uint, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	status, result, err := lp.h.selfExecute(ctx, HandlerPattern, operation, params,
		&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
	if err != nil {
		t.Fatalf("%s dispatch: %v", operation, err)
	}
	return status, result
}

// mustEntity converts a typed payload into its entity.
func mustEntity(t *testing.T, data interface {
	ToEntity() (entity.Entity, error)
}) entity.Entity {
	t.Helper()
	ent, err := data.ToEntity()
	if err != nil {
		t.Fatalf("build params entity: %v", err)
	}
	return ent
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// statusOf reads lp's §3.13 status entity for remote, if present.
func statusOf(t *testing.T, lp *lifecyclePeer, remote crypto.PeerID) (string, bool) {
	t.Helper()
	remoteHash, err := types.ComputePeerIdentityHashFromPeerID(remote)
	if err != nil {
		t.Fatalf("derive remote hash: %v", err)
	}
	h, ok := lp.p.LocationIndex().Get(types.PeerStatusPath(string(lp.p.PeerID()), remoteHash))
	if !ok {
		return "", false
	}
	ent, ok := lp.p.Store().Get(h)
	if !ok {
		return "", false
	}
	d, err := types.PeerStatusDataFromEntity(ent)
	if err != nil {
		return "", false
	}
	return d.Status, true
}

// freeTCPAddr reserves a port on 127.0.0.1 and releases it for reuse.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// shortKeepalive makes §5.4 failure detection land within ~1s.
func shortKeepalive() *types.KeepaliveConfigData {
	interval, timeout, missed := uint64(200), uint64(150), uint64(1)
	return &types.KeepaliveConfigData{IntervalMs: &interval, TimeoutMs: &timeout, MaxMissed: &missed}
}

// TestMaintainPeerEstablishesGraph: the §4.1 happy path — connect, install
// the three-continuation graph + two lifecycle subscriptions, return
// session info.
func TestMaintainPeerEstablishesGraph(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil)

	status, result := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(b.p.PeerID()),
		Address: b.p.Addr().String(),
	}))
	if status != 200 {
		t.Fatalf("maintain-peer returned %d (%s)", status, string(result))
	}
	var res types.MaintainResultData
	if err := ecf.Decode(result, &res); err != nil {
		t.Fatalf("decode maintain-result: %v", err)
	}
	if res.PeerID != string(b.p.PeerID()) || res.SessionID == "" || res.ChainID == "" {
		t.Fatalf("maintain-result incomplete: %+v", res)
	}
	if len(res.Subscriptions) != 2 {
		t.Fatalf("expected 2 lifecycle subscriptions, got %v", res.Subscriptions)
	}
	// §3.11: a chain_id is a SINGLE PATH SEGMENT. This used to assert the
	// opposite — a "network/maintain/" prefix — which is the multi-segment
	// form that forks the §3.10.6 marker tree into extra levels. Inverted
	// rather than deleted: the old scheme must stay gone.
	if strings.Contains(res.ChainID, "/") {
		t.Fatalf("chain_id %q is not a single path segment (§3.11)", res.ChainID)
	}

	// The graph is in the tree: two inbox residents + the managed-namespace
	// backoff resident, all system/continuation entities carrying the
	// handler grant as dispatch_capability (§11 / F2 pattern).
	grantHash, ok := a.p.LocationIndex().Get("system/capability/grants/" + HandlerPattern)
	if !ok {
		t.Fatal("network handler grant not bound")
	}
	for _, path := range []string{
		onDisconnectPath(b.p.PeerID()),
		onReconnectPath(b.p.PeerID()),
		backoffPath(b.p.PeerID()),
	} {
		ch, ok := a.p.LocationIndex().Get(path)
		if !ok {
			t.Fatalf("no continuation bound at %s", path)
		}
		ent, ok := a.p.Store().Get(ch)
		if !ok || ent.Type != types.TypeContinuation {
			t.Fatalf("entity at %s is %q, want system/continuation", path, ent.Type)
		}
		cd, err := types.ContinuationDataFromEntity(ent)
		if err != nil {
			t.Fatalf("decode continuation at %s: %v", path, err)
		}
		if cd.DispatchCapability != grantHash {
			t.Fatalf("continuation at %s rides cap %s, want the handler grant %s (§11)",
				path, cd.DispatchCapability, grantHash)
		}
		if cd.OnError != nil && strings.HasPrefix(cd.OnError.URI, "system/inbox/") {
			t.Fatalf("continuation at %s routes on_error to %s — marker-proposal §5 forbids system/inbox/* targets",
				path, cd.OnError.URI)
		}
	}

	// Both ends observe connected (§A3 establish writes).
	waitFor(t, 3*time.Second, "A sees B connected", func() bool {
		s, ok := statusOf(t, a, b.p.PeerID())
		return ok && s == types.PeerStatusConnected
	})

	// Idempotent re-entry: same params, same session.
	status2, result2 := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(b.p.PeerID()),
		Address: b.p.Addr().String(),
	}))
	if status2 != 200 {
		t.Fatalf("maintain-peer re-entry returned %d", status2)
	}
	var res2 types.MaintainResultData
	if err := ecf.Decode(result2, &res2); err != nil {
		t.Fatal(err)
	}
	if res2.SessionID != res.SessionID {
		t.Fatalf("re-entry minted a new session: %s → %s", res.SessionID, res2.SessionID)
	}
}

// TestRestoreSubscriptionsDropsForeignDeadToken is the convergence-pass
// regression for the §7.2 drop mechanism: a subscription DELIVERING TO the
// reconnected peer is owned by the REMOTE identity, so it must be dropped by
// a direct handler-authorized tree delete — a self-authored `unsubscribe`
// would 403 (`not_subscription_owner`). entity-core-py surfaced this; the
// original Go build's happy-path vector never seeded a foreign-subscriber
// dead-token sub, so the 403 hid.
func TestRestoreSubscriptionsDropsForeignDeadToken(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil)
	bID := b.p.PeerID()

	if status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: b.p.Addr().String(),
	})); status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}
	waitFor(t, 3*time.Second, "connected", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s == types.PeerStatusConnected
	})

	// Seed a dead subscription owned by a FOREIGN identity (a third
	// keypair, not A), delivering to B, with a deliver_token hash that is
	// not in A's store (→ token missing → dead per §7.2).
	kpForeign, _ := crypto.Generate()
	foreignHash, err := types.ComputePeerIdentityHashFromPeerID(kpForeign.PeerID())
	if err != nil {
		t.Fatal(err)
	}
	deadTokenHash := mustEntity(t, types.MaintainRequestData{PeerID: string(bID)}).ContentHash // any hash NOT a stored token
	seeded := types.SubscriptionData{
		SubscriptionID:     "dead-foreign-sub",
		Pattern:            "/" + string(a.p.PeerID()) + "/data/*",
		Events:             []string{"updated"},
		DeliverURI:         "entity://" + string(bID) + "/system/inbox/x",
		DeliverOperation:   "receive",
		SubscriberIdentity: foreignHash,
		DeliverToken:       deadTokenHash,
	}
	seededEnt, err := seeded.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.p.Store().Put(seededEnt); err != nil {
		t.Fatal(err)
	}
	if err := a.p.LocationIndex().Set("system/subscription/dead-foreign-sub", seededEnt.ContentHash); err != nil {
		t.Fatal(err)
	}

	// Directly dispatch the internal restore-subscriptions op (the same op
	// the on-reconnect leg fires), then assert the dead foreign sub is gone.
	restoreRaw, _ := ecf.Encode(map[string]interface{}{"peer_id": string(bID)})
	restoreParams, _ := entity.NewEntity("primitive/any", cbor.RawMessage(restoreRaw))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	status, result, err := a.h.selfExecute(ctx, HandlerPattern, "restore-subscriptions", restoreParams,
		&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
	if err != nil {
		t.Fatalf("restore-subscriptions dispatch: %v", err)
	}
	if status != 200 {
		t.Fatalf("restore-subscriptions returned %d (%s)", status, string(result))
	}
	var rr struct {
		Dropped int `cbor:"dropped"`
	}
	_ = ecf.Decode(result, &rr)
	if rr.Dropped < 1 {
		t.Fatalf("restore-subscriptions dropped %d, want ≥1 — the foreign-subscriber dead sub was not removed (403 regression)", rr.Dropped)
	}
	if _, ok := a.p.LocationIndex().Get("system/subscription/dead-foreign-sub"); ok {
		t.Fatal("dead foreign-owned subscription still bound after restore-subscriptions")
	}
}

// TestMaintainPeerConnectFailure: first imperative call to an unreachable
// peer → 502 connection_failed, no graph, no session (§4.1 step 1).
func TestMaintainPeerConnectFailure(t *testing.T) {
	kpA, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	kpGhost, _ := crypto.Generate()
	ghostID := kpGhost.PeerID()

	status, result := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(ghostID),
		Address: freeTCPAddr(t), // nothing listens here
	}))
	if status != 502 {
		t.Fatalf("expected 502 connection_failed, got %d (%s)", status, string(result))
	}
	var ed types.ErrorData
	if err := ecf.Decode(result, &ed); err != nil || ed.Code != "connection_failed" {
		t.Fatalf("expected code connection_failed, got %q", ed.Code)
	}
	if a.h.getSession(ghostID) != nil {
		t.Fatal("failed first maintain-peer left a session behind")
	}
	if _, ok := a.p.LocationIndex().Get(onDisconnectPath(ghostID)); ok {
		t.Fatal("failed first maintain-peer installed the graph")
	}
}

// TestReconnectLifecycle is the rung-3 anchor vector: establish → kill the
// remote → the floor demotes → the graph reconnects through backoff retries
// against the restarted peer → status returns to connected and
// restore-subscriptions ran. The failed attempts MUST leave §3.10
// lost-error markers (the marker-proposal §4 reconnect-chain evidence).
func TestReconnectLifecycle(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	fixedAddr := freeTCPAddr(t)

	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", shortKeepalive())
	b := startLifecyclePeer(t, kpB, fixedAddr, nil)
	bID := b.p.PeerID()

	minMs, maxMs := uint64(100), uint64(400)
	status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: fixedAddr,
		Backoff: &types.BackoffConfigData{MinMs: &minMs, MaxMs: &maxMs},
	}))
	if status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}
	waitFor(t, 3*time.Second, "connected baseline", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s == types.PeerStatusConnected
	})

	// Kill B. A's §5.4 keepalive (or the read-loop error) demotes; the
	// lifecycle subscription fires the on-disconnect continuation.
	b.stop()
	waitFor(t, 10*time.Second, "demotion after kill", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s != types.PeerStatusConnected
	})

	// The graph is now retrying against a dead address: reconnect dispatches
	// happen and failures land as lost-error markers (no-on_error forward
	// non-2xx, keyed by RequestID).
	waitFor(t, 10*time.Second, "reconnect dispatch", func() bool {
		return a.rec.count("reconnect") >= 1
	})
	// CONTINUATION 1.33: the failed reconnect reaches the step's on_error.
	waitFor(t, 10*time.Second, "on_error delivery to reconnect-failed", func() bool {
		return a.rec.count("reconnect-failed") >= 1
	})
	// The reconnect failure must NOT leave a lost-error marker: the
	// on-disconnect continuation carries on_error, so the failure ROUTES to
	// the managed-namespace backoff seam instead of being recorded as a lost
	// chain dispatch. A reconnect failing against an offline peer is the
	// expected path through this graph — the marker recorded the lifecycle
	// working as though it were breaking, and produced one marker per attempt.
	//
	// This assertion is inverted from what it used to be ("wait for a
	// lost-error marker from the failed reconnect"): the marker WAS the
	// contract, and is now the regression.
	if markers := a.p.LocationIndex().List("system/runtime/chain-errors/lost/"); len(markers) > 0 {
		var paths []string
		for _, m := range markers {
			paths = append(paths, m.Path)
		}
		t.Fatalf("failed reconnect bound %d lost-error marker(s) despite on_error routing to the backoff seam: %v",
			len(markers), paths)
	}

	// Retry-forever (ruling §1): the loop must still be firing after several
	// backoff periods. It is not enough that ONE retry happens — the loop used
	// to die after ~2 attempts and the peer never came back, which no test
	// caught because re-establishing only ever needs a single retry to land.
	//
	// The mechanism was the one-shot backoff continuation: maintain-peer
	// re-installed it from INSIDE the advance's dispatch, and the advance then
	// consumed the remaining_executions it had already read, deleting the
	// re-install. The continuation is standing now, so assert both halves:
	// the loop keeps dispatching, and the graph stays resident.
	{
		before := a.rec.count("maintain-peer")
		time.Sleep(1500 * time.Millisecond) // ≥3 periods at max=400ms
		after := a.rec.count("maintain-peer")
		if got := after - before; got < 3 {
			t.Fatalf("retry loop stalled: only %d maintain-peer retries in 1.5s at min=100ms/max=400ms — want >=3 (retry-forever is normative)", got)
		}
		if _, resident := a.p.LocationIndex().Get(backoffPath(bID)); !resident {
			t.Fatalf("backoff continuation vanished from %s while the peer is still down — the retry loop has nothing left to advance", backoffPath(bID))
		}
	}

	// Restart B: same keypair, same port — the retry loop must find it and
	// re-establish without operator involvement.
	b2 := startLifecyclePeer(t, kpB, fixedAddr, nil)
	_ = b2
	waitFor(t, 15*time.Second, "re-established after restart", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s == types.PeerStatusConnected
	})

	// The on-reconnect leg fired restore-subscriptions (§7.2), and the
	// lifecycle subscriptions survived the outage.
	waitFor(t, 10*time.Second, "restore-subscriptions dispatch", func() bool {
		return a.rec.count("restore-subscriptions") >= 1
	})
	subs := 0
	for _, entry := range a.p.LocationIndex().List("system/subscription/") {
		if ent, ok := a.p.Store().Get(entry.Hash); ok && ent.Type == types.TypeSubscription {
			subs++
		}
	}
	if subs != 2 {
		t.Fatalf("expected the 2 lifecycle subscriptions to survive, found %d", subs)
	}

	// The backoff loop settled: the failure episode is closed. There is no
	// attempt counter to reset — pacing is derived from failing_since — so the
	// assertion is that no episode remains, in either copy. The tree's stamp
	// clears by omission on the `connected` write; the in-memory fallback is
	// cleared explicitly. Both must go: a surviving stamp would have the next
	// failure resume a stale curve instead of starting a fresh one.
	sess := a.h.getSession(bID)
	if sess == nil {
		t.Fatal("session lost across the outage")
	}
	sess.mu.Lock()
	localFailingSince := sess.failingSince
	sess.mu.Unlock()
	if localFailingSince != 0 {
		t.Fatalf("session failing_since %d after successful re-establish, want 0 (episode closed)", localFailingSince)
	}
	if st, ok := a.h.readPeerStatus(sess); ok && st.FailingSince != 0 {
		t.Fatalf("tree failing_since %d after successful re-establish, want cleared (status %q)",
			st.FailingSince, st.Status)
	}
	if st, _ := a.h.retryState(sess, uint64(time.Now().UnixMilli())); st != (types.RetryState{}) {
		t.Fatalf("derived retry state %+v after successful re-establish, want the zero state", st)
	}
	// The retry re-entered maintain-peer at least once (the backoff
	// continuation's re-EXECUTE).
	if a.rec.count("maintain-peer") < 2 {
		t.Fatalf("expected backoff re-EXECUTE of maintain-peer, saw %d dispatches", a.rec.count("maintain-peer"))
	}
}

// TestReleasePeer tears down the graph: continuations deleted (real tree
// deletion), lifecycle subscriptions unsubscribed, terminal disconnected
// write on reason=shutdown (§4.2).
func TestReleasePeer(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil)
	bID := b.p.PeerID()

	if status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: b.p.Addr().String(),
	})); status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}

	status, result := execNetworkOp(t, a, "release-peer", mustEntity(t, types.ReleaseRequestData{
		PeerID: string(bID),
	}))
	if status != 200 {
		t.Fatalf("release-peer returned %d (%s)", status, string(result))
	}
	var res types.ReleaseResultData
	if err := ecf.Decode(result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.CleanedUp) != 3 {
		t.Fatalf("expected 3 cleaned-up continuation paths, got %v", res.CleanedUp)
	}
	for _, path := range []string{
		onDisconnectPath(bID), onReconnectPath(bID), backoffPath(bID),
	} {
		if _, ok := a.p.LocationIndex().Get(path); ok {
			t.Fatalf("continuation still bound at %s after release", path)
		}
	}
	for _, entry := range a.p.LocationIndex().List("system/subscription/") {
		if ent, ok := a.p.Store().Get(entry.Hash); ok && ent.Type == types.TypeSubscription {
			t.Fatalf("lifecycle subscription %s survived release", entry.Path)
		}
	}
	if a.h.getSession(bID) != nil {
		t.Fatal("session survived release")
	}
	waitFor(t, 3*time.Second, "terminal disconnected write", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s == types.PeerStatusDisconnected
	})
}

// TestStatusOp: the §4.3 read-model over the §3.13 entities. pending_count
// is bare zero (no §8 outbox, Amendment 11).
func TestStatusOp(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil)
	bID := b.p.PeerID()

	status, result := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: b.p.Addr().String(),
	}))
	if status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}
	var mres types.MaintainResultData
	if err := ecf.Decode(result, &mres); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	emptyRaw, _ := ecf.Encode(map[string]interface{}{})
	emptyParams, _ := entity.NewEntity("primitive/any", cbor.RawMessage(emptyRaw))
	sstatus, sresult, err := a.h.selfExecute(ctx, HandlerPattern, "status", emptyParams,
		&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
	if err != nil {
		t.Fatalf("status dispatch: %v", err)
	}
	if sstatus != 200 {
		t.Fatalf("status returned %d (%s)", sstatus, string(sresult))
	}
	var sd types.NetworkStatusData
	if err := ecf.Decode(sresult, &sd); err != nil {
		t.Fatal(err)
	}
	if sd.PendingCount != 0 {
		t.Fatalf("pending_count = %d, want bare zero (no §8 outbox)", sd.PendingCount)
	}
	var row *types.NetworkPeerSummaryData
	for i := range sd.MaintainedPeers {
		if sd.MaintainedPeers[i].PeerID == string(bID) {
			row = &sd.MaintainedPeers[i]
		}
	}
	if row == nil {
		t.Fatalf("status omitted maintained peer %s: %+v", bID, sd.MaintainedPeers)
	}
	if row.SessionID != mres.SessionID {
		t.Fatalf("status session_id %q, want %q", row.SessionID, mres.SessionID)
	}
	if row.Status != types.PeerStatusConnected {
		t.Fatalf("status row shows %q, want connected", row.Status)
	}
	if row.PendingCount != 0 {
		t.Fatalf("per-peer pending_count = %d, want 0", row.PendingCount)
	}
}

// TestReconnectRetryExhausted drives the OPTIONAL §2.2 give-up end to end: with
// max_attempts set, a peer that stays dead is eventually abandoned, and the
// §3.13 status says so.
//
// The vector table (core/types) already proves the derivation decides to give
// up at the right moment; this proves the handler ACTS on it — stops retrying,
// and records why. Terminal state is `disconnected` + reason `retry-exhausted`:
// no fourth enum value, because giving up is why the peer is disconnected, not
// a different way of being disconnected.
func TestReconnectRetryExhausted(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	fixedAddr := freeTCPAddr(t)

	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", shortKeepalive())
	b := startLifecyclePeer(t, kpB, fixedAddr, nil)
	bID := b.p.PeerID()

	minMs, maxMs, maxAttempts := uint64(100), uint64(200), uint64(3)
	status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: fixedAddr,
		Backoff: &types.BackoffConfigData{
			MinMs:       &minMs,
			MaxMs:       &maxMs,
			MaxAttempts: &maxAttempts,
		},
	}))
	if status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}
	waitFor(t, 3*time.Second, "connected baseline", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s == types.PeerStatusConnected
	})

	// Kill B and leave it dead. elapsed_to = 100, 300, 500ms, so the third
	// retry fires ~500ms after the demotion and the fourth never happens.
	b.stop()
	waitFor(t, 10*time.Second, "retry-exhausted terminal write", func() bool {
		sess := a.h.getSession(bID)
		if sess == nil {
			return false
		}
		st, ok := a.h.readPeerStatus(sess)
		return ok && st.Status == types.PeerStatusDisconnected &&
			st.Reason == types.PeerStatusReasonRetryExhausted
	})

	sess := a.h.getSession(bID)
	st, _ := a.h.readPeerStatus(sess)
	// failing_since survives the give-up: the episode was abandoned, not
	// resolved, and when it began is what an operator wants beside "we stopped".
	if st.FailingSince == 0 {
		t.Fatalf("retry-exhausted status dropped failing_since — the abandoned episode has no start time")
	}
	// And the loop is actually stopped, not merely labelled.
	before := a.rec.count("maintain-peer")
	time.Sleep(800 * time.Millisecond) // >= 4 periods at max=200ms
	if after := a.rec.count("maintain-peer"); after != before {
		t.Fatalf("retry loop still firing after retry-exhausted: %d more maintain-peer dispatches in 800ms — the give-up labelled the status but did not stop the loop", after-before)
	}
}

// slowHandler answers once release is closed, after saying it was admitted.
type slowHandler struct{ admitted, release chan struct{} }

func (h *slowHandler) Name() string { return "test/slow" }

func (h *slowHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	close(h.admitted)
	<-h.release
	ent, err := entity.NewEntity("primitive/any", cbor.RawMessage{0xf5})
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: ent}, nil
}

// TestClose_EndsTheSessionByCoreCloseAndSendsNoConnectClose is NET-CLOSE-1
// (NETWORK N-16): close ends the session by core §4.0's two-phase close. A
// request a admitted on it before the close is answered, then a sends CLOSE,
// and no `connect` `close` EXECUTE crosses the wire. Until 2026-12-11 go sent
// that EXECUTE, under the session's authority and around the outbound gate, to
// a handler no peer serves; and a drain of a connection go dialed sent CLOSE
// over requests the other end had sent back on it, unanswered.
// Mutations: send the EXECUTE again → b's wire counts a close, red. Close
// instead of drain → b's request is never answered, red. Take the count out of
// the dialer-side reader (refuseWhileDraining) → CLOSE overtakes the answer, red.
func TestClose_EndsTheSessionByCoreCloseAndSendsNoConnectClose(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	slow := &slowHandler{admitted: make(chan struct{}), release: make(chan struct{})}
	var closes atomic.Int64
	// Sessions: §4.0's CLOSE is a session-layer message (go's CLIs always run one).
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithHandler("test/slow", slow))
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count-close", func(ev peer.WireEvent) {
		if ev.Direction != peer.WireInbound || ev.RootType != types.TypeExecute {
			return
		}
		var env entity.Envelope
		if ecf.Decode(ev.FrameBytes, &env) != nil {
			return
		}
		if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "close" {
			closes.Add(1)
		}
	}))
	bID := b.p.PeerID()
	if status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
		PeerID:  string(bID),
		Address: b.p.Addr().String(),
	})); status != 200 {
		t.Fatalf("maintain-peer returned %d", status)
	}
	if !a.p.IsConnected(bID) {
		t.Fatal("harness: a holds no session to b after maintain-peer")
	}
	held := b.p.Connections()

	// b sends a a request back over a's session (§6.11 reentry) and a admits it.
	type answer struct {
		resp *handler.Response
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		params, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xf6})
		resp, err := b.p.RemoteExecute(ctx, "entity://"+string(a.p.PeerID())+"/test/slow", "wait", params, nil)
		answered <- answer{resp, err}
	}()
	select {
	case <-slow.admitted:
	case <-time.After(5 * time.Second):
		t.Fatal("harness: a never admitted b's request")
	}

	if status, result := execNetworkOp(t, a, "close", mustEntity(t, types.CloseRequestData{
		PeerID: string(bID),
		Reason: "idle",
	})); status != 200 {
		t.Fatalf("close returned %d (%s)", status, string(result))
	}
	if a.p.IsConnected(bID) {
		t.Fatal("a still holds its session to b after close")
	}
	time.Sleep(100 * time.Millisecond) // a CLOSE that does not wait would be on the wire by now
	close(slow.release)
	got := <-answered
	if got.err != nil || got.resp == nil || got.resp.Status != 200 {
		t.Fatalf("b's request, admitted before the close, was not answered: resp %+v, err %v", got.resp, got.err)
	}
	waitFor(t, 5*time.Second, "b's end of the session to end by a's CLOSE", func() bool {
		for _, c := range held {
			if c.EndedByClose() {
				return true
			}
		}
		return false
	})
	if n := closes.Load(); n != 0 {
		t.Fatalf("b read %d close EXECUTEs: a sent the retired connect close", n)
	}
}
