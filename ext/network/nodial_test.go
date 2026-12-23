package network

import (
	"context"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// The dial-only option (go's SDK feature; core/handler's package doc) at the
// two network operations whose whole effect is a later dial: maintain-peer and
// reconnect. Under the mark they declare and arm nothing unless a session is
// already open.

// handshakeCounter counts the authenticate EXECUTEs a peer receives: a dial.
type handshakeCounter struct{ n atomic.Int64 }

func (c *handshakeCounter) hook(ev peer.WireEvent) {
	if ev.Direction != peer.WireInbound || ev.RootType != types.TypeExecute {
		return
	}
	var env entity.Envelope
	if ecf.Decode(ev.FrameBytes, &env) != nil {
		return
	}
	if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "authenticate" {
		c.n.Add(1)
	}
}

func dialOnlyCtx(marked bool) context.Context {
	if marked {
		return handler.ContextOpenConnectionOnly(context.Background())
	}
	return context.Background()
}

// maintainPeer runs maintain-peer for remote at lp through the dispatcher's
// local entry, the way an SDK caller starts a dispatch, marked or not. The
// caller is the network handler's own grant.
func maintainPeer(t *testing.T, lp *lifecyclePeer, remote *peer.Peer, marked bool, reconnect *bool) (uint, string) {
	t.Helper()
	capEnt, _, err := lp.h.handlerGrant()
	if err != nil {
		t.Fatal(err)
	}
	params := mustEntity(t, types.MaintainRequestData{
		PeerID:    string(remote.PeerID()),
		Address:   remote.Addr().String(),
		Reconnect: reconnect,
	})
	ctx, cancel := context.WithTimeout(dialOnlyCtx(marked), 15*time.Second)
	defer cancel()
	resp, err := lp.p.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
		URI:              HandlerPattern,
		Operation:        "maintain-peer",
		Params:           params,
		Resource:         &types.ResourceTarget{Targets: []string{HandlerPattern}},
		CallerCapability: capEnt,
		Author:           lp.p.PeerID(),
		AuthorHash:       lp.p.Identity().ContentHash,
	})
	if err != nil {
		t.Fatalf("maintain-peer dispatch: %v", err)
	}
	code := ""
	if resp.Status >= 400 {
		if ed, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			code = ed.Code
		}
	}
	return resp.Status, code
}

// bindings is every binding in lp's tree.
func bindings(lp *lifecyclePeer) map[string]hash.Hash {
	out := map[string]hash.Hash{}
	for _, e := range lp.p.LocationIndex().List("") {
		out[e.Path] = e.Hash
	}
	return out
}

func changedBindings(before, after map[string]hash.Hash) []string {
	var changed []string
	for p, h := range after {
		if b, ok := before[p]; !ok || b != h {
			changed = append(changed, p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			changed = append(changed, p)
		}
	}
	sort.Strings(changed)
	return changed
}

// TestDialOnly_AMarkedMaintainPeerWithNoSessionChangesNothing: A holds no
// session with B and is given B's address. A marked maintain-peer is refused
// 503 no_open_connection and changes nothing: B counts no dial, and A's tree is
// unchanged (no relationship, subscription, continuation, transport profile or
// status). Control: unmarked, A dials B and the relationship is installed.
// Then, with an open session to C and no relationship, a marked maintain-peer
// is the ordinary one: 200, the graph installed, no new dial.
// Mutation: drop the dialOnlyRefusal call in handleMaintainPeer → the address
// is published and the tree changes (EnsureConnected under the mark still dials
// nothing), red.
func TestDialOnly_AMarkedMaintainPeerWithNoSessionChangesNothing(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	kpC, _ := crypto.Generate()
	var atB, atC handshakeCounter
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil, peer.WithSession(true))
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count", atB.hook))
	c := startLifecyclePeer(t, kpC, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count", atC.hook))

	before := bindings(a)
	status, code := maintainPeer(t, a, b.p, true, nil)
	if status != 503 || code != handler.CodeNoOpenConnection {
		t.Fatalf("a marked maintain-peer with no session answered %d %q, want 503 no_open_connection", status, code)
	}
	time.Sleep(1500 * time.Millisecond)
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from a marked maintain-peer, want 0", n)
	}
	if a.h.getSession(b.p.PeerID()) != nil || a.h.hasTreeResidentGraph(a.p.LocationIndex(), b.p.PeerID()) {
		t.Fatal("the refused maintain-peer left a relationship for B")
	}
	if changed := changedBindings(before, bindings(a)); len(changed) != 0 {
		t.Fatalf("the refused maintain-peer changed A's tree at %v; it changes nothing", changed)
	}

	// Control: unmarked, A dials B and installs the relationship.
	if status, code := maintainPeer(t, a, b.p, false, nil); status != 200 {
		t.Fatalf("control, unmarked maintain-peer: %d %q, want 200", status, code)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("control: B counted %d handshakes, want 1 (the count would have seen a dial)", n)
	}
	if !a.h.hasTreeResidentGraph(a.p.LocationIndex(), b.p.PeerID()) {
		t.Fatal("control: the unmarked maintain-peer installed no graph")
	}

	// With an open session and no relationship, the marked maintain-peer is
	// the ordinary one.
	if err := a.p.RegisterRemote(c.p.PeerID(), c.p.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := a.p.EnsureConnected(context.Background(), c.p.PeerID()); err != nil {
		t.Fatalf("A opens a session to C: %v", err)
	}
	if n := atC.n.Load(); n != 1 {
		t.Fatalf("C counted %d handshakes for A's dial, want 1", n)
	}
	if status, code := maintainPeer(t, a, c.p, true, nil); status != 200 {
		t.Fatalf("a marked maintain-peer over an open session answered %d %q, want the ordinary 200", status, code)
	}
	if n := atC.n.Load(); n != 1 {
		t.Fatalf("a marked maintain-peer over an open session: C counted %d handshakes, want still 1", n)
	}
	if !a.h.hasTreeResidentGraph(a.p.LocationIndex(), c.p.PeerID()) {
		t.Fatal("a marked maintain-peer over an open session installed no graph; it is the ordinary maintain-peer")
	}
}

// TestDialOnly_AMarkedReconnectDialsNothing: A keeps a relationship with B
// (reconnect off, so nothing redials on its own), and A's session to B is
// dropped. A marked reconnect, through the envelope road (selfExecute →
// DispatchLocalEnvelope), is refused 503 no_open_connection and B counts no
// dial. Control: unmarked, it reconnects and B counts one.
// Mutation: drop the dialOnlyRefusal call in handleReconnect → 502
// connection_failed (EnsureConnected under the mark refuses as a dial
// failure), red.
func TestDialOnly_AMarkedReconnectDialsNothing(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	var atB handshakeCounter
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil, peer.WithSession(true))
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count", atB.hook))

	off := false
	if status, code := maintainPeer(t, a, b.p, false, &off); status != 200 {
		t.Fatalf("maintain-peer: %d %q", status, code)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes for the maintain-peer, want 1", n)
	}
	// Drop the session and record it gone, as a §5.4 miss would. Eviction
	// alone leaves the status `connected` (an evicted-but-healthy binding), and
	// reconnect answers already-connected before it looks at the transport.
	a.p.EvictRemoteConnection(b.p.PeerID())
	sess := a.h.getSession(b.p.PeerID())
	if sess == nil {
		t.Fatal("harness: no maintain session for B")
	}
	if _, err := protocol.WritePeerStatus(a.p.Store(), a.p.LocationIndex(), string(a.p.PeerID()), sess.remoteHash,
		types.PeerStatusData{PeerID: string(b.p.PeerID()), Status: types.PeerStatusDisconnected, Reason: types.PeerStatusReasonKeepaliveMiss}); err != nil {
		t.Fatal(err)
	}
	if a.p.IsConnected(b.p.PeerID()) {
		t.Fatal("harness: A still holds a session with B after the eviction")
	}
	time.Sleep(300 * time.Millisecond)
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("harness: B counted %d handshakes after the status write, want still 1 (something redialed on its own)", n)
	}

	raw, _ := ecf.Encode(map[string]string{"peer_id": string(b.p.PeerID())})
	params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	reconnect := func(marked bool) (uint, string) {
		ctx, cancel := context.WithTimeout(dialOnlyCtx(marked), 15*time.Second)
		defer cancel()
		status, result, err := a.h.selfExecute(ctx, HandlerPattern, "reconnect", params,
			&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
		if err != nil {
			t.Fatalf("reconnect dispatch: %v", err)
		}
		code := ""
		if status >= 400 {
			var ed types.ErrorData
			if ecf.Decode(result, &ed) == nil {
				code = ed.Code
			}
		}
		return status, code
	}

	if status, code := reconnect(true); status != 503 || code != handler.CodeNoOpenConnection {
		t.Fatalf("a marked reconnect with no session answered %d %q, want 503 no_open_connection", status, code)
	}
	time.Sleep(500 * time.Millisecond)
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes after a marked reconnect, want still 1", n)
	}
	if status, code := reconnect(false); status != 200 {
		t.Fatalf("control, unmarked reconnect: %d %q, want 200", status, code)
	}
	if n := atB.n.Load(); n != 2 {
		t.Fatalf("control: B counted %d handshakes, want 2 (the count would have seen a dial)", n)
	}
}
