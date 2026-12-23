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
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// NET-OPEN-ONLY-7 (EXTENSION-NETWORK 1.25 §10.4; ENTITY-CORE-PROTOCOL 0.8.4.12
// §6.8, §6.12), in process: the mark is local, and §7a's dispatch-outbound
// grant covers echo only, so no wire request reaches maintain-peer under it.
// §10.4 names an in-process test as a satisfaction mode for every row.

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

// maintainPeer runs maintain-peer for remote at lp through the dispatcher's
// local entry, the way a dispatch starts on this peer, marked or not. The
// caller is the network handler's own grant.
func maintainPeer(t *testing.T, lp *lifecyclePeer, remote *peer.Peer, marked bool) (uint, string) {
	t.Helper()
	capEnt, _, err := lp.h.handlerGrant()
	if err != nil {
		t.Fatal(err)
	}
	params := mustEntity(t, types.MaintainRequestData{
		PeerID:  string(remote.PeerID()),
		Address: remote.Addr().String(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := lp.p.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
		URI:                HandlerPattern,
		Operation:          "maintain-peer",
		Params:             params,
		Resource:           &types.ResourceTarget{Targets: []string{HandlerPattern}},
		CallerCapability:   capEnt,
		Author:             lp.p.PeerID(),
		AuthorHash:         lp.p.Identity().ContentHash,
		OpenConnectionOnly: marked,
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

// TestOpenConnectionOnly_AMarkedMaintainPeerWithNoSessionChangesNothing is
// NET-OPEN-ONLY-7 on the session path every go peer runs. A holds no session
// with B and is given B's address. A marked maintain-peer is refused 503
// no_open_connection and changes nothing: B counts no dial, and A's tree is
// unchanged (no relationship, subscription, continuation, transport profile
// or status). Control: unmarked, A dials B and the relationship is installed.
// Then, with an open session to a third peer C and no relationship, a marked
// maintain-peer is the ordinary one: 200, the graph installed, no new dial.
func TestOpenConnectionOnly_AMarkedMaintainPeerWithNoSessionChangesNothing(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	kpC, _ := crypto.Generate()
	var atB, atC handshakeCounter
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil, peer.WithSession(true))
	b := startLifecyclePeer(t, kpB, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count", atB.hook))
	c := startLifecyclePeer(t, kpC, "127.0.0.1:0", nil, peer.WithSession(true), peer.WithWireHook("count", atC.hook))

	before := bindings(a)
	status, code := maintainPeer(t, a, b.p, true)
	if status != 503 || code != "no_open_connection" {
		t.Fatalf("a marked maintain-peer with no session answered %d %q, want 503 no_open_connection (NETWORK §10.4)", status, code)
	}
	time.Sleep(1500 * time.Millisecond)
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from a marked maintain-peer, want 0", n)
	}
	if a.h.getSession(b.p.PeerID()) != nil || a.h.hasTreeResidentGraph(a.p.LocationIndex(), b.p.PeerID()) {
		t.Fatal("the refused maintain-peer left a relationship for B")
	}
	if changed := changedBindings(before, bindings(a)); len(changed) != 0 {
		t.Fatalf("the refused maintain-peer changed A's tree at %v; it changes nothing (§10.4)", changed)
	}

	// Control: unmarked, A dials B and installs the relationship.
	if status, code := maintainPeer(t, a, b.p, false); status != 200 {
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
	if status, code := maintainPeer(t, a, c.p, true); status != 200 {
		t.Fatalf("a marked maintain-peer over an open session answered %d %q, want the ordinary 200", status, code)
	}
	if n := atC.n.Load(); n != 1 {
		t.Fatalf("a marked maintain-peer over an open session: C counted %d handshakes, want still 1", n)
	}
	if !a.h.hasTreeResidentGraph(a.p.LocationIndex(), c.p.PeerID()) {
		t.Fatal("a marked maintain-peer over an open session installed no graph; it is the ordinary maintain-peer")
	}
}
