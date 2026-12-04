package network

// PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-A-TIME-AND-A-
// RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED, M1–M3, in process. The wire rows
// are N-a, N-b and N-c in cmd/internal/validate.

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// silentListener accepts every connection and never writes, so a dial into
// it ends only at the establishment bound.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String()
}

type maintainAnswer struct {
	status uint
	result types.MaintainResultData
	code   string
	err    error
}

// maintainAtOnce sends n maintain-peer calls for one request, released
// together, and returns every answer.
func maintainAtOnce(lp *lifecyclePeer, n int, req types.MaintainRequestData) []maintainAnswer {
	params, err := req.ToEntity()
	answers := make([]maintainAnswer, n)
	if err != nil {
		for i := range answers {
			answers[i].err = err
		}
		return answers
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			status, raw, err := lp.h.selfExecute(ctx, HandlerPattern, "maintain-peer", params,
				&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
			a := maintainAnswer{status: status, err: err}
			if err == nil && status == 200 {
				a.err = ecf.Decode(raw, &a.result)
			} else if err == nil {
				var ed types.ErrorData
				if derr := ecf.Decode(raw, &ed); derr == nil {
					a.code = ed.Code
				}
			}
			answers[i] = a
		}(i)
	}
	close(start)
	wg.Wait()
	return answers
}

// assertNothingBound fails if any of the §4.1 graph's residents is bound.
func assertNothingBound(t *testing.T, lp *lifecyclePeer, peerID crypto.PeerID) {
	t.Helper()
	for _, path := range []string{backoffPath(peerID), onDisconnectPath(peerID), onReconnectPath(peerID)} {
		if _, ok := lp.p.LocationIndex().Get(path); ok {
			t.Errorf("%s is bound after a failed first establishment", path)
		}
	}
	if lp.h.getSession(peerID) != nil {
		t.Error("a session record survives a failed first establishment")
	}
}

// M2 + M3: calls that waited on a failed first establishment answer 502 and
// leave nothing. They used to answer 200 naming a dropped session, and bind
// the backoff continuation, because the re-entry branch keyed on a record the
// first call created before its dial ended.
func TestMaintainPeerConcurrentFailedFirstCallsAll502(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the establishment bound twice")
	}
	kpA, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	kpGhost, _ := crypto.Generate()
	ghostID := kpGhost.PeerID()
	req := types.MaintainRequestData{PeerID: string(ghostID), Address: silentListener(t)}

	for i, ans := range maintainAtOnce(a, 3, req) {
		if ans.err != nil {
			t.Fatalf("call %d: %v", i, ans.err)
		}
		if ans.status != 502 || ans.code != "connection_failed" {
			t.Errorf("call %d answered %d %q, want 502 connection_failed", i, ans.status, ans.code)
		}
	}
	assertNothingBound(t, a, ghostID)

	// Control: no relationship was left behind, so a later call fails alike.
	ans := maintainAtOnce(a, 1, req)[0]
	if ans.err != nil || ans.status != 502 {
		t.Fatalf("control call answered %d (%v), want 502", ans.status, ans.err)
	}
	assertNothingBound(t, a, ghostID)
}

// M1 + M3: calls that connect together install one graph and one set of
// lifecycle subscriptions, and answer one session.
func TestMaintainPeerConcurrentSuccessInstallsOneGraph(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", nil)
	bAddr := freeTCPAddr(t)
	b := startLifecyclePeer(t, kpB, bAddr, nil)

	answers := maintainAtOnce(a, 3, types.MaintainRequestData{PeerID: string(b.p.PeerID()), Address: bAddr})
	for i, ans := range answers {
		if ans.err != nil || ans.status != 200 {
			t.Fatalf("call %d answered %d (%v), want 200", i, ans.status, ans.err)
		}
		if ans.result.SessionID != answers[0].result.SessionID || ans.result.ChainID != answers[0].result.ChainID {
			t.Errorf("call %d answered session %q chain %q; call 0 answered %q %q",
				i, ans.result.SessionID, ans.result.ChainID, answers[0].result.SessionID, answers[0].result.ChainID)
		}
	}
	if n := a.rec.count("subscribe"); n != 2 {
		t.Errorf("%d lifecycle subscribe dispatches, want 2 (one per kind, once)", n)
	}
}

// M1 + M2: a call on an established relationship whose peer is now
// unreachable answers 200 with the relationship's session, and installs
// nothing new.
func TestMaintainPeerExistingRelationshipUnreachableAnswers200(t *testing.T) {
	kpA, _ := crypto.Generate()
	kpB, _ := crypto.Generate()
	a := startLifecyclePeer(t, kpA, "127.0.0.1:0", shortKeepalive())
	bAddr := freeTCPAddr(t)
	b := startLifecyclePeer(t, kpB, bAddr, nil)
	bID := b.p.PeerID()
	req := types.MaintainRequestData{PeerID: string(bID), Address: bAddr}

	first := maintainAtOnce(a, 1, req)[0]
	if first.err != nil || first.status != 200 {
		t.Fatalf("establishing call answered %d (%v)", first.status, first.err)
	}
	b.stop()
	waitFor(t, 10*time.Second, "demotion after stop", func() bool {
		s, ok := statusOf(t, a, bID)
		return ok && s != types.PeerStatusConnected
	})

	again := maintainAtOnce(a, 1, req)[0]
	if again.err != nil || again.status != 200 {
		t.Fatalf("call on the relationship answered %d (%v), want 200", again.status, again.err)
	}
	if again.result.SessionID != first.result.SessionID {
		t.Errorf("answered session %q, the relationship's is %q", again.result.SessionID, first.result.SessionID)
	}
	if n := a.rec.count("subscribe"); n != 2 {
		t.Errorf("%d lifecycle subscribe dispatches, want 2: the re-entry installed new ones", n)
	}
}
