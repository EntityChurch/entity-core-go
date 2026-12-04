package validate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	"go.entitychurch.org/entity-core-go/ext/subscription"
)

// The local second hop of the chain / prefix / file sync rows
// (chain_setup_cont2, psync_setup, filesync_setup, bisync_setup and their
// origination twins) is a continuation its host peer dispatches under its
// stored dispatch_capability. EXTENSION-CONTINUATION §4.2 (iii): that
// capability's grantee is the host peer, the author of the dispatched EXECUTE.
// The rows bound one by tree:put naming the validator's own connection
// capability, whose grantee is the validator. These tests run the sub-suites
// with no rexec row before them, against two in-process peers and a validator
// identity distinct from both, and require (1) every row to pass and (2) every
// local continuation the rows leave on the host to name the host as grantee
// and to verify from what the host holds (the advance's own verification).

// startOrderPeer is an in-process listening peer wired with the subscription /
// inbox / continuation stack entity-peer uses, under open access.
func startOrderPeer(t *testing.T, extra ...peer.Option) *peer.Peer {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	engine := subscription.NewEngine(cs, li, nil)
	engineCtx, cancelEngine := context.WithCancel(context.Background())
	opts := append([]peer.Option{
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler("system/subscription", subscription.NewHandler(engine)),
		peer.WithNamedSyncHook("subscription/notification", engine.OnTreeChange),
		peer.WithCloseFunc(cancelEngine),
	}, extra...)
	p, err := peer.New(opts...)
	if err != nil {
		t.Fatalf("peer.New: %v", err)
	}
	engine.SetLocationIndex(p.LocationIndex())
	engine.Deliver = subscription.MakeDeliveryFunc(
		p.Keypair(), p.Identity(), p.Store(), p.LocationIndex(), p.Dispatcher(),
	)
	engine.Load(p.PeerID())
	engine.StartDelivery(engineCtx)

	listenCtx, cancelListen := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(listenCtx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready in 5s")
	}
	t.Cleanup(func() { cancelListen(); _ = p.Close() })
	return p
}

// connectOrderClients connects one validator principal to both peers, as
// origination's reference_connect does: a fresh keypair (distinct from either
// peer's) shared by the client on A and the client on B.
func connectOrderClients(t *testing.T, pa, pb *peer.Peer) (*PeerClient, *PeerClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := NewPeerClient(pa.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPeerClientWithKeypair(pb.Addr().String(), a.Keypair())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*PeerClient{a, b} {
		if err := c.Connect(ctx); err != nil {
			t.Fatalf("connect: %v", err)
		}
		c.PerformHandshake(ctx)
		if !c.Connected() {
			t.Fatal("handshake failed")
		}
		c := c
		t.Cleanup(func() { _ = c.Close() })
	}
	if a.IdentityEntity().ContentHash == pa.Identity().ContentHash ||
		a.IdentityEntity().ContentHash == pb.Identity().ContentHash {
		t.Fatal("fixture: the validator identity must be distinct from both peers")
	}
	return a, b
}

// assertLocalContinuationsHostGranted checks every continuation bound under
// p's system/inbox/ whose target is p's own handler: its dispatch_capability
// is granted to p (§4.2 (iii)) and verifies, as the advance verifies it, from
// the chain bundle p holds. It returns how many it checked.
func assertLocalContinuationsHostGranted(t *testing.T, name string, p *peer.Peer) int {
	t.Helper()
	n := 0
	for _, e := range p.LocationIndex().List("/" + string(p.PeerID()) + "/system/inbox/") {
		ent, ok := p.Store().Get(e.Hash)
		if !ok || ent.Type != types.TypeContinuation {
			continue
		}
		cont, err := types.ContinuationDataFromEntity(ent)
		if err != nil {
			t.Fatalf("%s %s: decode continuation: %v", name, e.Path, err)
		}
		if target := peerFromTargetURI(cont.Target); target != "" && target != string(p.PeerID()) {
			continue // a cross-peer hop: its target peer verifies it
		}
		n++
		capEnt, ok := p.Store().Get(cont.DispatchCapability)
		if !ok {
			t.Errorf("%s %s: dispatch_capability %s not held", name, e.Path, cont.DispatchCapability)
			continue
		}
		capData, err := types.CapabilityTokenDataFromEntity(capEnt)
		if err != nil {
			t.Errorf("%s %s: decode dispatch_capability: %v", name, e.Path, err)
			continue
		}
		if capData.Grantee != p.Identity().ContentHash {
			t.Errorf("%s %s: dispatch_capability grantee %s is not the host peer %s (EXTENSION-CONTINUATION §4.2 (iii))",
				name, e.Path, capData.Grantee, p.Identity().ContentHash)
		}
		bundle, err := capability.CollectChainBundle(capEnt, p.Store(), p.LocationIndex())
		if err != nil {
			t.Errorf("%s %s: collect chain: %v", name, e.Path, err)
			continue
		}
		included := make(map[hash.Hash]entity.Entity, len(bundle)+1)
		for h, b := range bundle {
			included[h] = b
		}
		included[capEnt.ContentHash] = capEnt
		if err := capability.VerifyChainStructure(capEnt, included, p.PeerID()); err != nil {
			t.Errorf("%s %s: dispatch_capability does not verify from what the host holds: %v", name, e.Path, err)
		}
	}
	return n
}

func TestLocalContinuationFixturesAreHostGrantedAndPassAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up two networked peers")
	}
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, a, b *PeerClient, suffix string) []CheckResult
	}{
		{"chain_sync", checkContinuationChainSync},
		{"prefix_sync", checkPrefixSync},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pa, pb := startOrderPeer(t), startOrderPeer(t)
			a, b := connectOrderClients(t, pa, pb)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			checks := tc.run(ctx, a, b, fmt.Sprintf("order-%d", time.Now().UnixNano()))
			if len(checks) == 0 {
				t.Fatal("the sub-suite produced no checks")
			}
			var bad []string
			for _, c := range checks {
				t.Logf("%-5v %s: %s", c.Severity, c.Name, c.Message)
				if c.Severity != Pass {
					bad = append(bad, c.Name+": "+c.Message)
				}
			}
			if len(bad) > 0 {
				t.Errorf("run without rexec_setup first, %d row(s) did not pass:\n  %s",
					len(bad), strings.Join(bad, "\n  "))
			}
			if n := assertLocalContinuationsHostGranted(t, "A", pa); n == 0 {
				t.Error("fixture: the sub-suite left no local continuation on A to check")
			}
		})
	}
}
