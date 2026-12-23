package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/capability"
	"go.entitychurch.org/entity-core-go/ext/compute"
)

// computePeer is an in-process open-access peer with the compute extension
// wired as entity-peer wires it, the capability extension armed (CX-16 mints
// a narrower root), and a session client on it.
func computePeer(t *testing.T) (*PeerClient, context.Context) {
	t.Helper()
	sessionDefaultsForTest(t)
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	engine := compute.NewEngine(cs, li, nil)
	h := compute.NewHandler(engine)
	capH := capability.NewHandler()
	p := startOrderPeer(t, peer.WithSession(true), peer.WithStore(cs), peer.WithLocationIndex(li),
		peer.WithNamedSyncHook("compute/reactive", engine.OnTreeChange), peer.WithHandler("system/compute", h),
		peer.WithHandler("system/capability", capH))
	capH.SetupAuthority(p.Keypair(), p.Identity())
	engine.SetLocalPeerID(string(p.PeerID()))
	engine.SetLocationIndex(p.LocationIndex())
	p.Dispatcher().EvaluateExpression = h.EvaluateAtPath
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	client, err := NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}
	return client, ctx
}

// TestCompute341RowsAgainstThisTree drives CX-10, CX-11 and CX-12…CX-16
// against a peer built from this tree; every one must PASS.
func TestCompute341RowsAgainstThisTree(t *testing.T) {
	client, ctx := computePeer(t)
	r := NewCheckRunner(catCompute)
	r.Declare("handler_present", "fixture")
	r.Run("handler_present", func() CheckOutcome { return PassCheck("fixture") })
	computeCreatedByFrameRows(ctx, r, client, string(client.RemotePeerID()), "system/validate/compute-test")
	computeRoadAndMemoRows(ctx, r, client, string(client.RemotePeerID()), "system/validate/compute-test")
	n := 0
	for _, c := range r.Results() {
		if c.Name == "handler_present" {
			continue
		}
		n++
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
	if n != 7 {
		t.Fatalf("%d rows ran, want 7", n)
	}
}
