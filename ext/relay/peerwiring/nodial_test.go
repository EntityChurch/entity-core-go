package peerwiring

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

// TestDialOnly_ARegistryLookupForADialOnlyForwardDialsNothing: the §3.5
// registry lookup the relay handler makes is behind an interface with no ctx,
// and the remote resolver built its own. Go's dial-only option (core/handler's
// package doc) now rides ResolveContext, through the chain, so a lookup made
// for a dial-only forward reads a registry only over an open session. Control:
// the same lookup unmarked dials the registry.
// Mutation: ResolveContext ignores ctx (base stays context.Background()) → the
// marked lookup dials, red; Chain.ResolveContext calls Resolve → red.
func TestDialOnly_ARegistryLookupForADialOnlyForwardDialsNothing(t *testing.T) {
	var dials atomic.Int64
	registry := startSessionPeer(t, mustGenerate(t), peer.WithWireHook("count", func(ev peer.WireEvent) {
		if ev.Direction != peer.WireInbound || ev.RootType != types.TypeExecute {
			return
		}
		var env entity.Envelope
		if ecf.Decode(ev.FrameBytes, &env) != nil {
			return
		}
		if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "authenticate" {
			dials.Add(1)
		}
	}))
	relayPeer := startSessionPeer(t, mustGenerate(t), peer.WithRemotePeer(registry.PeerID(), registry.Addr().String()))
	dest := string(mustGenerate(t).PeerID())
	var r relay.InboxRelayResolver = Chain(NewRemoteTreeInboxRelayResolver(relayPeer, string(registry.PeerID())))

	if _, ok := relay.ResolveInboxRelay(handler.ContextOpenConnectionOnly(context.Background()), r, dest); ok {
		t.Fatal("harness: the registry holds a declaration for a fresh peer")
	}
	time.Sleep(100 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("the registry counted %d handshakes from a dial-only lookup, want 0", n)
	}
	relay.ResolveInboxRelay(context.Background(), r, dest)
	if n := dials.Load(); n != 1 {
		t.Fatalf("control: the registry counted %d handshakes from an unmarked lookup, want 1", n)
	}
}
