package peerwiring

import (
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

// TestRemoteResolver_ARegistryLookupGoesOutUnderRelaysGrant: the §3.5 lookup
// at a registry is RELAY's own code, so it leaves the peer through the
// outbound gate under RELAY's grant, presenting the grant the registry
// delivered (arch -11-o G-11o-1). Until 2026-12-11 it called
// peer.RemoteExecute and went out under the session's authority, gated by
// nothing. A peer that runs no RELAY handler holds no RELAY grant: its lookup
// connects and sends no get at all.
// Mutation: drop RELAY's system/tree get entry from its manifest → the first
// lookup is refused at the gate, red. Call peer.RemoteExecute again → the
// control's registry counts gets, red.
func TestRemoteResolver_ARegistryLookupGoesOutUnderRelaysGrant(t *testing.T) {
	var gets atomic.Int64
	regKP, dKP := mustGenerate(t), mustGenerate(t)
	registry := startSessionPeer(t, regKP, peer.WithWireHook("count", func(ev peer.WireEvent) {
		if ev.Direction != peer.WireInbound || ev.RootType != types.TypeExecute {
			return
		}
		var env entity.Envelope
		if ecf.Decode(ev.FrameBytes, &env) != nil {
			return
		}
		if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "get" {
			gets.Add(1)
		}
	}))
	dPeerID := string(dKP.PeerID())
	relayKP := mustGenerate(t)
	decl, err := types.InboxRelayData{Relays: []types.InboxRelayEntry{
		{Relay: string(relayKP.PeerID()), Namespace: dPeerID, Priority: 10},
	}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	dIdentity, err := types.ComputePeerIdentityHash(dKP.PublicKey, dKP.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: decl.ContentHash, Signer: dIdentity, Signature: dKP.Sign(decl.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for path, e := range map[string]entity.Entity{
		"/" + string(registry.PeerID()) + "/" + types.InboxRelayStoragePath(dPeerID): decl,
		"/" + dPeerID + "/" + types.LocalSignaturePath(decl.ContentHash):             sig,
	} {
		if _, err := registry.Store().Put(e); err != nil {
			t.Fatal(err)
		}
		if err := registry.LocationIndex().Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}

	relayPeer := startSessionPeer(t, relayKP,
		peer.WithHandler(relay.HandlerPattern, relay.NewHandler()),
		peer.WithRemotePeer(registry.PeerID(), registry.Addr().String()))
	got, ok := NewRemoteTreeInboxRelayResolver(relayPeer, string(registry.PeerID())).Resolve(dPeerID)
	if !ok {
		t.Fatal("RELAY's lookup at the registry resolved nothing: its grant does not carry it through the outbound gate")
	}
	if len(got.Relays) != 1 || got.Relays[0].Namespace != dPeerID {
		t.Fatalf("resolved %+v, want the declaration the registry holds", got)
	}
	if n := gets.Load(); n != 2 {
		t.Fatalf("harness: the registry counted %d gets from RELAY's lookup, want 2 (declaration, signature)", n)
	}

	gets.Store(0)
	bare := startSessionPeer(t, mustGenerate(t), peer.WithRemotePeer(registry.PeerID(), registry.Addr().String()))
	if _, ok := NewRemoteTreeInboxRelayResolver(bare, string(registry.PeerID())).Resolve(dPeerID); ok {
		t.Fatal("a peer with no RELAY grant resolved a declaration at the registry")
	}
	if n := gets.Load(); n != 0 {
		t.Fatalf("the registry counted %d gets from a peer with no RELAY grant, want 0: the lookup went around the outbound gate", n)
	}
}
