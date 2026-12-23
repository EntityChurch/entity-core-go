package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPeerConfigPlantedByPutConfersNothing is IDENTITY-CONFIG-PLANT-1
// (binding-admits Am. 9 §22.3, in process: the planting road is a tree put of
// system/identity/peer-config, which this fixture makes directly). Only a
// peer_config `configure` wrote arms anything, and no field's absence arms it
// (§20.1, §22.2):
//
//   - a record bound by put with no minted_under, a quorum and
//     controller_grants of the writer's choosing: a controller that then
//     arrives is minted no cap, and the record is no agent anchor;
//   - a record bound by put over a configured one, keeping the caller's
//     minted_under (authority the peer really retained for that caller) and
//     widening controller_grants: likewise nothing;
//   - control: the same configuration through configure, as the peer's own
//     act and at a caller's request → the arrival mints, and the anchor reads.
//
// Mutation: loadPeerConfig without its proof check → the planted record's
// arrival mints a cap carrying the planter's grants.
func TestPeerConfigPlantedByPutConfersNothing(t *testing.T) {
	wide := []types.GrantEntry{grantOn("system/*")}
	plant := func(f *recordFixture, pc types.IdentityPeerConfigData) {
		t.Helper()
		ent, err := pc.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		if err := f.li.Set(identityPeerConfigPath, ent.ContentHash); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no minted_under", func(t *testing.T) {
		f := newRecordFixture(t)
		plant(f, types.IdentityPeerConfigData{TrustsQuorum: f.qID, ControllerGrants: wide})
		if _, ok := agentAnchor(f.cs, f.li, f.h.selfPeer()); ok {
			t.Error("a peer_config planted by put is an agent anchor")
		}
		if _, minted := f.controllerCap(f.controllerArrives(entity.Entity{})); minted {
			t.Error("a controller arriving under a planted peer_config was minted a cap")
		}
	})

	t.Run("over a configured record, keeping its minted_under", func(t *testing.T) {
		f := newRecordFixture(t)
		cc := f.callerCap(nil)
		f.configureUnder(cc)
		pc := f.peerConfig()
		pc.ControllerGrants = wide
		plant(f, pc)
		if _, minted := f.controllerCap(f.controllerArrives(cc)); minted {
			t.Error("a controller arriving under a planted peer_config naming the caller's retained link was minted a cap")
		}
	})

	t.Run("control: the peer's own configure", func(t *testing.T) {
		g := newRecordFixture(t)
		w := &startupWriter{cs: g.cs, li: g.li, self: g.h.selfPeer()}
		if _, err := runConfigure(context.Background(), g.cs, g.li, g.h.selfPeer(), w, g.att, g.q, g.kp, g.local,
			types.IdentityConfigureRequestData{TrustsQuorum: g.qID, ControllerGrants: wide}, nil); err != nil {
			t.Fatal(err)
		}
		if _, ok := agentAnchor(g.cs, g.li, g.h.selfPeer()); !ok {
			t.Error("control: the peer's own configure left no agent anchor")
		}
		if _, minted := g.controllerCap(g.controllerArrives(entity.Entity{})); !minted {
			t.Error("control: a controller arriving under the peer's own configure was minted no cap")
		}
	})

	t.Run("control: configure at a caller's request", func(t *testing.T) {
		g := newRecordFixture(t)
		cc := g.callerCap(nil)
		g.configureUnder(cc)
		if _, minted := g.controllerCap(g.controllerArrives(cc)); !minted {
			t.Error("control: a controller arriving under a caller's configure was minted no cap")
		}
	})
}

// TestARMReplay2_APeerConfigAnotherWriterEndedAndBoundBackMintsNothing is
// ARM-REPLAY-2 at IDENTITY's peer_config (binding-admission §22.2, §25.1,
// §26), in process: the fixture's tree carries the commit observer as the
// peer's does. A peer_config configure wrote at a caller's request is replaced
// by another writer's put, or removed, and its old bytes are bound back; a
// controller then arrives and is minted nothing. Control: the record left in
// place mints.
//
// Mutation, executed 2026-12-13: the fixture without RetentionEndObserver →
// both arms mint, red.
func TestARMReplay2_APeerConfigAnotherWriterEndedAndBoundBackMintsNothing(t *testing.T) {
	for _, arm := range []string{"control", "put", "remove"} {
		t.Run(arm, func(t *testing.T) {
			f := newRecordFixture(t)
			cc := f.callerCap(nil)
			f.configureUnder(cc)
			old, ok := f.li.Get(identityPeerConfigPath)
			if !ok {
				t.Fatal("rig: configure bound no peer_config")
			}
			switch arm {
			case "put":
				other, err := types.IdentityPeerConfigData{TrustsQuorum: f.qID}.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.cs.Put(other); err != nil {
					t.Fatal(err)
				}
				if err := f.li.Set(identityPeerConfigPath, other.ContentHash); err != nil {
					t.Fatal(err)
				}
			case "remove":
				if _, _, err := f.li.Remove(identityPeerConfigPath); err != nil {
					t.Fatal(err)
				}
			}
			if arm != "control" {
				if err := f.li.Set(identityPeerConfigPath, old); err != nil {
					t.Fatal(err)
				}
			}
			_, minted := f.controllerCap(f.controllerArrives(cc))
			if arm == "control" {
				if !minted {
					t.Fatal("control: a controller arriving under the record configure wrote was minted no cap")
				}
				return
			}
			if minted {
				t.Fatalf("a peer_config another writer's %s ended, bound back, minted a controller cap on arrival", arm)
			}
		})
	}
}
