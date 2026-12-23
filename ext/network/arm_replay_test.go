package network

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestARMReplay2_AnOnDisconnectContinuationAnotherWriterEndedAndBoundBackRedialsNothing
// is ARM-REPLAY-2 at NETWORK's maintain-peer graph (binding-admission §22.2,
// §25.1, §26). Its trigger is a disconnect, which no wire operation of the
// caller's reaches, so it is driven here on a real peer, whose commit observer
// is wired as cmd/entity-peer wires it. The on-disconnect continuation
// maintain-peer installed is replaced by another writer's put, or removed, and
// its old bytes are bound back; the remote then dies, and nothing redials.
// Control: the graph left in place redials.
//
// Mutation, executed 2026-12-13: RetentionEndObserver unwired in core/peer →
// both arms redial, red.
func TestARMReplay2_AnOnDisconnectContinuationAnotherWriterEndedAndBoundBackRedialsNothing(t *testing.T) {
	for _, arm := range []string{"control", "put", "remove"} {
		t.Run(arm, func(t *testing.T) {
			kpA, _ := crypto.Generate()
			kpB, _ := crypto.Generate()
			addr := freeTCPAddr(t)
			a := startLifecyclePeer(t, kpA, "127.0.0.1:0", shortKeepalive())
			b := startLifecyclePeer(t, kpB, addr, nil)
			bID := b.p.PeerID()

			minMs, maxMs := uint64(100), uint64(400)
			if status, _ := execNetworkOp(t, a, "maintain-peer", mustEntity(t, types.MaintainRequestData{
				PeerID: string(bID), Address: addr,
				Backoff: &types.BackoffConfigData{MinMs: &minMs, MaxMs: &maxMs},
			})); status != 200 {
				t.Fatalf("maintain-peer returned %d", status)
			}
			waitFor(t, 3*time.Second, "connected baseline", func() bool {
				s, ok := statusOf(t, a, bID)
				return ok && s == types.PeerStatusConnected
			})

			li := a.p.LocationIndex()
			path := onDisconnectPath(bID)
			old, ok := li.Get(path)
			if !ok {
				t.Fatalf("rig: no on-disconnect continuation at %s", path)
			}
			switch arm {
			case "put":
				other, err := entity.NewEntity("test/arm-replay-2", cbor.RawMessage{0x61, 'x'})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := a.p.Store().Put(other); err != nil {
					t.Fatal(err)
				}
				li.Set(path, other.ContentHash)
			case "remove":
				li.Remove(path)
			}
			if arm != "control" {
				li.Set(path, old)
			}

			b.stop()
			waitFor(t, 10*time.Second, "demotion after kill", func() bool {
				s, ok := statusOf(t, a, bID)
				return ok && s != types.PeerStatusConnected
			})
			if arm == "control" {
				waitFor(t, 10*time.Second, "control: the graph left in place redials", func() bool {
					return a.rec.count("reconnect") >= 1
				})
				return
			}
			time.Sleep(2 * time.Second)
			if n := a.rec.count("reconnect"); n > 0 {
				t.Fatalf("an on-disconnect continuation another writer's %s ended, bound back, redialed %d time(s)", arm, n)
			}
		})
	}
}
