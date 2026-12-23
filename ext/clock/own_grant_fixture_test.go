package clock

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// clockGrant installs CLOCK's declared grant on a fixture store, signed as a
// peer installs it at start, and returns the identity it is verified under:
// CLOCK's advancement and tick write under it (core -C Am. 8 §14), and a
// fixture without it would write nothing.
func clockGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex) hash.Hash {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, NewHandler().Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	return id.ContentHash
}

// TestClockWritesUnderItsGrant — row 64 arm (d) at CLOCK (core -C Am. 8
// §14): advancement runs on every tree write, a sync's included, and the
// tick on a timer, so both are CLOCK's own code and write under its grant.
// Before this CLOCK declared no tree grant at all and both wrote through the
// peer's index, judged by nothing. A grant without the tree entry advances
// nothing and refuses the tick; control: the declared grant does both.
func TestClockWritesUnderItsGrant(t *testing.T) {
	for _, declared := range []bool{false, true} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		kp, _ := crypto.Generate()
		id, _ := kp.IdentityEntity()
		scope := NewHandler().Manifest().InternalScope
		if !declared {
			scope = scope[:1] // the subscribe entry alone
		}
		if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, scope); err != nil {
			t.Fatal(err)
		}
		raw, _ := ecf.Encode(types.ClockConfigData{Mode: "logical"})
		cfg, _ := entity.NewEntity(types.TypeClockConfig, cbor.RawMessage(raw))
		ch, _ := cs.Put(cfg)
		li.Set("system/clock/config", ch)
		h := NewHandler()
		h.SetupAdvancement(cs, li, string(kp.PeerID()), id.ContentHash, nil)
		h.OnTreeChange(store.TreeChangeEvent{Path: "user/data/foo", ChangeType: store.ChangeCreated})
		_, advanced := li.Get("system/clock/logical")
		tickErr := h.emitTick()
		_, ticked := li.Get(TickPath)
		if declared {
			if !advanced || !ticked || tickErr != nil {
				t.Fatalf("control: the declared grant advanced=%v ticked=%v (%v)", advanced, ticked, tickErr)
			}
			continue
		}
		if advanced {
			t.Error("a grant without the tree entry advanced the logical clock")
		}
		if ticked || !errors.Is(tickErr, handler.ErrOwnCodeWriteDenied) {
			t.Errorf("a grant without the tree entry: ticked=%v, err %v, want ErrOwnCodeWriteDenied", ticked, tickErr)
		}
	}
}
