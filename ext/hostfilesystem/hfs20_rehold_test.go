package hostfilesystem

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
)

// HFS-20 (EXTENSION-HOST-FILESYSTEM 0.4, Am. 9 §20): a held root rescanned
// with nothing changed keeps its hold, and a confirm_hold written between
// the rescans releases the unbinds. Control: one held path rebound to
// another entity between the rescans → a new hold, confirm_hold cleared,
// nothing unbound. Mutations: release the unchanged part of a confirmed set
// (go until HFS-20) → b.txt and c.txt unbound in the control, red; mint on
// every enumeration → the first arm's hold moves, red.
func TestHFS20_AReholdKeepsItsHoldUntilAHeldPathIsRebound(t *testing.T) {
	writeConfirm := func(t *testing.T, hctx *handler.HandlerContext, v string) {
		t.Helper()
		if err := updateWatcherState(hctx.Store, hctx.LocationIndex, "test", func(c *WatcherConfigData) { c.ConfirmHold = v }); err != nil {
			t.Fatal(err)
		}
	}
	held := func(t *testing.T, dir string, w *watcher, files ...string) {
		t.Helper()
		for _, rel := range files {
			if err := os.Remove(filepath.Join(dir, rel)); err != nil {
				t.Fatal(err)
			}
		}
		w.rescan()
	}

	t.Run("nothing changed", func(t *testing.T) {
		_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt")
		held(t, dir, w, "a.txt", "b.txt")
		first := stateOf(hctx).Hold
		if first == "" {
			t.Fatal("setup: no hold")
		}
		w.rescan()
		if s := stateOf(hctx); s.Hold != first {
			t.Fatalf("HFS-20: a rescan with nothing changed moved the hold to %q, want %q kept", s.Hold, first)
		}
		writeConfirm(t, hctx, first)
		w.rescan()
		if boundAt(hctx, "a.txt") || boundAt(hctx, "b.txt") {
			t.Error("HFS-20: the confirm_hold written between the rescans did not release the unbinds")
		}
		if s := stateOf(hctx); s.Status != "active" || s.Hold != "" || s.ConfirmHold != "" {
			t.Errorf("HFS-20: after the release: %+v, want active with hold and confirm_hold cleared", s)
		}
	})

	t.Run("control: a held path rebound", func(t *testing.T) {
		// Three files: a rebound path is no longer evidence of a deletion
		// (HFS-14's delivery not yet on disk), so the set the rescan holds
		// is the other two, still above the default fraction.
		_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt", "c.txt")
		held(t, dir, w, "a.txt", "b.txt", "c.txt")
		first := stateOf(hctx).Hold
		writeConfirm(t, hctx, first)
		other, err := entity.NewEntity("test/other", cbor.RawMessage{0xa1, 0x61, 0x78, 0x01})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hctx.Store.Put(other); err != nil {
			t.Fatal(err)
		}
		if err := hctx.LocationIndex.Set(RootPrefix("test")+"a.txt", other.ContentHash); err != nil {
			t.Fatal(err)
		}
		w.rescan()
		s := stateOf(hctx)
		if s.Status != "held" || s.Hold == "" || s.Hold == first || s.ConfirmHold != "" {
			t.Fatalf("HFS-20 control: after a held path was rebound: %+v, want held under a new hold, confirm_hold cleared", s)
		}
		w.checkConfirm()
		for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
			if !boundAt(hctx, rel) {
				t.Errorf("HFS-20 control: %s was unbound under a hold the owner was never shown", rel)
			}
		}
	})
}
