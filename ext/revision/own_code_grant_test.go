package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
)

// grantWithout is REVISION's declared grant with entry 3's resources
// replaced by keep.
func grantWithout(keep ...string) []types.GrantEntry {
	scope := (&Handler{}).Manifest().InternalScope
	out := make([]types.GrantEntry, len(scope))
	copy(out, scope)
	out[2].Resources = types.CapabilityScope{Include: keep}
	return out
}

func (f *autoVersionFixture) installGrant(t *testing.T, scope []types.GrantEntry) {
	t.Helper()
	if _, err := peer.InstallHandlerGrant(f.kp, f.identity, f.cs, f.li, handlerPattern, scope); err != nil {
		t.Fatal(err)
	}
}

// TestAutoVersionWritesUnderRevisionsGrant — row 64 arm (d) at auto-version
// (core -C Am. 8 §14): the emit runs on any principal's write under the
// prefix, and the config hook on any write of a config, so both are
// REVISION's own code and write under its grant. A grant without
// system/revision/* moves no head; one without system/tree/tracking-config/*
// writes no tracking-config. Before this both went to the peer's index,
// judged by nothing. Control: the declared grant does both.
func TestAutoVersionWritesUnderRevisionsGrant(t *testing.T) {
	t.Run("emit", func(t *testing.T) {
		f := newAutoVersionFixture(t)
		drain(t, f)
		f.enableAutoVersion(t, "data/", nil)
		f.installGrant(t, grantWithout("system/tree/tracking-config/*"))
		f.putEntity(t, "data/a", "app/doc", map[string]string{"v": "a"})
		if h, ok := f.head("data/"); ok {
			t.Fatalf("a grant without system/revision/* moved head to %s", h)
		}
		f.installGrant(t, (&Handler{}).Manifest().InternalScope)
		f.putEntity(t, "data/b", "app/doc", map[string]string{"v": "b"})
		if _, ok := f.head("data/"); !ok {
			t.Fatal("control: the declared grant moved no head")
		}
	})
	t.Run("tracking-config", func(t *testing.T) {
		f := newAutoVersionFixture(t)
		drain(t, f)
		tc := "system/tree/tracking-config/" + f.prefixHash("data/")
		f.installGrant(t, grantWithout("system/revision/*"))
		f.enableAutoVersion(t, "data/", nil)
		if _, ok := f.li.Get(tc); ok {
			t.Fatal("a grant without system/tree/tracking-config/* wrote the tracking-config")
		}
		f.installGrant(t, (&Handler{}).Manifest().InternalScope)
		f.enableAutoVersion(t, "other/", nil)
		if _, ok := f.li.Get("system/tree/tracking-config/" + f.prefixHash("other/")); !ok {
			t.Fatal("control: the declared grant wrote no tracking-config")
		}
	})
}
