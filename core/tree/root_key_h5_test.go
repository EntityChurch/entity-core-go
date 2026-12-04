package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TREE-ROOT-KEY-ABSOLUTE (REVISION 3.17 DRAFT 3 H-5 rule 3, cut B B-4): a
// tracked root is keyed by its absolute prefix. project/ is
// system/tree/root/{self}/project, and a peer-relative {X}/data/ and an
// absolute /{X}/data/ are two roots. Before H-5 both of the latter were
// system/tree/root/{X}/data.
func TestRootStoragePath_IsKeyedByTheAbsolutePrefix(t *testing.T) {
	self, x := "SelfPeer", "OtherPeer"
	for _, tc := range []struct{ prefix, want string }{
		{"/", "system/tree/root"},
		{"project/", "system/tree/root/SelfPeer/project"},
		{"/SelfPeer/project/", "system/tree/root/SelfPeer/project"},
		{"/OtherPeer/data/", "system/tree/root/OtherPeer/data"},
		{"OtherPeer/data/", "system/tree/root/SelfPeer/OtherPeer/data"},
	} {
		if got := RootStoragePath(tc.prefix, self); got != tc.want {
			t.Errorf("RootStoragePath(%q) = %q, want %q", tc.prefix, got, tc.want)
		}
	}
	if RootStoragePath(x+"/data/", self) == RootStoragePath("/"+x+"/data/", self) {
		t.Fatal("a peer-relative and an absolute prefix share one tracked root")
	}
}

// H-5 rule 5: the self-guard covers system/tree/root itself — the "/" root —
// not only the paths under it.
func TestRootTracker_SelfGuardCoversTheUniversalRoot(t *testing.T) {
	for path, want := range map[string]bool{
		"system/tree/root":                 true,
		"/p/system/tree/root":              true,
		"/p/system/tree/root/x":            true,
		"/p/system/tree/rootish":           false,
		"/p/system/tree/tracking-config/x": false,
	} {
		if got := (&RootTracker{}).isSelfPath(path); got != want {
			t.Errorf("isSelfPath(%q) = %v, want %v", path, got, want)
		}
	}
}

// TREE-PREFIX-SLASH at tree:put: a tracking config whose prefix does not end
// with "/" is refused where it is configured, 400 invalid_params, and binds
// nothing. "/" and a slash-terminated path are admitted.
func TestTreePut_RefusesATrackingConfigWithoutATrailingSlash(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		want   uint
	}{{"project", 400}, {"", 400}, {"project/", 200}, {"/", 200}} {
		h, _, li, pid := setup(t)
		cfg, _ := types.TrackingConfigData{Prefix: tc.prefix, Enabled: true}.ToEntity()
		path := trackingConfigPrefix + "t"
		resp := putEntityAt(t, h, li, pid, path, cfg)
		if resp.Status != tc.want {
			t.Fatalf("tracking-config prefix %q: status %d, want %d", tc.prefix, resp.Status, tc.want)
		}
		if _, bound := li.Get(path); bound != (tc.want == 200) {
			t.Fatalf("tracking-config prefix %q: bound = %v after status %d", tc.prefix, bound, resp.Status)
		}
	}
}

func putEntityAt(t *testing.T, h *Handler, li store.LocationIndex, pid crypto.PeerID, path string, e entity.Entity) *handler.Response {
	t.Helper()
	raw, err := ecf.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	reqEnt, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
		&types.ResourceTarget{Targets: []string{path}}))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}
