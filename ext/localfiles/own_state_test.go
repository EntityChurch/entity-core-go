package localfiles

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ownStateRig is a root that contains the peer's own state: state/key.pem
// (key material) and state/store/ (a store), beside an ordinary sibling, a
// link to the key and a link to the state directory.
func ownStateRig(t *testing.T) (*Handler, *handler.HandlerContext, string) {
	t.Helper()
	h, hctx, root := newTestHandler(t)
	state := filepath.Join(root, "state")
	for _, d := range []string{state, filepath.Join(state, "store")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, body := range map[string]string{
		filepath.Join(state, "key.pem"):          "KEY",
		filepath.Join(state, "store", "peer.db"): "DB",
		filepath.Join(root, "sibling.txt"):       "sibling",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(state, "key.pem"), filepath.Join(root, "keylink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(state, filepath.Join(root, "statelink")); err != nil {
		t.Fatal(err)
	}
	if err := h.SetOwnState(state); err != nil {
		t.Fatal(err)
	}
	return h, hctx, root
}

func lfDo(t *testing.T, h *Handler, hctx *handler.HandlerContext, op, path string) *handler.Response {
	t.Helper()
	req := &handler.Request{Operation: op, Context: withResource(hctx, path)}
	if op == "write" {
		req.Params = makeWriteParams([]byte("planted"), true)
	}
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatalf("%s %s: %v", op, path, err)
	}
	return resp
}

func lfCode(resp *handler.Response) string {
	e, _ := types.ErrorDataFromEntity(resp.Result)
	return e.Code
}

// TestLFOwnState is LF-OWN-STATE (local/files v1.6 draft §11c, L-10): a root
// configured to contain the peer's own state reaches none of it. A read of
// its key file and a write into its store are 403 path_traversal_rejected,
// as is a link in the root to the key, and a path through a link to the
// state directory. A list of the state's parent omits the state and both
// links, and counts none of them. Control: a sibling of the state reads.
//
// Red before: every arm read, wrote or listed the state.
func TestLFOwnState(t *testing.T) {
	h, hctx, root := ownStateRig(t)

	if resp := lfDo(t, h, hctx, "read", "local/files/test/sibling.txt"); resp.Status != 200 {
		t.Fatalf("control: a sibling of the state answered %d %s, want 200", resp.Status, lfCode(resp))
	}
	for _, c := range []struct{ op, path, what string }{
		{"read", "local/files/test/state/key.pem", "a read of the key file"},
		{"write", "local/files/test/state/store/planted", "a write into the store"},
		{"read", "local/files/test/keylink", "a read of a link to the key file"},
		{"read", "local/files/test/statelink/key.pem", "a read through a link to the state directory"},
		{"delete", "local/files/test/state/key.pem", "a delete of the key file"},
		{"list", "local/files/test/state/", "a list of the state directory"},
	} {
		resp := lfDo(t, h, hctx, c.op, c.path)
		if resp.Status != 403 || lfCode(resp) != "path_traversal_rejected" {
			t.Errorf("%s answered %d %s, want 403 path_traversal_rejected", c.what, resp.Status, lfCode(resp))
			continue
		}
		// The words are §8.3's for any path the root does not reach (a link
		// is refused as any link is): nothing in them says where the state is.
		e, _ := types.ErrorDataFromEntity(resp.Result)
		if !strings.HasPrefix(e.Message, "path traversal rejected: ") {
			t.Errorf("%s was refused as %q, not in §8.3's words", c.what, e.Message)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "state", "store", "planted")); err == nil {
		t.Error("the refused write landed")
	}

	resp := lfDo(t, h, hctx, "list", "local/files/test/")
	if resp.Status != 200 {
		t.Fatalf("list of the state's parent answered %d %s", resp.Status, lfCode(resp))
	}
	dir, err := DirectoryDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range dir.Children {
		names[e.Name] = true
	}
	for _, hidden := range []string{"state", "keylink", "statelink"} {
		if names[hidden] {
			t.Errorf("the list of the state's parent shows %q", hidden)
		}
	}
	if !names["sibling.txt"] {
		t.Error("control: the list of the state's parent omits the sibling")
	}
	// go's list answer carries no total, so there is no count to check.
}

// TestLFOwnState_ARootNamedThroughALink: the state is declared by its real
// path and the root is named through a link, both where a parent of the root
// is the link (on Fedora's atomic desktops /home is one, to /var/home) and
// where the root itself is. The state is refused and unlisted all the same,
// and the root lists. Red before for "the root itself": its own top was
// refused as a traversal, a defect older than L-10.
func TestLFOwnState_ARootNamedThroughALink(t *testing.T) {
	for _, shape := range []string{"a parent", "the root itself"} {
		t.Run(shape, func(t *testing.T) {
			base := t.TempDir()
			real := filepath.Join(base, "real", "u")
			state := filepath.Join(real, "state")
			if err := os.MkdirAll(state, 0o755); err != nil {
				t.Fatal(err)
			}
			for p, body := range map[string]string{filepath.Join(state, "key.pem"): "KEY", filepath.Join(real, "sibling.txt"): "s"} {
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var fsRoot string
			if shape == "a parent" {
				if err := os.Symlink(filepath.Join(base, "real"), filepath.Join(base, "alias")); err != nil {
					t.Fatal(err)
				}
				fsRoot = filepath.Join(base, "alias", "u")
			} else {
				if err := os.Symlink(real, filepath.Join(base, "alias")); err != nil {
					t.Fatal(err)
				}
				fsRoot = filepath.Join(base, "alias")
			}
			cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
			h := NewHandler(nil)
			if err := h.SetOwnState(state); err != nil {
				t.Fatal(err)
			}
			if err := h.AddRoot("test", RootConfigData{Prefix: "local/files/test/", FilesystemRoot: fsRoot}, cs, li); err != nil {
				t.Fatal(err)
			}
			filesOwnGrant(t, h, cs, li)
			hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "local/files"}
			if resp := lfDo(t, h, hctx, "read", "local/files/test/state/key.pem"); resp.Status != 403 {
				t.Errorf("a read of the key through a root named by a link answered %d, want 403", resp.Status)
			}
			if resp := lfDo(t, h, hctx, "read", "local/files/test/sibling.txt"); resp.Status != 200 {
				t.Errorf("control: the sibling answered %d %s, want 200", resp.Status, lfCode(resp))
			}
			resp := lfDo(t, h, hctx, "list", "local/files/test/")
			if resp.Status != 200 {
				t.Fatalf("the root's list answered %d %s, want 200", resp.Status, lfCode(resp))
			}
			dir, err := DirectoryDataFromEntity(resp.Result)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range dir.Children {
				if e.Name == "state" {
					t.Error("the list of a root named by a link shows the state")
				}
			}
		})
	}
}

// TestLFOwnState_AWatchNeverReportsIt: the mount's initial scan and a change
// under the state while watched bind nothing under it in the tree. Control:
// the sibling is bound.
func TestLFOwnState_AWatchNeverReportsIt(t *testing.T) {
	h, hctx, root := ownStateRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.StartWatching(ctx, "test", hctx.Store, hctx.LocationIndex, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := os.WriteFile(filepath.Join(root, "state", "key.pem"), []byte("ROTATED"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := hctx.LocationIndex.Get("local/files/test/sibling.txt"); ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := hctx.LocationIndex.Get("local/files/test/sibling.txt"); !ok {
		t.Fatal("control: the mount did not bind the sibling")
	}
	time.Sleep(500 * time.Millisecond) // past the debounce of the change above
	for _, e := range hctx.LocationIndex.List("local/files/test/") {
		if strings.Contains(e.Path, "/state") || strings.Contains(e.Path, "keylink") || strings.Contains(e.Path, "statelink") {
			t.Errorf("the watch bound %s", e.Path)
		}
	}
}

// TestOwnStateUndeclaredConfiguresNoRoot: a peer that has not declared where
// its state lives configures no root, by either road (L-10, last bullet).
func TestOwnStateUndeclaredConfiguresNoRoot(t *testing.T) {
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	h := NewHandler(nil)
	if err := h.AddRoot("test", RootConfigData{Prefix: "local/files/test/", FilesystemRoot: t.TempDir()}, cs, li); !errors.Is(err, ErrOwnStateUnknown) {
		t.Errorf("AddRoot with the state undeclared: %v, want ErrOwnStateUnknown", err)
	}
	if err := h.addRootInMemory("test", RootConfigData{Prefix: "local/files/test/", FilesystemRoot: t.TempDir()}); !errors.Is(err, ErrOwnStateUnknown) {
		t.Errorf("a root rehydrated with the state undeclared: %v, want ErrOwnStateUnknown", err)
	}
	if err := h.SetOwnState(); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("test", RootConfigData{Prefix: "local/files/test/", FilesystemRoot: t.TempDir()}, cs, li); err != nil {
		t.Errorf("control: with the state declared, AddRoot: %v", err)
	}
}
