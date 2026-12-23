package hostfilesystem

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
	if err := h.SetExclusions(state); err != nil {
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

// TestLFOwnState is HFS-7 (§8.4 as Am. 3 14.2 has it): with the peer's own
// state on the operator's exclusion list, a root configured to contain it
// reaches none of it. A read of
// its key file and a write into its store are 403 path_traversal_rejected,
// as is a link in the root to the key, and a path through a link to the
// state directory. A list of the state's parent omits the state and both
// links, and counts none of them. Control: a sibling of the state reads.
//
// Red before: every arm read, wrote or listed the state.
func TestLFOwnState(t *testing.T) {
	h, hctx, root := ownStateRig(t)

	if resp := lfDo(t, h, hctx, "read", "host/filesystem/test/sibling.txt"); resp.Status != 200 {
		t.Fatalf("control: a sibling of the state answered %d %s, want 200", resp.Status, lfCode(resp))
	}
	for _, c := range []struct{ op, path, what string }{
		{"read", "host/filesystem/test/state/key.pem", "a read of the key file"},
		{"write", "host/filesystem/test/state/store/planted", "a write into the store"},
		{"read", "host/filesystem/test/keylink", "a read of a link to the key file"},
		{"read", "host/filesystem/test/statelink/key.pem", "a read through a link to the state directory"},
		{"delete", "host/filesystem/test/state/key.pem", "a delete of the key file"},
		{"list", "host/filesystem/test/state/", "a list of the state directory"},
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

	resp := lfDo(t, h, hctx, "list", "host/filesystem/test/")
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
			if err := h.SetExclusions(state); err != nil {
				t.Fatal(err)
			}
			if err := h.AddRoot("test", RootConfigData{FilesystemRoot: fsRoot}, cs, li); err != nil {
				t.Fatal(err)
			}
			filesOwnGrant(t, h, cs, li)
			hctx := granted(t, h, &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "host/filesystem"})
			if resp := lfDo(t, h, hctx, "read", "host/filesystem/test/state/key.pem"); resp.Status != 403 {
				t.Errorf("a read of the key through a root named by a link answered %d, want 403", resp.Status)
			}
			if resp := lfDo(t, h, hctx, "read", "host/filesystem/test/sibling.txt"); resp.Status != 200 {
				t.Errorf("control: the sibling answered %d %s, want 200", resp.Status, lfCode(resp))
			}
			resp := lfDo(t, h, hctx, "list", "host/filesystem/test/")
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
		if _, ok := hctx.LocationIndex.Get("host/filesystem/test/sibling.txt"); ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := hctx.LocationIndex.Get("host/filesystem/test/sibling.txt"); !ok {
		t.Fatal("control: the mount did not bind the sibling")
	}
	time.Sleep(500 * time.Millisecond) // past the debounce of the change above
	for _, e := range hctx.LocationIndex.List("host/filesystem/test/") {
		if strings.Contains(e.Path, "/state") || strings.Contains(e.Path, "keylink") || strings.Contains(e.Path, "statelink") {
			t.Errorf("the watch bound %s", e.Path)
		}
	}
}

// TestExclusionsUndeclaredConfiguresNoRoot: a handler whose exclusion list was
// never declared configures no root, by either road, so an embedder that
// forgets to wire it fails closed. Declared empty, it configures.
func TestExclusionsUndeclaredConfiguresNoRoot(t *testing.T) {
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	h := NewHandler(nil)
	if err := h.AddRoot("test", RootConfigData{FilesystemRoot: t.TempDir()}, cs, li); !errors.Is(err, ErrExclusionsUndeclared) {
		t.Errorf("AddRoot with the state undeclared: %v, want ErrExclusionsUndeclared", err)
	}
	if err := h.addRootInMemory("test", RootConfigData{FilesystemRoot: t.TempDir()}); !errors.Is(err, ErrExclusionsUndeclared) {
		t.Errorf("a root rehydrated with the state undeclared: %v, want ErrExclusionsUndeclared", err)
	}
	if err := h.SetExclusions(); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("test", RootConfigData{FilesystemRoot: t.TempDir()}, cs, li); err != nil {
		t.Errorf("control: with the state declared, AddRoot: %v", err)
	}
}

// TestExclusionsByName is §8.4's name entries (Am. 3 14.2: "paths, and file
// or directory names or patterns"): `.ssh` and `*.pem` listed keep out a
// directory of that name and a file matching the pattern at any depth, by
// read, write and list, in §8.3's words. Control: an unlisted sibling reads,
// and the same root with nothing listed serves the same paths (the list is
// the operator's, and an empty one is a choice, never a fault).
//
// Mutation: drop the component loop from exclusions.excludes → the nested
// read and write land, red.
func TestExclusionsByName(t *testing.T) {
	for _, listed := range []bool{true, false} {
		h, hctx, dir := newTestHandler(t)
		for p, body := range map[string]string{
			".ssh/id_ed25519":   "KEY",
			"deep/a/server.pem": "PEM",
			"deep/a/notes.txt":  "notes",
		} {
			full := filepath.Join(dir, p)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var entries []string
		if listed {
			entries = []string{".ssh", "*.pem"}
		}
		if err := h.SetExclusions(entries...); err != nil {
			t.Fatal(err)
		}
		if resp := lfDo(t, h, hctx, "read", "host/filesystem/test/deep/a/notes.txt"); resp.Status != 200 {
			t.Fatalf("listed=%v control: an unlisted sibling answered %d %s", listed, resp.Status, lfCode(resp))
		}
		for _, c := range []struct{ op, path string }{
			{"read", "host/filesystem/test/.ssh/id_ed25519"},
			{"read", "host/filesystem/test/deep/a/server.pem"},
			{"write", "host/filesystem/test/.ssh/authorized_keys"},
			{"list", "host/filesystem/test/.ssh/"},
		} {
			resp := lfDo(t, h, hctx, c.op, c.path)
			refused := resp.Status == 403 && lfCode(resp) == "path_traversal_rejected"
			if refused != listed {
				t.Errorf("listed=%v: %s %s answered %d %s", listed, c.op, c.path, resp.Status, lfCode(resp))
			}
		}
		resp := lfDo(t, h, hctx, "list", "host/filesystem/test/deep/a/")
		d, err := DirectoryDataFromEntity(resp.Result)
		if err != nil {
			t.Fatalf("list: %d %s", resp.Status, lfCode(resp))
		}
		shown := false
		for _, e := range d.Children {
			shown = shown || e.Name == "server.pem"
		}
		if shown == listed {
			t.Errorf("listed=%v: the list shows server.pem: %v", listed, shown)
		}
		_, err = os.Stat(filepath.Join(dir, ".ssh", "authorized_keys"))
		if (err == nil) == listed {
			t.Errorf("listed=%v: the write into .ssh landed: %v", listed, err == nil)
		}
	}
}
