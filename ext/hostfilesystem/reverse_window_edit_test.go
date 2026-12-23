package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestReverseWindow_AnOperatorsEditReachesTheTree is workbench's W-25c-3 row,
// at go: a reverse write puts A on disk, the operator saves C inside the
// window, and the binding comes to name C's blob — as an app/files/file (L-1).
// Red if L-2's unchanged-bytes check suppresses a changed file. It reads the
// binding with fileContent, which takes both record types: a reader that
// decodes only host/filesystem/file never sees C bound, which is what W-25c-3
// measured.
func TestReverseWindow_AnOperatorsEditReachesTheTree(t *testing.T) {
	m := newL1Mount(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer m.h.Close()
	events := make(chan store.TreeChangeEvent, 8)
	m.h.StartReverseWrite(ctx, events, m.cs, m.li, revTestPeerID)
	if err := m.h.StartWatching(ctx, "rev", m.cs, m.li, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	a := []byte("version A, written to disk by the reverse writer\n")
	c := []byte("version C, typed by the operator inside the window\n")
	_, ev := m.remoteRecord(t, "notes.md", a, 1)
	events <- ev
	fsPath := filepath.Join(m.dir, "notes.md")
	for i := 0; i < 200; i++ {
		if b, _ := os.ReadFile(fsPath); string(b) == string(a) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.WriteFile(fsPath, c, 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := blobHashOf(c, types.ChunkingFastCDC, types.DefaultChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		fh, _ := m.li.Get(m.prefix + "notes.md")
		e, _ := m.cs.Get(fh)
		if got, ok := fileContent(e); ok && got == want {
			if e.Type != TypeBundleFile {
				t.Fatalf("C reached the tree as %s; A14-1 binds %s", e.Type, TypeBundleFile)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the operator's edit inside the reverse window never reached the tree")
}
