package repos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// contentAt is the entry content of rel in version, read at h.
func contentAt(t *testing.T, h *Host, version hash.Hash, rel string) hash.Hash {
	t.Helper()
	vf, err := ReadVersion(h.p.Store(), version)
	if err != nil {
		t.Fatal(err)
	}
	return vf.Entries[rel].Content
}

func blobOf(t *testing.T, h *Host, dir, rel string) hash.Hash {
	t.Helper()
	b, err := h.Lift(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b.Entries[rel].Content
}

// C27 on one host, with no follow and no timing (§13e.1: "a second writer
// on the same peer"): two directories commit into one repository. dir2
// edits f; dir1, written from the version before and since edited only at
// g, commits. The head holds dir2's f and dir1's g, and dir1's version is a
// child of its base, not of the head.
//
// Red when the directory's version is made a child of the head (the
// behaviour §13e.1 replaces): f reverts to f0.
func TestRepos_C27_AStaleDirectoryCommittedAfterAnotherWriteRevertsNothing_OneHost(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	repo := testRepo("c27a")
	dir1, dir2 := t.TempDir(), t.TempDir()
	for _, d := range []string{dir1, dir2} {
		writeTree(t, d, map[string]string{"f.txt": "f0", "g.txt": "g0"})
	}
	v1, err := h.CreateFromDir(ctx, repo, dir1, str("start"), 1)
	if err != nil {
		t.Fatal(err)
	}
	// dir2 holds no base and is the head's files: committed as nothing, and
	// the head becomes its base.
	if c, err := h.CommitDir(ctx, repo.ID, dir2, nil, 2); err != nil || !c.Unchanged || c.Version != v1.Version {
		t.Fatalf("dir2, the head's files, no base: %+v %v", c, err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "f.txt"), []byte("f1"), 0o644); err != nil {
		t.Fatal(err)
	}
	v2, err := h.CommitDir(ctx, repo.ID, dir2, str("dir2 edits f"), 3)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Merge != nil {
		t.Fatalf("dir2's base is the head: an ordinary commit, got a merge %+v", v2.Merge)
	}
	if err := os.WriteFile(filepath.Join(dir1, "g.txt"), []byte("g1"), 0o644); err != nil {
		t.Fatal(err)
	}
	v3, err := h.CommitDir(ctx, repo.ID, dir1, str("dir1 edits g"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if v3.Merge == nil {
		t.Fatal("dir1's base is not the head: the commit must go in by a merge")
	}
	vf, err := ReadVersion(h.p.Store(), v3.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(vf.Parents) != 1 || vf.Parents[0] != v1.Version {
		t.Fatalf("dir1's version has parents %v, want its base %s", vf.Parents, v1.Version)
	}
	if vf.Bundle != v3.Bundle {
		t.Fatalf("dir1's version is not its files: %s, the lift %s", vf.Bundle, v3.Bundle)
	}
	head := h.prefixHead(t, repo)
	if got, want := contentAt(t, h, head, "f.txt"), blobOf(t, h, dir2, "f.txt"); got != want {
		t.Fatalf("K5: dir2's f is gone from the head (%s, want %s)", got, want)
	}
	if got, want := contentAt(t, h, head, "g.txt"), blobOf(t, h, dir1, "g.txt"); got != want {
		t.Fatalf("dir1's g is not in the head (%s, want %s)", got, want)
	}
	if br, err := h.Head(ctx, h.Me(), repo); err != nil || br != head {
		t.Fatalf("the default branch names %s (%v), the prefix's head %s", br, err, head)
	}
	// dir1's base is now its own version: committing it again unchanged
	// makes nothing, and the head stays.
	if c, err := h.CommitDir(ctx, repo.ID, dir1, nil, 5); err != nil || !c.Unchanged {
		t.Fatalf("dir1 again, unchanged since it was committed: %+v %v", c, err)
	}
	if h.prefixHead(t, repo) != head {
		t.Fatal("an unchanged directory moved the head")
	}
}

// C27 as §13e.1 states it: peers A and B follow each other on one
// repository. B edits f and commits; A's follow takes it; A's directory,
// written from the version before B's and since edited only at g, is
// committed. At both peers the final head holds B's f and A's g.
func TestRepos_C27_AStaleDirectoryCommittedAfterAFollowRevertsNothing(t *testing.T) {
	ctx := context.Background()
	a, b := newFollowingHost(t), newFollowingHost(t)
	repo := testRepo("c27")
	dirA, dirB := t.TempDir(), t.TempDir()
	for _, d := range []string{dirA, dirB} {
		writeTree(t, d, map[string]string{"f.txt": "f0", "g.txt": "g0"})
	}
	ca, err := a.CreateFromDir(ctx, repo, dirA, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.CreateFromDir(ctx, repo, dirB, nil, 1); err != nil {
		t.Fatal(err)
	}
	startFollow(t, a, b, repo)
	startFollow(t, b, a, repo)

	if err := os.WriteFile(filepath.Join(dirB, "f.txt"), []byte("f1"), 0o644); err != nil {
		t.Fatal(err)
	}
	vb, err := b.CommitDir(ctx, repo.ID, dirB, str("b edits f"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOneHead(t, a, b, repo, "after b's commit"); got != vb.Version {
		t.Fatalf("a's follow did not take b's version: %s, want %s", got, vb.Version)
	}

	// A's directory never saw b's edit; it changed g only.
	if err := os.WriteFile(filepath.Join(dirA, "g.txt"), []byte("g1"), 0o644); err != nil {
		t.Fatal(err)
	}
	va, err := a.SyncDir(ctx, repo, dirA, str("a edits g"), 3)
	if err != nil {
		t.Fatal(err)
	}
	if va.Merge == nil {
		t.Fatal("a's base is not its head: the commit must go in by a merge")
	}
	vf, err := ReadVersion(a.p.Store(), va.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(vf.Parents) != 1 || vf.Parents[0] != ca.Version {
		t.Fatalf("a's version has parents %v, want its base %s", vf.Parents, ca.Version)
	}
	x := waitOneHead(t, a, b, repo, "after a's commit")
	wantF, wantG := blobOf(t, b, dirB, "f.txt"), blobOf(t, a, dirA, "g.txt")
	for _, h := range []*Host{a, b} {
		if got := contentAt(t, h, x, "f.txt"); got != wantF {
			t.Fatalf("K5 at %s: b's f is gone from the head (%s, want %s)", h.Me()[:8], got, wantF)
		}
		if got := contentAt(t, h, x, "g.txt"); got != wantG {
			t.Fatalf("at %s: a's g is not in the head (%s, want %s)", h.Me()[:8], got, wantG)
		}
	}
}

// C28: a host with no base for a directory whose direct read differs from
// the head refuses the commit, naming the head, and binds nothing.
func TestRepos_C28_ADirectoryWithNoBaseThatIsNotTheHeadIsRefused(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	repo := testRepo("c28")
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"f.txt": "f0"})
	if _, err := h.CreateFromDir(ctx, repo, dir, nil, 1); err != nil {
		t.Fatal(err)
	}
	head := h.prefixHead(t, repo)
	other := t.TempDir()
	writeTree(t, other, map[string]string{"f.txt": "elsewhere"})
	for _, sync := range []bool{false, true} {
		var err error
		if sync {
			_, err = h.SyncDir(ctx, repo, other, nil, 2)
		} else {
			_, err = h.CommitDir(ctx, repo.ID, other, nil, 2)
		}
		var nb *NoBaseError
		if !errors.As(err, &nb) || !errors.Is(err, ErrNoBase) || nb.Head != head {
			t.Fatalf("sync=%v: no base, not the head: %v, want a NoBaseError naming %s", sync, err, head)
		}
		if h.prefixHead(t, repo) != head {
			t.Fatalf("sync=%v: a refused commit moved the head", sync)
		}
		if got := contentAt(t, h, head, "f.txt"); got != blobOf(t, h, dir, "f.txt") {
			t.Fatal("the head changed")
		}
	}
	// Lost host state is the same case: the created directory, its base
	// dropped and its files edited, is refused too.
	h.SetBases(&MemoryBases{})
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("f1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.CommitDir(ctx, repo.ID, dir, nil, 3); !errors.Is(err, ErrNoBase) {
		t.Fatalf("lost bases, an edited directory: %v, want ErrNoBase", err)
	}
	// A host that wrote the head to the directory says so, and commits.
	writeTree(t, dir, map[string]string{"f.txt": "f0"})
	if err := h.Bases().SetBase(dir, repo.ID, head); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("f2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err := h.CommitDir(ctx, repo.ID, dir, nil, 4); err != nil || c.Unchanged {
		t.Fatalf("written from the head, then edited: %+v %v", c, err)
	}
}
