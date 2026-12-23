package repos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

// C29 (REPOS Am. 9 §13f.1, the falsifier for A9-1): A commits f in v1 and
// changes it in v2. B, granted read, asks get-version-request at f in v1 and
// gets v1's bytes; get-request at f naming v1's blob answers its hashes as
// not held. A version outside the repository's history is not held either.
func TestRepos_C29_APastVersionsBytesAreReadThroughGetVersionRequest(t *testing.T) {
	ctx := context.Background()
	a, b := newHost(t), newHost(t)
	link(t, b, a)
	dir := t.TempDir()
	big1 := strings.Repeat("version one ", 300_000) // more than one chunk
	writeTree(t, dir, map[string]string{"f.bin": big1, "g.txt": "g"})
	repo := testRepo("c29")
	v1, err := a.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.bin"), []byte("version two"), 0o644); err != nil {
		t.Fatal(err)
	}
	v2, err := a.CommitDir(ctx, repo.ID, dir, nil, 2)
	if err != nil || v2.Unchanged {
		t.Fatalf("v2: %+v %v", v2, err)
	}
	f1 := contentAt(t, a, v1.Version, "f.bin")
	f2 := contentAt(t, a, v2.Version, "f.bin")

	got, err := b.FileBytesAt(ctx, a.Me(), repo, v1.Version, "f.bin", f1)
	if err != nil || string(got) != big1 {
		t.Fatalf("get-version-request at f in v1: %d bytes (%v), want v1's %d", len(got), err, len(big1))
	}
	if got, err := b.FileBytesAt(ctx, a.Me(), repo, v2.Version, "f.bin", f2); err != nil || string(got) != "version two" {
		t.Fatalf("get-version-request at f in v2: %q (%v)", got, err)
	}
	// get-request serves the head: v1's blob at f is not held.
	if _, err := b.FileBytes(ctx, a.Me(), repo, "f.bin", f1); !errors.Is(err, ErrBundle) {
		t.Fatalf("get-request naming v1's blob: %v, want not held", err)
	}
	if got, err := b.FileBytes(ctx, a.Me(), repo, "f.bin", f2); err != nil || string(got) != "version two" {
		t.Fatalf("get-request naming the head's blob: %q (%v)", got, err)
	}
	// A version of another repository is not in this one's history.
	other := testRepo("c29-other")
	odir := t.TempDir()
	writeTree(t, odir, map[string]string{"f.bin": big1})
	ov, err := a.CreateFromDir(ctx, other, odir, nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.FileBytesAt(ctx, a.Me(), repo, ov.Version, "f.bin", f1); !errors.Is(err, ErrBundle) {
		t.Fatalf("a version outside the history: %v, want not held", err)
	}
	// The input is checked: no version is 400.
	params, _ := GetRequestData{BlobHash: f1, Hashes: []hash.Hash{f1}}.ToEntity()
	_, err = b.Exec(ctx, a.Me(), HandlerPattern, GetVersionRequest, params, PrefixDir(a.Me(), repo)+"f.bin")
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 400 {
		t.Fatalf("get-version-request with a get-request input: %v, want 400", err)
	}
}

// C30 (§13f.2, the falsifier for A9-2): B's repository merges a version from
// A whose x names a blob B holds only for another repository, which A never
// served. A reader of B's repository asks get-request at x: every hash is
// missing, while the bytes stay held and served for the other repository.
// The other repository holds them as a file entry too, so the collaborator's
// entry at x is byte for byte B's own entry there: a proof keyed by the
// entry alone admits it (the second mutation below).
//
// Red when the handler serves any held blob a bound record names; red when
// the proof is keyed by the entry alone.
func TestRepos_C30_ACollaboratorsRecordReadsNothingTheHostHoldsElsewhere(t *testing.T) {
	ctx := context.Background()
	a, b := newFollowingHost(t), newFollowingHost(t)
	link(t, a, b)
	// B's private repository: its secret's bytes are admitted there.
	private := testRepo("c30-private")
	pdir := t.TempDir()
	writeTree(t, pdir, map[string]string{"secret.txt": "the private bytes"})
	if _, err := b.CreateFromDir(ctx, private, pdir, nil, 1); err != nil {
		t.Fatal(err)
	}
	secret := blobOf(t, b, pdir, "secret.txt")

	// The shared repository, at both, each following the other.
	shared := testRepo("c30")
	for _, h := range []*Host{a, b} {
		d := t.TempDir()
		writeTree(t, d, map[string]string{"README": "shared"})
		if _, err := h.CreateFromDir(ctx, shared, d, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	startFollow(t, a, b, shared)
	startFollow(t, b, a, shared)

	// A knows the secret's hash and commits an entry naming it at x.
	entry, err := filebundle.File(secret, false).Entity(entity.DefaultHashAlgorithm())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Put(ctx, strings.TrimPrefix(PrefixDir(a.Me(), shared), "/"+a.Me()+"/")+"x.txt", entry); err != nil {
		t.Fatal(err)
	}
	// REVISION's commit, not Host.Commit: a's listing would need the bytes,
	// and a never had them.
	if _, err := a.revisionCommit(ctx, VersionedPrefix(a.Me(), shared)); err != nil {
		t.Fatalf("a's commit: %v", err)
	}
	head := waitOneHead(t, a, b, shared, "after a's commit")
	if contentAt(t, b, head, "x.txt") != secret {
		t.Fatal("b's merge did not bind a's entry at x")
	}

	ask := func(op string, params entity.Entity, path string) types.ContentGetResponseData {
		t.Helper()
		resp, err := a.Exec(ctx, b.Me(), HandlerPattern, op, params, path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := types.ContentGetResponseDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	now, _ := GetRequestData{BlobHash: secret, Hashes: []hash.Hash{secret}}.ToEntity()
	at, _ := GetVersionRequestData{Version: head, BlobHash: secret, Hashes: []hash.Hash{secret}}.ToEntity()
	for _, c := range []struct {
		op     string
		params entity.Entity
	}{{GetRequest, now}, {GetVersionRequest, at}} {
		if res := ask(c.op, c.params, PrefixDir(b.Me(), shared)+"x.txt"); len(res.Found) != 0 || len(res.Missing) != 1 {
			t.Fatalf("%s at x in b's repository: found %v missing %v, want every hash missing", c.op, res.Found, res.Missing)
		}
	}
	// The bytes stay held, and served for the repository they belong to.
	if !b.p.Store().Has(secret) {
		t.Fatal("b no longer holds the secret's bytes")
	}
	if res := ask(GetRequest, now, PrefixDir(b.Me(), private)+"secret.txt"); len(res.Found) != 1 {
		t.Fatalf("the private repository's own file: found %v missing %v", res.Found, res.Missing)
	}
	// TakeBytes from A for that entry cannot admit it: A never had the
	// bytes, so A serves nothing, though B holds them.
	if _, err := b.TakeBytes(ctx, a.Me(), shared, head); !errors.Is(err, ErrBundle) {
		t.Fatalf("taking x's bytes from a, who never had them: %v, want refused", err)
	}
	if res := ask(GetRequest, now, PrefixDir(b.Me(), shared)+"x.txt"); len(res.Found) != 0 {
		t.Fatal("a refused TakeBytes admitted x anyway")
	}
}

// C31 (§13f.3): a live clone of a repository with three versions, through
// fetch, fetch-entities and app/repos, reproduces every version's bytes.
// Control: fetch and fetch-entities alone hold every file entry and no blob.
func TestRepos_C31_ALiveCloneMovesEveryVersionsBytesThroughAppRepos(t *testing.T) {
	ctx := context.Background()
	a, b := newHost(t), newHost(t)
	link(t, b, a)
	dir := t.TempDir()
	repo := testRepo("c31")
	trees := []map[string]string{
		{"a.txt": "one", "big.bin": strings.Repeat("a", 3<<20)},
		{"a.txt": "two", "big.bin": strings.Repeat("b", 3<<20), "c.txt": "new"},
		{"a.txt": "three", "c.txt": "new"},
	}
	var versions []hash.Hash
	for i, tr := range trees {
		for _, e := range []string{"a.txt", "big.bin", "c.txt"} {
			_ = os.Remove(filepath.Join(dir, e))
		}
		writeTree(t, dir, tr)
		var v DirCommitted
		var err error
		if i == 0 {
			v, err = a.CreateFromDir(ctx, repo, dir, nil, 1)
		} else {
			v, err = a.CommitDir(ctx, repo.ID, dir, nil, uint64(1+i))
		}
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, v.Version)
	}
	for i, v := range versions {
		// Control: the records alone.
		held := store.NewMemoryContentStore()
		rf, err := b.fetchRecords(ctx, a.Me(), repo, v, held)
		if err != nil {
			t.Fatal(err)
		}
		if len(rf.Entries) != len(trees[i]) {
			t.Fatalf("v%d: fetch and fetch-entities brought %d entries, want %d", i+1, len(rf.Entries), len(trees[i]))
		}
		for rel, e := range rf.Entries {
			if held.Has(e.Content) {
				t.Fatalf("v%d: fetch-entities brought %s's blob", i+1, rel)
			}
		}
		// The clone.
		vf, err := b.CloneVersion(ctx, a.Me(), repo, v)
		if err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
		for rel, want := range trees[i] {
			got, err := content.Reassemble(b.p.Store(), vf.Entries[rel].Content)
			if err != nil || string(got) != want {
				t.Fatalf("v%d %s: %d bytes (%v), want %d", i+1, rel, len(got), err, len(want))
			}
		}
	}
}
