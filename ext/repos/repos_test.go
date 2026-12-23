package repos

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// newHost is one peer holding repositories: revision and the serve handler,
// over real TCP, open access (the grant on a path is not this file's subject).
func newHost(t *testing.T) *Host {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	rt := tree.NewRootTracker(cs, "", nil)
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithRootTracker(rt),
		peer.WithNamedSyncHook("tree/root-tracker", rt.OnTreeChange),
		peer.WithHandler("system/revision", revision.NewHandler()),
		peer.WithHandler(HandlerPattern, NewHandler()),
	)
	if err != nil {
		t.Fatal(err)
	}
	rt.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	rt.SetLocationIndex(p.LocationIndex())
	rt.Load()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(ctx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready")
	}
	t.Cleanup(func() { cancel(); _ = p.Close() })
	return On(p)
}

// link lets a reach b over TCP.
func link(t *testing.T, a, b *Host) {
	t.Helper()
	if err := a.p.RegisterRemote(b.p.PeerID(), b.p.Addr().String()); err != nil {
		t.Fatal(err)
	}
}

func str(s string) *string { return &s }

func testRepo(id string) Repo {
	return Repo{ID: RepoID(id), Name: "A " + id, Prefix: "wt/" + id + "/", DefaultBranch: "main"}
}

// writeTree writes files (path → content; a "+x" suffix on the path makes
// it executable, a "/" suffix an empty directory) under a fresh directory.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(p, "+x") {
			p, mode = strings.TrimSuffix(p, "+x"), 0o755
		}
		full := filepath.Join(dir, p)
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// The records
// ---------------------------------------------------------------------------

func TestRepos_IDsAndBranchNamesAreThePatternsSection2And31Give(t *testing.T) {
	for _, ok := range []string{"a", "repo-1", "entity-core-go"} {
		if _, err := ParseRepoID(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-a", "a-", "a--b", "A", "a_b", "a.b"} {
		if _, err := ParseRepoID(bad); !errors.Is(err, ErrBadRepoID) {
			t.Errorf("%q: %v, want ErrBadRepoID", bad, err)
		}
	}
	for _, ok := range []string{"main", "v1.2", "release_1", "a-b.c_d"} {
		if _, err := ParseBranchName(ok); err != nil {
			t.Errorf("branch %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".a", "a.", "a..b", "Main", "a/b"} {
		if _, err := ParseBranchName(bad); !errors.Is(err, ErrBadBranchName) {
			t.Errorf("branch %q: %v, want ErrBadBranchName", bad, err)
		}
	}
}

// C23 (Am. 5 §13b, numbered by Am. 6 §13c.2): the three names §2 binds
// beside the repositories are refused as ids on both roads.
func TestRepos_C23_AReservedIDIsNeitherCreatedNorReadAsARepository(t *testing.T) {
	h := newHost(t)
	for _, id := range []string{"commits", "listings", "catalog"} {
		if _, err := ParseRepoID(id); !errors.Is(err, ErrReservedRepoID) {
			t.Fatalf("%q: %v, want ErrReservedRepoID", id, err)
		}
		if _, err := h.Create(context.Background(), testRepo(id), nil, 1); !errors.Is(err, ErrReservedRepoID) {
			t.Fatalf("create %q: %v, want ErrReservedRepoID", id, err)
		}
	}
	// A catalog row naming one is no repository, not a broken one.
	e, err := encode(TypeCatalog, catalogWire{ContentNamespace: "repos", Entries: []catalogEntryWire{
		{ID: "catalog", Repo: someHash(t, "x")}, {ID: "good", Repo: someHash(t, "y")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, rows, err := ReadCatalog(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Entry == nil || rows[0].Entry.ID != "good" {
		t.Fatalf("rows = %+v, want only good", rows)
	}
	// And a repo record found at app/repos/catalog/repo is not read as one.
	rec, err := encode(TypeRepo, repoWire{ID: "catalog", Name: "x", Prefix: "wt/", DefaultBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RepoFromEntity(rec); !errors.Is(err, ErrReservedRepoID) {
		t.Fatalf("a repo record with a reserved id: %v, want ErrReservedRepoID", err)
	}
}

// C2 (§2.1): a prefix that holds the records, or lies inside them, is refused.
func TestRepos_C2_APrefixThatHoldsTheRecordsIsRefused(t *testing.T) {
	for _, p := range []string{"app/", "app", "/app/repos/", "app/repos/x/", ""} {
		r := testRepo("r")
		r.Prefix = p
		err := r.CheckWritable()
		if p == "" {
			if !errors.Is(err, ErrEmptyPrefix) {
				t.Errorf("%q: %v, want ErrEmptyPrefix", p, err)
			}
			continue
		}
		if !errors.Is(err, ErrPrefixHoldsTheRecords) {
			t.Errorf("%q: %v, want ErrPrefixHoldsTheRecords", p, err)
		}
	}
	for _, p := range []string{"wt/", "app2/", "apps/repos/", "src"} {
		r := testRepo("r")
		r.Prefix = p
		if err := r.CheckWritable(); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

func someHash(t *testing.T, s string) hash.Hash {
	t.Helper()
	raw, err := ecf.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity("test/x", raw)
	if err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

func TestRepos_TheKeysAreDerivedFromWhatTheyDescribe(t *testing.T) {
	v := someHash(t, "v")
	hexv := hexOf(v)
	if len(hexv) != 66 {
		t.Fatalf("a key's hex carries its format byte: %d chars", len(hexv))
	}
	if CommitKey(v) != "app/repos/commits/"+hexv || ListingKey(v) != "app/repos/listings/"+hexv {
		t.Fatalf("keys: %s %s", CommitKey(v), ListingKey(v))
	}
	if got := SignatureKey("P", v); got != "system/signature/"+hexv {
		t.Fatalf("signature key: %s", got)
	}
	if RepoKey("r") != "app/repos/r/repo" || LogHeadKey("r") != "app/repos/r/log" || LogPageKey("r", 3) != "app/repos/r/log/3" {
		t.Fatal("repo, log keys")
	}
}

func TestRepos_ARepoRecordRoundTripsAndAnUnpinnedUpstreamIsRefused(t *testing.T) {
	r := testRepo("r")
	r.Description, r.Readme, r.License = str("d"), str("README.md"), str("Apache-2.0")
	r.Upstream = &PinnedRef{Peer: "P", Hash: someHash(t, "u")}
	e, err := r.Entity()
	if err != nil {
		t.Fatal(err)
	}
	back, err := RepoFromEntity(e)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Entity()
	if again.ContentHash != e.ContentHash {
		t.Fatal("a repo record does not round-trip to the same bytes")
	}
	r.Upstream.Hash = hash.Hash{}
	if _, err := r.Entity(); !errors.Is(err, ErrUpstreamNotPinned) {
		t.Fatalf("unpinned upstream: %v", err)
	}
	// A present optional field of the wrong type is refused, never absent.
	bad, _ := encode(TypeRepo, map[string]any{"id": "r", "name": "n", "prefix": "wt/", "default_branch": "main", "readme": 7})
	if _, err := RepoFromEntity(bad); !errors.Is(err, ErrMalformed) {
		t.Fatalf("readme: 7: %v, want ErrMalformed", err)
	}
}

// §3.4: an id listed twice is a publisher error for that id only.
func TestRepos_ACatalogListingOneIDTwiceBreaksThatIDOnly(t *testing.T) {
	e, err := encode(TypeCatalog, catalogWire{ContentNamespace: "repos", Entries: []catalogEntryWire{
		{ID: "a", Repo: someHash(t, "1")}, {ID: "b", Repo: someHash(t, "22")}, {ID: "a", Repo: someHash(t, "333")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, rows, err := ReadCatalog(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Duplicated != "a" || rows[1].Entry == nil || rows[1].Entry.ID != "b" {
		t.Fatalf("rows = %+v", rows)
	}
	if _, err := (Catalog{Entries: []CatalogEntry{{ID: "a"}, {ID: "a"}}}).Entity(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a writer listing one id twice: %v", err)
	}
}

// §5.1: a full page opens the next key, and a version already on the
// current page writes nothing.
func TestRepos_TheLogOpensANewKeyedPageWhenOneIsFull(t *testing.T) {
	var head *LogHead
	var page *LogPage
	put := func(v hash.Hash) {
		t.Helper()
		ws, err := AppendLog("r", head, page, v, 9)
		if err != nil {
			t.Fatal(err)
		}
		if len(ws) == 0 {
			return
		}
		lp, err := LogPageFromEntity(ws[0].Entity, lpNum(ws[0].Key))
		if err != nil {
			t.Fatal(err)
		}
		lh, err := LogHeadFromEntity(ws[1].Entity)
		if err != nil {
			t.Fatal(err)
		}
		head, page = &lh, &lp
	}
	var first hash.Hash
	for i := 0; i < PageVersions; i++ {
		raw, _ := ecf.Encode(uint64(i))
		e, _ := entity.NewEntity("test/v", raw)
		if i == 0 {
			first = e.ContentHash
		}
		put(e.ContentHash)
	}
	if head.Current != 0 || len(page.Versions) != PageVersions || page.Versions[PageVersions-1] != first {
		t.Fatalf("page 0: current %d, %d versions", head.Current, len(page.Versions))
	}
	if ws, _ := AppendLog("r", head, page, page.Versions[3], 9); ws != nil {
		t.Fatal("a version already on the page wrote again")
	}
	raw, _ := ecf.Encode(uint64(256))
	e, _ := entity.NewEntity("test/v", raw)
	put(e.ContentHash)
	if head.Current != 1 || page.Page != 1 || len(page.Versions) != 1 {
		t.Fatalf("after a full page: current %d page %d with %d", head.Current, page.Page, len(page.Versions))
	}
	// An oldest of 0 is written as absent.
	he, _ := LogHead{Repo: "r", UpdatedAt: 1}.Entity()
	m, _ := fieldsOf(he.Data)
	if _, ok := m["oldest"]; ok {
		t.Fatal("oldest 0 was written")
	}
}

func lpNum(key string) uint64 {
	var n uint64
	for _, c := range key[strings.LastIndex(key, "/")+1:] {
		n = n*10 + uint64(c-'0')
	}
	return n
}

// ---------------------------------------------------------------------------
// Attribution (C5, C6, C7)
// ---------------------------------------------------------------------------

type keySigner struct {
	kp crypto.Keypair
	id entity.Entity
}

func newKeySigner(t *testing.T) keySigner {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	return keySigner{kp, id}
}

func (k keySigner) PeerID() string             { return string(k.kp.PeerID()) }
func (k keySigner) Identity() entity.Entity    { return k.id }
func (k keySigner) Sign(message []byte) []byte { return k.kp.Sign(message) }

func TestRepos_C5_ASignedCommitIsAttributedAndOneWithoutItsSignatureIsNot(t *testing.T) {
	alice := newKeySigner(t)
	v := someHash(t, "v")
	m, err := MintCommit(alice, Commit{Version: v, Author: alice.PeerID(), Message: str("hello")})
	if err != nil {
		t.Fatal(err)
	}
	if m.Key != CommitKey(v) {
		t.Fatalf("minted at %s", m.Key)
	}
	if r := ReadCommit(alice.PeerID(), v, m.Record, &m.Signature); !r.MayNameTheAuthor() {
		t.Fatalf("signed: %+v", r)
	}
	r := ReadCommit(alice.PeerID(), v, m.Record, nil)
	if r.MayNameTheAuthor() || r.Unattributed != NoSignature || r.Refused != nil {
		t.Fatalf("no signature: %+v, want unattributed", r)
	}
	// A signature over another record is unattributed, never attributed.
	other, _ := MintCommit(alice, Commit{Version: v, Author: alice.PeerID(), Message: str("other")})
	if r := ReadCommit(alice.PeerID(), v, m.Record, &other.Signature); r.Unattributed != WrongTarget {
		t.Fatalf("wrong target: %+v", r)
	}
}

func TestRepos_C6_ACommitWhoseAuthorIsNotItsSignerIsRefused(t *testing.T) {
	alice, mallory := newKeySigner(t), newKeySigner(t)
	v := someHash(t, "v")
	// The writer refuses it where it is made.
	if _, err := MintCommit(mallory, Commit{Version: v, Author: alice.PeerID()}); !errors.Is(err, ErrAuthorIsNotTheSigner) {
		t.Fatalf("mint naming another author: %v", err)
	}
	// A reader meeting one, mallory's signature over a record naming alice
	// bound under alice: refused, not unattributed.
	rec, _ := Commit{Version: v, Author: alice.PeerID(), Message: str("hi")}.Entity()
	sd, _ := types.SignatureData{Target: rec.ContentHash, Signer: mallory.id.ContentHash, Signature: mallory.Sign(rec.ContentHash.Bytes())}.ToEntity()
	if r := ReadCommit(alice.PeerID(), v, rec, &sd); !errors.Is(r.Refused, ErrSignedBySomeoneElse) {
		t.Fatalf("signed by someone else: %+v", r)
	}
	// And a record under alice naming mallory as its author is refused.
	rec2, _ := Commit{Version: v, Author: mallory.PeerID()}.Entity()
	if r := ReadCommit(alice.PeerID(), v, rec2, nil); !errors.Is(r.Refused, ErrAuthorIsNotTheNamespace) {
		t.Fatalf("author is not the namespace: %+v", r)
	}
	// A record at another version's key.
	if r := ReadCommit(alice.PeerID(), someHash(t, "other"), rec, nil); !errors.Is(r.Refused, ErrVersionIsNotTheKey) {
		t.Fatalf("version is not the key: %+v", r)
	}
}

// ---------------------------------------------------------------------------
// Create, commit, read back
// ---------------------------------------------------------------------------

// C19 (§13.3) and C1, C7: a repository created and committed twice — its
// default branch names the second version, each version's commit record is
// at the key derived from it, and a version with no record is still in the
// history.
func TestRepos_C19_CreatedAndCommittedTwiceTheDefaultBranchNamesTheSecond(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.txt": "one", "src/b.go": "package b"})
	repo := testRepo("demo")
	first, err := h.CreateFromDir(ctx, repo, dir, str("first"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if first.Version.IsZero() {
		t.Fatal("no version")
	}
	writeTree(t, dir, map[string]string{"a.txt": "two"})
	second, err := h.CommitDir(ctx, repo.ID, dir, nil, 200)
	if err != nil {
		t.Fatal(err)
	}
	if second.Version == first.Version || second.Unchanged {
		t.Fatal("the second commit made no new version")
	}
	head, err := h.Head(ctx, h.Me(), repo)
	if err != nil || head != second.Version {
		t.Fatalf("branches/main = %s (%v), want the second version %s", head, err, second.Version)
	}
	vf, err := ReadVersion(h.p.Store(), second.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(vf.Parents) != 1 || vf.Parents[0] != first.Version {
		t.Fatalf("the second's parents = %v", vf.Parents)
	}
	if vf.Bundle != second.Bundle {
		t.Fatalf("the version's recomputed bundle name %s is not the lift's %s", vf.Bundle, second.Bundle)
	}
	// C1: the first's record at the key its version derives, attributed.
	view, ok, err := h.Log(ctx, h.Me(), repo.ID, nil)
	if err != nil || !ok {
		t.Fatalf("log: %v %v", ok, err)
	}
	if len(view.Entries) != 2 || view.Entries[0].Version != second.Version || view.Entries[1].Version != first.Version {
		t.Fatalf("log newest first: %+v", view.Entries)
	}
	// C7: the second has no record and is a valid version.
	if view.Entries[0].Commit != nil {
		t.Fatal("a commit with no message wrote a record")
	}
	c := view.Entries[1].Commit
	if c == nil || !c.MayNameTheAuthor() || *c.Commit.Message != "first" || c.Commit.Author != h.Me() {
		t.Fatalf("the first's record: %+v", c)
	}
	// The catalog lists it, its row naming the record's hash.
	_, rows, ok, err := h.Catalog(ctx, h.Me())
	if err != nil || !ok || len(rows) != 1 || rows[0].Entry == nil || rows[0].Entry.ID != "demo" {
		t.Fatalf("catalog: %+v %v %v", rows, ok, err)
	}
	rec, _ := repo.Entity()
	if rows[0].Entry.Repo != rec.ContentHash {
		t.Fatal("the catalog row does not name the repo record's hash")
	}
	// A second create of the same id is refused before anything is written.
	if _, err := h.Create(ctx, repo, nil, 300); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if head2, _ := h.Head(ctx, h.Me(), repo); head2 != second.Version {
		t.Fatal("a refused create moved the branch")
	}
}

// §2.2: a file gone from the directory is gone from the version, recorded
// as a deletion, and the bundle name is the directory's.
func TestRepos_AFileGoneFromTheDirectoryIsGoneFromTheVersion(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.txt": "a", "b.txt": "b"})
	repo := testRepo("del")
	if _, err := h.CreateFromDir(ctx, repo, dir, nil, 1); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	c, err := h.CommitDir(ctx, repo.ID, dir, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if c.Bound.Removed != 1 {
		t.Fatalf("bind removed %d", c.Bound.Removed)
	}
	vf, err := ReadVersion(h.p.Store(), c.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := vf.Entries["b.txt"]; ok || vf.Deleted != 1 || len(vf.Entries) != 1 {
		t.Fatalf("entries %v, deleted %d", vf.Entries, vf.Deleted)
	}
	fresh, err := filebundle.LiftDir(dir, store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	if vf.Bundle != fresh.Name {
		t.Fatal("the version's bundle name is not the directory's: the deletion marker entered the name")
	}
}

// C13 (§2.2): a change that only makes a file executable is a version, with
// a new bundle name.
func TestRepos_C13_AnExecutableOnlyChangeIsANewVersionWithANewBundleName(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"run.sh": "#!/bin/sh\n"})
	if filebundle.ProbeModes(dir, new([]string)) != filebundle.ModesKept {
		t.Skip("this file system keeps no modes")
	}
	repo := testRepo("x")
	first, err := h.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	second, err := h.CommitDir(ctx, repo.ID, dir, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if second.Unchanged || second.Version == first.Version || second.Bundle == first.Bundle {
		t.Fatalf("mode-only change: unchanged=%v, same version=%v, same bundle=%v",
			second.Unchanged, second.Version == first.Version, second.Bundle == first.Bundle)
	}
}

// A restart with nothing changed adds no version, and a commit that changes
// nothing writes no second record over the head's (§3.3: immutable).
func TestRepos_C25_NothingChangedMakesNoVersionAndNoSecondRecord(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.txt": "a"})
	repo := testRepo("same")
	s1, err := h.SyncDir(ctx, repo, dir, str("start"), 1)
	if err != nil || !s1.Created {
		t.Fatalf("first sync: %+v %v", s1, err)
	}
	s2, err := h.SyncDir(ctx, repo, dir, str("again"), 2)
	if err != nil || s2.Created || !s2.Unchanged || s2.Version != s1.Version {
		t.Fatalf("second sync: %+v %v", s2, err)
	}
	c, err := h.Commit(ctx, repo.ID, str("a second message"), 3)
	if err != nil || !c.Unchanged || c.Version != s1.Version || !c.Commit.IsZero() {
		t.Fatalf("unchanged commit: %+v %v", c, err)
	}
	view, _, _ := h.Log(ctx, h.Me(), repo.ID, nil)
	if len(view.Entries) != 1 || *view.Entries[0].Commit.Commit.Message != "start" {
		t.Fatalf("the head's record was rewritten or the log grew: %+v", view.Entries)
	}
}

// Am. 6 §13c.1 (C24's direct-read half): a decomposed name is committed as
// the disk holds it, never normalized.
func TestRepos_C24_ADecomposedNameIsCommittedAsTheDiskHoldsIt(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	nfd := "résumé.txt" // e + combining acute, twice
	writeTree(t, dir, map[string]string{nfd: "cv"})
	repo := testRepo("names")
	c, err := h.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	vf, err := ReadVersion(h.p.Store(), c.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := vf.Entries[nfd]; !ok || len(vf.Entries) != 1 {
		t.Fatalf("entries %v: the decomposed name was not kept", vf.Entries)
	}
	if len(c.Report) != 0 {
		t.Fatalf("a direct read reported %v", c.Report)
	}
}

// versioned is the paths version holds.
func versioned(t *testing.T, h *Host, version hash.Hash) map[string]filebundle.Kind {
	t.Helper()
	vf, err := ReadVersion(h.p.Store(), version)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]filebundle.Kind{}
	for k, e := range vf.Entries {
		out[k] = e.Kind
	}
	return out
}

func samePaths(t *testing.T, got map[string]filebundle.Kind, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("versioned %v, want %v", got, want)
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Fatalf("versioned %v, want %v", got, want)
		}
	}
}

// c26Tree is C26's fixture: a git checkout's directory, a build product at
// depth, a directory holding only build products, and empty directories in
// and out of `.git`.
func c26Tree(t *testing.T) string {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".git/HEAD": "ref: refs/heads/main\n", ".git/objects/": "",
		".gitignore": "*.o\n", "README": "c26\n", "src/main.c": "int main(void){return 0;}\n",
		"src/main.o": "\x7fELF", "build/x.o": "\x7fELF", "empty/": "",
	})
	return dir
}

// The bundle names go prints for C26's fixture: what a second
// implementation's lift of the same fixture under the same exclude must
// name (the version's root is this bundle's trie).
const (
	c26NameExcluded = "009ebac1c9b2694d9887c94fdf39d8ce40a7dd432fddacc1546ed32bf6c7ba5802"
	c26NameAll      = "00ce7dbd3f03c753fa5d16eff047b91f6614ddad9de75f84fa381e8ea7b0fe494d"
)

// C26 (Am. 7 §13d.2): one directory under `.git/*` and `*.o` is every path
// of the direct read no pattern matches, an empty directory included. A
// directory whose every path is excluded (`build`, `.git`) is not empty,
// only unselected, and is not in the version. With exclude absent, the
// version holds every file and every empty directory, `.git`'s too.
func TestRepos_C26_AVersionIsTheDirectReadLessTheRecordsExclude(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := c26Tree(t)
	ex := testRepo("c26x")
	ex.Exclude = []string{".git/*", "*.o"}
	a, err := h.CreateFromDir(ctx, ex, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := versioned(t, h, a.Version)
	samePaths(t, got, ".gitignore", "README", "src/main.c", "empty")
	if got["empty"] != filebundle.KindDirectory {
		t.Fatalf("empty: %v", got["empty"])
	}
	all, err := h.CreateFromDir(ctx, testRepo("c26a"), dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	samePaths(t, versioned(t, h, all.Version),
		".git/HEAD", ".git/objects", ".gitignore", "README", "src/main.c", "src/main.o", "build/x.o", "empty")
	if hx := hex.EncodeToString(a.Bundle.Bytes()); hx != c26NameExcluded {
		t.Errorf("C26 under exclude: bundle %s, pinned %s", hx, c26NameExcluded)
	}
	if hx := hex.EncodeToString(all.Bundle.Bytes()); hx != c26NameAll {
		t.Errorf("C26 with no exclude: bundle %s, pinned %s", hx, c26NameAll)
	}
}

// §13d.2: an empty directory is a path of the direct read, so a subtree
// pattern under it names nothing it holds and it stays; an exact pattern
// naming it leaves it out.
func TestRepos_AnEmptyDirectoryIsExcludedOnlyByAPatternMatchingItsPath(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.txt": "a", "cache/": "", "tmp/": ""})
	repo := testRepo("emptydirs")
	repo.Exclude = []string{"cache/*", "tmp"}
	c, err := h.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	samePaths(t, versioned(t, h, c.Version), "a.txt", "cache")
	// The lift says so itself, so its bundle name is the version's and a
	// sync of the unchanged directory makes no version.
	b, err := h.Lift(dir, repo.Exclude)
	if err != nil {
		t.Fatal(err)
	}
	if _, held := b.Entries["tmp"]; held || len(b.Entries) != 2 {
		t.Fatalf("the lift took %v", b.Entries)
	}
	s, err := h.SyncDir(ctx, repo, dir, nil, 2)
	if err != nil || !s.Unchanged {
		t.Fatalf("a sync of the unchanged directory: %+v %v", s, err)
	}
}

// §13d.2 [MUST NOT]: no selection of the committer's own. A git checkout's
// .gitignore and a build directory are versioned when the record does not
// exclude them.
func TestRepos_NoSelectionButTheRecordsIsApplied(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".gitignore": "build/\n*.log\n", "main.go": "package main", "notes.log": "x",
		"build/out.bin": "x", "target/debug/x": "x", "sub/node_modules/m.js": "m",
	})
	if _, err := exec.LookPath("git"); err == nil {
		if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, out)
		}
	}
	repo := testRepo("noown")
	repo.Exclude = []string{".git/*"}
	c, err := h.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	samePaths(t, versioned(t, h, c.Version),
		".gitignore", "main.go", "notes.log", "build/out.bin", "target/debug/x", "sub/node_modules/m.js")
}

// §13d.2: the prefix's system/revision config carries exactly the record's
// exclude, so a commit of what is bound under the prefix, put there by
// anyone, holds what a commit of the directory would.
func TestRepos_ThePrefixsRevisionConfigCarriesTheRecordsExclude(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.c": "a"})
	repo := testRepo("cfg")
	repo.Exclude = []string{"*.o"}
	if _, err := h.CreateFromDir(ctx, repo, dir, nil, 1); err != nil {
		t.Fatal(err)
	}
	prefix := VersionedPrefix(h.Me(), repo)
	e, err := h.Read(ctx, h.Me(), revision.ConfigPath(revision.PrefixHash(prefix)))
	if err != nil || e == nil {
		t.Fatalf("no config at the prefix: %v", err)
	}
	cfg, err := types.RevisionConfigDataFromEntity(*e)
	if err != nil || len(cfg.Exclude) != 1 || cfg.Exclude[0] != "*.o" {
		t.Fatalf("config %+v (%v)", cfg, err)
	}
	// Bind a directory that holds a .o under the prefix by the lift that
	// selects nothing, as any writer other than CommitDir might.
	other := t.TempDir()
	writeTree(t, other, map[string]string{"a.c": "a", "b.o": "obj"})
	b, err := filebundle.LiftDir(other, h.p.Store())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.BindBundle(ctx, repo, b.Entries); err != nil {
		t.Fatal(err)
	}
	c, err := h.Commit(ctx, repo.ID, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Unchanged {
		t.Fatalf("the commit made a version from a path the record excludes: %v", versioned(t, h, c.Version))
	}
	// A repository that excludes nothing writes no config.
	none := testRepo("nocfg")
	if _, err := h.CreateFromDir(ctx, none, dir, nil, 3); err != nil {
		t.Fatal(err)
	}
	if e, _ := h.Read(ctx, h.Me(), revision.ConfigPath(revision.PrefixHash(VersionedPrefix(h.Me(), none)))); e != nil {
		t.Fatal("a config was written for a repository that excludes nothing")
	}
}

// §13d.2: the record's patterns are §2.4's four forms, on write and on read,
// and a prefix that declares them ends with "/" (a config's prefix does).
func TestRepos_AnExcludeIsFourFormPatternsOnAPrefixEndingInASlash(t *testing.T) {
	r := testRepo("x")
	r.Exclude = []string{".git/*", "*.o", "Makefile", "*"}
	e, err := r.Entity()
	if err != nil {
		t.Fatal(err)
	}
	back, err := RepoFromEntity(e)
	if err != nil || strings.Join(back.Exclude, ",") != strings.Join(r.Exclude, ",") {
		t.Fatalf("round trip: %v %v", back.Exclude, err)
	}
	for _, p := range []string{"**", "a/**/b", "a*b", "*a*"} {
		r.Exclude = []string{p}
		if _, err := r.Entity(); !errors.Is(err, ErrBadExclude) {
			t.Errorf("write %q: %v, want ErrBadExclude", p, err)
		}
		bad, _ := encode(TypeRepo, map[string]any{"id": "x", "name": "n", "prefix": "wt/", "default_branch": "main", "exclude": []string{p}})
		if _, err := RepoFromEntity(bad); !errors.Is(err, ErrBadExclude) {
			t.Errorf("read %q: %v, want ErrBadExclude", p, err)
		}
	}
	bad, _ := encode(TypeRepo, map[string]any{"id": "x", "name": "n", "prefix": "wt/", "default_branch": "main", "exclude": "*.o"})
	if _, err := RepoFromEntity(bad); !errors.Is(err, ErrMalformed) {
		t.Errorf("exclude as text: %v, want ErrMalformed", err)
	}
	// Empty is absent: one record's bytes.
	r.Exclude = []string{}
	e1, _ := r.Entity()
	r.Exclude = nil
	e2, _ := r.Entity()
	if e1.ContentHash != e2.ContentHash {
		t.Error("an empty exclude encodes differently from an absent one")
	}
	noSlash := Repo{ID: "y", Name: "y", Prefix: "wt", DefaultBranch: "main", Exclude: []string{"*.o"}}
	if err := noSlash.CheckWritable(); !errors.Is(err, ErrBadExclude) {
		t.Errorf("exclude on prefix %q: %v, want ErrBadExclude", noSlash.Prefix, err)
	}
	// Am. 8 §13e.3: and a reader refuses one some other writer wrote.
	if e, err := noSlash.Entity(); err != nil {
		t.Fatal(err)
	} else if _, err := RepoFromEntity(e); !errors.Is(err, ErrBadExclude) {
		t.Errorf("read exclude on prefix %q: %v, want ErrBadExclude", noSlash.Prefix, err)
	}
	noSlash.Exclude = nil
	if e, err := noSlash.Entity(); err != nil {
		t.Fatal(err)
	} else if _, err := RepoFromEntity(e); err != nil {
		t.Errorf("a record without exclude is unchanged: %v", err)
	}
}

// §13d.2 [MAY]: a host proposes the record's exclude from a .gitignore,
// once, and says which lines no four-form pattern says.
func TestRepos_ProposeExcludeSaysWhatAGitignoreMeansExactlyAndNamesTheRest(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".git/HEAD":  "x",
		".gitignore": "# build\n*.o\n/target/\n/dist\ndocs/gen/\nnode_modules/\n!keep.o\n*.tmp.*\nfoo\n\n",
	})
	got, unsaid, err := ProposeExclude(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := ".git/*,*.o,target/*,dist,dist/*,docs/gen/*"
	if strings.Join(got, ",") != want {
		t.Errorf("proposed %v, want %s", got, want)
	}
	if strings.Join(unsaid, ",") != "node_modules/,!keep.o,*.tmp.*,foo" {
		t.Errorf("unsaid %v", unsaid)
	}
	for _, p := range got {
		if !revision.ValidExcludePattern(p) {
			t.Errorf("proposed %q, not a four-form pattern", p)
		}
	}
	if got, unsaid, err := ProposeExclude(t.TempDir()); err != nil || len(got) != 0 || len(unsaid) != 0 {
		t.Errorf("a plain empty directory: %v %v %v", got, unsaid, err)
	}
}

// ---------------------------------------------------------------------------
// Descent (C4)
// ---------------------------------------------------------------------------

func putVersion(t *testing.T, cs store.ContentStore, root string, parents ...hash.Hash) hash.Hash {
	t.Helper()
	raw, _ := ecf.Encode(root)
	re, _ := entity.NewEntity("test/root", raw)
	e, err := types.RevisionEntryData{Root: re.ContentHash, Parents: tree.SortedParents(parents)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(e); err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

func TestRepos_C4_AnOfferThatDoesNotDescendIsDifferentNotNewer(t *testing.T) {
	cs := store.NewMemoryContentStore()
	v0 := putVersion(t, cs, "r0")
	v1 := putVersion(t, cs, "r1", v0)
	v2 := putVersion(t, cs, "r2", v1)
	side := putVersion(t, cs, "side", v0)
	for _, c := range []struct {
		held, offered hash.Hash
		want          Offered
	}{
		{v1, v1, Held}, {v1, v2, Newer}, {v2, v1, AlreadyHeld}, {v2, side, Different}, {side, v2, Different},
	} {
		if got, _ := Judge(cs, c.held, c.offered); got != c.want {
			t.Errorf("held %s offered %s: %s, want %s", c.held, c.offered, got, c.want)
		}
		if got, _ := Judge(cs, c.held, c.offered); got.IsUpdate() != (c.want == Newer) {
			t.Errorf("IsUpdate for %s", got)
		}
	}
	// An offer whose history is not held past a version: cannot tell, never
	// different.
	ghost := someHash(t, "ghost")
	far := putVersion(t, cs, "far", ghost)
	if got, boundary := Judge(cs, v2, far); got != CannotTell || boundary.IsZero() {
		t.Fatalf("shallow: %s at %s", got, boundary)
	}
}

// ---------------------------------------------------------------------------
// Live: another peer reads the repository (§3.2, §4.1)
// ---------------------------------------------------------------------------

func TestRepos_AnotherPeerReadsTheRepositoryLiveAndItsBytesThroughTheFile(t *testing.T) {
	ctx := context.Background()
	a, b := newHost(t), newHost(t)
	link(t, b, a)
	dir := t.TempDir()
	big := strings.Repeat("0123456789abcdef", 3<<16) // 3 MiB: three canonical chunks
	writeTree(t, dir, map[string]string{"README.md": "hello", "data/big.bin": big, "bin/run+x": "#!/bin/sh\n"})
	repo := testRepo("live")
	made, err := a.CreateFromDir(ctx, repo, dir, str("first"), 1)
	if err != nil {
		t.Fatal(err)
	}

	// The catalog, the record, the head, the log — from a, read at b.
	_, rows, ok, err := b.Catalog(ctx, a.Me())
	if err != nil || !ok || len(rows) != 1 || rows[0].Entry.ID != "live" {
		t.Fatalf("catalog over the link: %+v %v %v", rows, ok, err)
	}
	got, err := b.RepoOf(ctx, a.Me(), repo.ID)
	if err != nil || got.Prefix != repo.Prefix {
		t.Fatalf("repo over the link: %+v %v", got, err)
	}
	head, err := b.Head(ctx, a.Me(), got)
	if err != nil || head != made.Version {
		t.Fatalf("head over the link %s (%v), want %s", head, err, made.Version)
	}
	view, ok, err := b.Log(ctx, a.Me(), repo.ID, nil)
	if err != nil || !ok || len(view.Entries) != 1 || view.Entries[0].Commit == nil || !view.Entries[0].Commit.MayNameTheAuthor() {
		t.Fatalf("log over the link: %+v %v %v", view, ok, err)
	}

	// The version's files, fetched from a: the same bundle name a computed.
	vf, err := b.FetchVersion(ctx, a.Me(), got, head)
	if err != nil {
		t.Fatal(err)
	}
	if vf.Bundle != made.Bundle || len(vf.Entries) != 3 {
		t.Fatalf("fetched bundle %s with %d entries, want %s", vf.Bundle, len(vf.Entries), made.Bundle)
	}
	if !vf.Entries["bin/run"].Executable {
		t.Fatal("the executable flag did not travel")
	}
	// A file's bytes, through the file.
	bigEntry := vf.Entries["data/big.bin"]
	bytesGot, err := b.FileBytes(ctx, a.Me(), got, "data/big.bin", bigEntry.Content)
	if err != nil {
		t.Fatal(err)
	}
	if string(bytesGot) != big {
		t.Fatalf("big.bin: %d bytes back, want %d", len(bytesGot), len(big))
	}

	// Step 3: a blob the path does not name is every hash missing, exactly
	// as one not held.
	readme := vf.Entries["README.md"]
	if _, err := b.FileBytes(ctx, a.Me(), got, "README.md", bigEntry.Content); !errors.Is(err, ErrBundle) {
		t.Fatalf("another file's blob at README.md: %v, want missing", err)
	}
	// Step 1: a path outside every listed repository is not found.
	params, _ := GetRequestData{BlobHash: readme.Content, Hashes: []hash.Hash{readme.Content}}.ToEntity()
	_, err = b.Exec(ctx, a.Me(), HandlerPattern, GetRequest, params, "/"+a.Me()+"/elsewhere/README.md")
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 404 {
		t.Fatalf("outside a repository: %v, want 404", err)
	}
}

// §3.3: a commit record is immutable once written. A record already bound
// at a version's key is never rewritten by a later message for that version.
func TestRepos_C25_ACommitRecordAlreadyBoundIsNeverRewritten(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	v := someHash(t, "v")
	first, err := h.annotate(ctx, v, str("first"), 1)
	if err != nil || first.IsZero() {
		t.Fatalf("first annotate: %s %v", first, err)
	}
	again, err := h.annotate(ctx, v, str("second"), 2)
	if err != nil || !again.IsZero() {
		t.Fatalf("second annotate wrote %s (%v)", again, err)
	}
	e, err := h.Read(ctx, h.Me(), CommitKey(v))
	if err != nil || e == nil || e.ContentHash != first {
		t.Fatalf("the record at the key is %v (%v), want the first", e, err)
	}
}

// CONTENT §4.4 steps 1 and 2 at the serve handler: a file entry bound
// outside every listed repository is not served, and a hash that is not the
// blob or one of its chunks is missing even at the right path.
func TestRepos_TheServeHandlerServesOnlyARepositorysFileAndOnlyItsOwnChunks(t *testing.T) {
	ctx := context.Background()
	a, b := newHost(t), newHost(t)
	link(t, b, a)
	dir := t.TempDir()
	big := strings.Repeat("fedcba9876543210", 3<<16)
	writeTree(t, dir, map[string]string{"small.txt": "small", "big.bin": big})
	repo := testRepo("srv")
	made, err := a.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	vf, err := ReadVersion(a.p.Store(), made.Version)
	if err != nil {
		t.Fatal(err)
	}
	small, bigE := vf.Entries["small.txt"], vf.Entries["big.bin"]
	be, _ := a.p.Store().Get(bigE.Content)
	bigBlob, err := decodeBlob(be)
	if err != nil || len(bigBlob) < 2 {
		t.Fatalf("big.bin has %d chunks (%v); the row needs more than one", len(bigBlob), err)
	}
	ask := func(path string, blob hash.Hash, hashes ...hash.Hash) (types.ContentGetResponseData, error) {
		params, _ := GetRequestData{BlobHash: blob, Hashes: hashes}.ToEntity()
		resp, err := b.Exec(ctx, a.Me(), HandlerPattern, GetRequest, params, path)
		if err != nil {
			return types.ContentGetResponseData{}, err
		}
		var res types.ContentGetResponseData
		res, err = types.ContentGetResponseDataFromEntity(resp.Result)
		return res, err
	}
	// Step 2: at small.txt, small's blob is served and big's chunk is not.
	res, err := ask(PrefixDir(a.Me(), repo)+"small.txt", small.Content, small.Content, bigBlob[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Found) != 1 || res.Found[0] != small.Content || len(res.Missing) != 1 || res.Missing[0] != bigBlob[0] {
		t.Fatalf("found %v missing %v: another blob's chunk was served through small.txt", res.Found, res.Missing)
	}
	// Step 1: the same file entry bound outside every repository is not found.
	entry, _ := small.Entity(entity.DefaultHashAlgorithm())
	if err := a.Put(ctx, "elsewhere/small.txt", entry); err != nil {
		t.Fatal(err)
	}
	_, err = ask("/"+a.Me()+"/elsewhere/small.txt", small.Content, small.Content)
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 404 {
		t.Fatalf("a file entry outside a repository: %v, want 404", err)
	}
}

func decodeBlob(e entity.Entity) ([]hash.Hash, error) {
	var b types.ContentBlobData
	if err := ecf.Decode(e.Data, &b); err != nil {
		return nil, err
	}
	return b.Chunks, nil
}

// The included-map binding (core §3.3): an answer whose map key is not its
// entity's hash is refused before anything in it is read.
func TestRepos_AnAnswerWhoseIncludedKeyIsNotItsHashIsRefused(t *testing.T) {
	good, _ := entity.NewEntity("test/x", []byte{0x01})
	other := someHash(t, "other")
	held := store.NewMemoryContentStore()
	if err := keepIncluded(held, map[hash.Hash]entity.Entity{good.ContentHash: good}); err != nil {
		t.Fatalf("a bound map refused: %v", err)
	}
	held = store.NewMemoryContentStore()
	if err := keepIncluded(held, map[hash.Hash]entity.Entity{other: good}); !errors.Is(err, ErrBundle) {
		t.Fatalf("a mis-keyed map: %v, want refused", err)
	}
	if _, ok := held.Get(other); ok {
		t.Fatal("a mis-keyed entity was held")
	}
	if _, ok := held.Get(good.ContentHash); ok {
		t.Fatal("an entity from a refused answer was held")
	}
}
