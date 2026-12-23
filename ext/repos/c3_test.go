package repos

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	"go.entitychurch.org/entity-core-go/ext/revision"
	"go.entitychurch.org/entity-core-go/ext/revision/follow"
	"go.entitychurch.org/entity-core-go/ext/subscription"
)

// newFollowingHost is newHost with what a standing follow composes (an
// inbox, continuations, subscriptions and their delivery), so two hosts can
// follow each other's repository over TCP.
func newFollowingHost(t *testing.T) *Host {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	rt := tree.NewRootTracker(cs, "", nil)
	engine := subscription.NewEngine(cs, li, nil)
	engineCtx, cancelEngine := context.WithCancel(context.Background())
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithRootTracker(rt),
		peer.WithNamedSyncHook("tree/root-tracker", rt.OnTreeChange),
		peer.WithNamedSyncHook("subscription/notification", engine.OnTreeChange),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler("system/subscription", subscription.NewHandler(engine)),
		peer.WithHandler("system/revision", revision.NewHandler()),
		peer.WithHandler(HandlerPattern, NewHandler()),
	)
	if err != nil {
		t.Fatal(err)
	}
	rt.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	rt.SetLocationIndex(p.LocationIndex())
	rt.Load()
	engine.SetLocationIndex(p.LocationIndex())
	engine.Deliver = subscription.MakeDeliveryFunc(p.Keypair(), p.Identity(), p.Store(), p.LocationIndex(), p.Dispatcher())
	engine.Load(p.PeerID())
	engine.StartDelivery(engineCtx)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(ctx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready")
	}
	t.Cleanup(func() {
		cancel()
		stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = engine.Stop(stopCtx)
		cancelEngine()
		_ = p.Close()
	})
	return On(p)
}

// prefixHead is the prefix's revision head, which a follow's merge moves.
func (h *Host) prefixHead(t *testing.T, repo Repo) hash.Hash {
	t.Helper()
	v, err := h.head(context.Background(), VersionedPrefix(h.Me(), repo))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// waitOneHead waits until a and b hold one head for repo and it stays put
// for a while, and returns it.
func waitOneHead(t *testing.T, a, b *Host, repo Repo, what string) hash.Hash {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var stable hash.Hash
	var since time.Time
	for {
		ha, hb := a.prefixHead(t, repo), b.prefixHead(t, repo)
		switch {
		case ha != hb || ha.IsZero():
			stable = hash.Hash{}
		case ha != stable:
			stable, since = ha, time.Now()
		case time.Since(since) > time.Second:
			return stable
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no one head in 20s: %s %s", what, ha, hb)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func startFollow(t *testing.T, follower, followed *Host, repo Repo) {
	t.Helper()
	if err := follower.p.RegisterRemote(followed.p.PeerID(), followed.p.Addr().String()); err != nil {
		t.Fatal(err)
	}
	f, err := follow.Start(context.Background(), follower.p, follow.Spec{
		Name:               "repo-" + string(repo.ID),
		Prefix:             repo.Prefix,
		Remote:             followed.p.PeerID(),
		Strategy:           "keep-both",
		DeletionResolution: "preserve-on-conflict",
	})
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	t.Cleanup(func() { _ = f.Stop(context.Background()) })
}

// C3 (§2.1; EXTENSION-REVISION §7.2): two peers that follow each other on
// one repository and each commit with a message reach one version. The
// commit records are beside the prefix, never in it, so writing them moves
// no head and the two merges of one pair of heads are one version. Each
// author's record is found from the version hash and the author alone (C1),
// and the version both peers end at holds both edits. Then the same two
// edits in two orders: one root under two histories, one version.
//
// ⚠ Not the storm's row: with FOLLOWING Am. 10 turned off it stays green
// (3 of 3), because two peers merging one same-root pair mint one version
// either way; the storm needs stale re-merges, which REV-SAME-ROOT-STALE
// builds directly. Red under: a committer's own selection; a message file
// committed inside the prefix.
//
// Each directory is rewritten to the merged content before phase 2, as a
// host that writes the head to disk would. A directory left stale and then
// committed is C27 (base_test.go): it goes in by a merge from its base.
func TestRepos_C3_TwoPeersFollowingEachOtherAndWritingCommitRecordsReachOneVersion(t *testing.T) {
	ctx := context.Background()
	a, b := newFollowingHost(t), newFollowingHost(t)
	repo := testRepo("c3")
	repo.Exclude = []string{"*.o"}
	dirA, dirB := t.TempDir(), t.TempDir()
	for _, d := range []string{dirA, dirB} {
		writeTree(t, d, map[string]string{"f.txt": "f0", "g.txt": "g0", "README": "c3"})
	}
	// One directory under one exclude on two peers: one root, and with no
	// parents one version (C10's half that needs no bundle).
	ca, err := a.CreateFromDir(ctx, repo, dirA, str("start at a"), 1)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := b.CreateFromDir(ctx, repo, dirB, str("start at b"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Version != cb.Version {
		t.Fatalf("one directory, two first versions: %s %s", ca.Version, cb.Version)
	}
	startFollow(t, a, b, repo)
	startFollow(t, b, a, repo)

	// Concurrent edits of different files, each with a message.
	if err := os.WriteFile(filepath.Join(dirA, "f.txt"), []byte("f1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "g.txt"), []byte("g1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "g.o"), []byte("obj"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	var va, vb DirCommitted
	go func() { var err error; va, err = a.CommitDir(ctx, repo.ID, dirA, str("a edits f"), 2); done <- err }()
	go func() { var err error; vb, err = b.CommitDir(ctx, repo.ID, dirB, str("b edits g"), 2); done <- err }()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}

	x := waitOneHead(t, a, b, repo, "after both commits")
	// The one version holds both edits: a's f.txt and b's g.txt, by blob.
	// (A follow converges records; the bytes are a second leg, F-14.)
	vx, err := ReadVersion(a.p.Store(), x)
	if err != nil {
		t.Fatal(err)
	}
	fa, err := ReadVersion(a.p.Store(), va.Version)
	if err != nil {
		t.Fatal(err)
	}
	gb, err := ReadVersion(b.p.Store(), vb.Version)
	if err != nil {
		t.Fatal(err)
	}
	if vx.Entries["f.txt"].Content != fa.Entries["f.txt"].Content || vx.Entries["g.txt"].Content != gb.Entries["g.txt"].Content {
		t.Fatalf("the one version does not hold both edits: %v", vx.Entries)
	}
	samePaths(t, versioned(t, a, x), "f.txt", "g.txt", "README")

	// Each record is under its author, at the version it describes, and
	// neither is in the version.
	for _, c := range []struct {
		h       *Host
		v       DirCommitted
		message string
	}{{a, va, "a edits f"}, {b, vb, "b edits g"}} {
		if c.v.Unchanged || c.v.Commit.IsZero() {
			t.Fatalf("%s: no record: %+v", c.message, c.v)
		}
		got, err := a.Read(ctx, c.h.Me(), CommitKey(c.v.Version))
		if err != nil || got == nil || got.ContentHash != c.v.Commit {
			t.Fatalf("%s: the record at its key is %v (%v)", c.message, got, err)
		}
	}
	if va.Version == vb.Version || va.Version == x || vb.Version == x {
		t.Fatalf("expected two content versions and a merge: a %s b %s x %s", va.Version, vb.Version, x)
	}

	// What a reader asks (§3.2: the default branch, never the log) is the
	// one version too, at both publishers.
	for _, h := range []*Host{a, b} {
		if br, err := h.Head(ctx, h.Me(), repo); err != nil || br != x {
			t.Fatalf("%s's default branch names %s (%v), the prefix's head %s", h.Me(), br, err, x)
		}
	}
	// Settled: nothing more is minted while nobody writes.
	time.Sleep(1500 * time.Millisecond)
	if ha, hb := a.prefixHead(t, repo), b.prefixHead(t, repo); ha != x || hb != x {
		t.Fatalf("the head moved after settling: %s %s, was %s", ha, hb, x)
	}

	// The same two edits made in two orders: two histories with one root,
	// each commit with its own message (FOLLOWING Am. 10 §21.3, reached
	// through a repository). Both peers end at one version holding the one
	// content, and it stays put.
	for _, d := range []string{dirA, dirB} {
		writeTree(t, d, map[string]string{"f.txt": "f1", "g.txt": "g1", "README": "c3"})
	}
	order := func(h *Host, dir string, first, second [2]string, done chan<- error) {
		for i, e := range [][2]string{first, second} {
			if err := os.WriteFile(filepath.Join(dir, e[0]), []byte(e[1]), 0o644); err != nil {
				done <- err
				return
			}
			if _, err := h.CommitDir(ctx, repo.ID, dir, str(h.Me()[:6]+" edit "+e[0]), uint64(10+i)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}
	go order(a, dirA, [2]string{"f.txt", "f2"}, [2]string{"g.txt", "g2"}, done)
	go order(b, dirB, [2]string{"g.txt", "g2"}, [2]string{"f.txt", "f2"}, done)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	y := waitOneHead(t, a, b, repo, "after the same edits in two orders")
	vy, err := ReadVersion(a.p.Store(), y)
	if err != nil {
		t.Fatal(err)
	}
	ha, err := a.Lift(dirA, repo.Exclude)
	if err != nil {
		t.Fatal(err)
	}
	if vy.Bundle != ha.Name {
		t.Fatalf("the one version is not the one content: %v", vy.Entries)
	}
	time.Sleep(1500 * time.Millisecond)
	if ha, hb := a.prefixHead(t, repo), b.prefixHead(t, repo); ha != y || hb != y {
		t.Fatalf("the head moved after settling: %s %s, was %s", ha, hb, y)
	}
}
