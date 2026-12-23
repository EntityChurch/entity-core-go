package tree

// A-67 / core -L, TREE merge rows (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3 §1, §3, §12.3; entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
// L1-L3). Built 2026-11-20; these left the `holes` tag when they went green.
// The rig is a67_rig_test.go's.

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// shape renders a response as status, code and message with every named hash
// replaced by a placeholder, so "held" and "not held" requests that differ only
// in the hash they name compare equal exactly when the answer is the same.
func shape(t *testing.T, resp *handler.Response, names ...hash.Hash) string {
	t.Helper()
	code, msg := "", ""
	if resp.Result.Type == types.TypeError {
		if ed, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			code, msg = ed.Code, ed.Message
		}
	}
	for _, n := range names {
		msg = strings.ReplaceAll(msg, n.String(), "<H>")
	}
	return fmt.Sprintf("%d|%s|%s", resp.Status, code, msg)
}

// envelopeNaming builds an extract-shaped envelope whose trie binds rel to h,
// carrying the trie nodes only — never the entity h names unless withLeaf.
func envelopeNaming(t *testing.T, rel string, h hash.Hash, leaf *entity.Entity) cbor.RawMessage {
	t.Helper()
	scratch := store.NewMemoryContentStore()
	if leaf != nil {
		scratch.Put(*leaf)
	}
	root, err := BuildTrie(scratch, []Binding{{Path: rel, Hash: h}})
	if err != nil {
		t.Fatal(err)
	}
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	included := make(map[hash.Hash]entity.Entity)
	CollectTrieEntitiesExcept(scratch, root, nil, included)
	if leaf == nil {
		if _, carried := included[h]; carried {
			t.Fatal("rig: the envelope must not carry the named entity")
		}
	}
	envEnt, _ := (entity.Envelope{Root: snapEnt, Included: included}).ToEntity()
	raw, err := ecf.Encode(envEnt)
	if err != nil {
		t.Fatal(err)
	}
	return cbor.RawMessage(raw)
}

// TestHoleA67_TreeMergeEnvelopeLeafNotSupplied — EXTENSION-TREE §5.4 merge,
// source_envelope (A-67 §1 row 1; -L L1, L3).
//
// The hole: merge binds every leaf hash of the caller's trie after only a
// `put` check at the target, so a caller with put/merge on test/* binds H(X),
// which it never supplied and cannot read, at test/a/stolen and then reads it
// with tree:get. Holding X is the only thing that made the binding resolve.
//
// What the fix must make true: a leaf hash is admitted only if its entity is
// in the envelope (supplied), already bound at its target, or readable at
// source_prefix + its path. Otherwise 403, nothing bound, and the answer is
// the same as for a leaf naming a hash the peer does not hold (the road does
// not depend on what the peer holds). With X carried, the merge succeeds.
func TestHoleA67_TreeMergeEnvelopeLeafNotSupplied(t *testing.T) {
	r := newA67Rig(t)
	r.control(t)
	caller := r.capOn("get", "put", "merge")

	merge := func(env cbor.RawMessage) *handler.Response {
		p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "test/a/"}.ToEntity()
		return r.do(t, "merge", p, caller, nil, nil)
	}

	held := merge(envelopeNaming(t, "stolen", r.x.ContentHash, nil))
	if got, ok := r.li.Get("test/a/stolen"); ok && got == r.x.ContentHash {
		t.Errorf("merge bound H(X), never supplied and unreadable by the caller, at test/a/stolen (status %d)", held.Status)
	}
	if held.Status != 403 {
		t.Errorf("merge naming an unsupplied, unreadable leaf: got %d, want 403", held.Status)
	}
	notHeld := merge(envelopeNaming(t, "stolen", r.absent.ContentHash, nil))
	if a, b := shape(t, held, r.x.ContentHash), shape(t, notHeld, r.absent.ContentHash); a != b {
		t.Errorf("held-but-unreadable answers %q, not-held answers %q: they must be identical", a, b)
	}

	// Control: the same merge carrying the leaf is admitted (supplied).
	own := makeEntity(t, "test/doc", "the caller's own bytes")
	if resp := merge(envelopeNaming(t, "mine", own.ContentHash, &own)); resp.Status != 200 {
		t.Errorf("control: a merge whose leaf is carried must succeed, got %d", resp.Status)
	}
}

// TestHoleA67_TreeMergeSourceHeldSnapshot — EXTENSION-TREE §5.4 merge,
// `source` (A-67 §1 row 2; §7 row "merge, source").
//
// The hole: `source` is resolved with content_store.get and its trie's leaves
// are bound after only a put check. A snapshot this peer holds for someone
// else (here: one naming private/note → H(X)) is merged into test/a/ by a
// caller who could never read it, binding H(X) where the caller can read it.
//
// What the fix must make true: the snapshot is admitted only if readable (a
// version root in a prefix history the caller may read, or an extract the
// caller could run now) or supplied. Otherwise 404 snapshot_not_found, the
// same as a source the peer does not hold; nothing bound.
func TestHoleA67_TreeMergeSourceHeldSnapshot(t *testing.T) {
	r := newA67Rig(t)
	r.control(t)
	caller := r.capOn("get", "put", "merge")

	// A snapshot the peer holds, built over a binding the caller cannot read.
	root, err := BuildTrie(r.cs, []Binding{{Path: "note", Hash: r.x.ContentHash}})
	if err != nil {
		t.Fatal(err)
	}
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	heldSnap, _ := r.cs.Put(snapEnt)
	absentSnap, _ := types.SnapshotData{Root: r.absent.ContentHash}.ToEntity()

	merge := func(src hash.Hash) *handler.Response {
		p, _ := types.MergeRequestData{Source: src, TargetPrefix: "test/a/"}.ToEntity()
		return r.do(t, "merge", p, caller, nil, nil)
	}
	held := merge(heldSnap)
	if got, ok := r.li.Get("test/a/note"); ok && got == r.x.ContentHash {
		t.Errorf("merge of a held, unreadable snapshot bound H(X) at test/a/note (status %d)", held.Status)
	}
	notHeld := merge(absentSnap.ContentHash)
	if notHeld.Status != 404 {
		t.Fatalf("rig: a source not held must be 404, got %d", notHeld.Status)
	}
	if a, b := shape(t, held, heldSnap), shape(t, notHeld, absentSnap.ContentHash); a != b {
		t.Errorf("held-but-unreadable source answers %q, not-held answers %q: they must be identical", a, b)
	}
}

// TestHoleA67_TreeMergeConflictExistingHash — EXTENSION-TREE §5.1/§5.4 merge
// conflict `existing_hash` (A-67 §3 row 1; §7 row "conflict / CAS,
// write-only").
//
// The hole: a caller holding put/merge but not get at test/* learns the hash
// bound at test/a/doc from the conflict's existing_hash: a hash it may not
// read, handed to it by the peer.
//
// What the fix must make true: existing_hash is reported only when a `get` of
// the target by the caller would pass; otherwise the conflict carries
// incoming_hash and resolution only.
func TestHoleA67_TreeMergeConflictExistingHash(t *testing.T) {
	r := newA67Rig(t)
	other := makeEntity(t, "test/doc", "bound by someone else")
	r.cs.Put(other)
	r.li.Set("test/a/doc", other.ContentHash)

	mine := makeEntity(t, "test/doc", "the write-only caller's bytes")
	p, _ := types.MergeRequestData{SourceEnvelope: envelopeNaming(t, "doc", mine.ContentHash, &mine), TargetPrefix: "test/a/"}.ToEntity()
	resp := r.do(t, "merge", p, r.capOn("put", "merge"), nil, nil)
	if resp.Status != 200 {
		t.Fatalf("merge: got %d, want 200", resp.Status)
	}
	res, err := types.MergeResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := res.Conflicts["test/a/doc"]
	if !ok {
		t.Fatalf("rig: expected a conflict at test/a/doc, got %v", res.Conflicts)
	}
	if !c.ExistingHash.IsZero() {
		t.Errorf("a write-only caller was told existing_hash %s at a path it may not get", c.ExistingHash.String())
	}
}

// TestA67_MergeSourceAdmittedFromSourcePrefix — the merge `source` row as
// A-67 DRAFT 3 Amendment 1 §13.1 narrows it: a snapshot named by hash alone
// is admitted only when source_prefix names an anchor the caller may get
// under and the snapshot is that prefix's current snapshot for the caller.
// The withdrawn arm — a version root reachable from a reference of the
// prefix's history (here a tag) — now answers as not held: a merge from a
// version is REVISION `merge`. Without source_prefix the same request has no
// anchor and answers as not held.
func TestA67_MergeSourceAdmittedFromSourcePrefix(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "put", "merge")
	merge := func(src hash.Hash, sp, tp string) *handler.Response {
		p, _ := types.MergeRequestData{Source: src, SourcePrefix: sp, TargetPrefix: tp}.ToEntity()
		return r.do(t, "merge", p, caller, nil, nil)
	}
	snapOf := func(bs []Binding) hash.Hash {
		root, err := BuildTrie(r.cs, bs)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := types.SnapshotData{Root: root}.ToEntity()
		h, _ := r.cs.Put(e)
		return h
	}

	// Current snapshot of test/s/.
	cur := makeEntity(t, "test/doc", "current under test/s/")
	r.cs.Put(cur)
	r.li.Set("test/s/one", cur.ContentHash)
	curSnap := snapOf([]Binding{{Path: "one", Hash: cur.ContentHash}})
	if resp := merge(curSnap, "", "test/t/"); resp.Status != 404 {
		t.Errorf("no source_prefix: got %d, want 404 (no anchor, not supplied)", resp.Status)
	}
	if resp := merge(curSnap, "test/s/", "test/t/"); resp.Status != 200 {
		t.Fatalf("the anchor's current snapshot: got %d, want 200", resp.Status)
	}
	if got, ok := r.li.Get("test/t/one"); !ok || got != cur.ContentHash {
		t.Errorf("the admitted snapshot's leaf was not bound at test/t/one")
	}

	// An older version of test/h/, kept by a tag only; the binding has since moved.
	old := makeEntity(t, "test/doc", "old under test/h/")
	r.cs.Put(old)
	oldRoot, _ := BuildTrie(r.cs, []Binding{{Path: "one", Hash: old.ContentHash}})
	ver, _ := types.RevisionEntryData{Root: oldRoot}.ToEntity()
	vh, _ := r.cs.Put(ver)
	abs := resolveAbsolutePrefix("test/h/", string(r.pid))
	r.li.Set(strings.TrimSuffix(revisionHeadPath(abs), "head")+"tags/v1", vh)
	moved := makeEntity(t, "test/doc", "new under test/h/")
	r.cs.Put(moved)
	r.li.Set("test/h/one", moved.ContentHash)
	oldSnap := snapOf([]Binding{{Path: "one", Hash: old.ContentHash}})
	absentSnap, _ := types.SnapshotData{Root: r.absent.ContentHash}.ToEntity()
	tagged := merge(oldSnap, "test/h/", "test/u/")
	unheld := merge(absentSnap.ContentHash, "test/h/", "test/u/")
	if a, b := shape(t, tagged, oldSnap), shape(t, unheld, absentSnap.ContentHash); a != b || tagged.Status != 404 {
		t.Errorf("a version root reachable from a tag answers %q, an unheld snapshot %q: want both 404 snapshot_not_found (the version arm is withdrawn)", a, b)
	}
	if _, ok := r.li.Get("test/u/one"); ok {
		t.Errorf("the tagged version's leaf was bound at test/u/one through the withdrawn arm")
	}

	// The same version kept only by a remote-tracking reference of test/r/.
	// remotes/* is an anchor of the history (core -L Amendment 3), but TREE
	// merge admits no version at all (ext §13.1: "a merge from a version is
	// REVISION merge"), so it answers as the tag arm does.
	absR := resolveAbsolutePrefix("test/r/", string(r.pid))
	r.li.Set(strings.TrimSuffix(revisionHeadPath(absR), "head")+"remotes/origin", vh)
	if resp := merge(oldSnap, "test/r/", "test/w/"); resp.Status != 404 {
		t.Errorf("a version root reachable from a remote-tracking reference: got %d, want 404 (the version arm is withdrawn)", resp.Status)
	}

	// The same old snapshot anchored at a prefix whose history does not keep it.
	if resp := merge(oldSnap, "test/s/", "test/v/"); resp.Status != 404 {
		t.Errorf("a snapshot the anchor's history does not reach: got %d, want 404", resp.Status)
	}
}

// revisionHeadPath and resolveAbsolutePrefix lay out EXTENSION-REVISION §3.1's
// reference paths for the merge rows above, which plant a tag and a
// remote-tracking reference to show that TREE merge admits no version. TREE
// itself no longer reads REVISION state: its one reader was extract `since`,
// withdrawn in TREE v3.15 (4.19 §6.1).
func revisionHeadPath(absPrefix string) string {
	data, _ := ecf.Encode(absPrefix)
	h, _ := hash.Compute("system/tree/path", cbor.RawMessage(data))
	return "system/revision/" + hex.EncodeToString(h.Bytes()) + "/head"
}

func resolveAbsolutePrefix(prefix, localPeerID string) string {
	if strings.HasPrefix(prefix, "/") {
		return prefix
	}
	return "/" + localPeerID + "/" + prefix
}
