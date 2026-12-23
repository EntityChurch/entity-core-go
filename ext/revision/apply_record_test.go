package revision

// PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-
// NAMES-ITS-PREFIX §3f.3 (H-11 sharpened; arch -21-r G-20d-6 and G-20d-7):
// the `applying` record carries the absolute prefix, the version applied and
// `from`, so recovery at start completes it whatever its prefix's config;
// completing it is the peer's own act; and each binding is conditional, on
// first apply and on replay, so a live write that lands mid-apply survives.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// applying reads the apply record at system/revision/{ph}/applying.
func (f *autoVersionFixture) applying(t *testing.T, ph string) (types.RevisionApplyingData, bool) {
	t.Helper()
	rec, ok, err := readApplyRecord(applyWriter{get: f.li.Get, cs: f.cs}, ph)
	if err != nil {
		t.Fatalf("apply record: %v", err)
	}
	return rec, ok
}

// versionOf stores a version of the prefix whose trie binds exactly
// bindings, with the given parents.
func versionOf(t *testing.T, cs store.ContentStore, bindings map[string]hash.Hash, parents ...hash.Hash) hash.Hash {
	t.Helper()
	var bs []tree.Binding
	for p, h := range bindings {
		bs = append(bs, tree.Binding{Path: p, Hash: h})
	}
	root, err := tree.BuildTrie(cs, bs)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	vh, err := cs.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	return vh
}

// mergeSupplied runs a merge of v into prefix with v supplied in the same
// operation, as a pull's merge is (A-67 §1).
func mergeSupplied(t *testing.T, h *Handler, hctx *handler.HandlerContext, prefix string, v hash.Hash) *handler.Response {
	t.Helper()
	resp, err := h.merge(context.Background(), makeRequest(t, hctx, "merge",
		types.RevisionMergeParamsData{Prefix: prefix, RemoteVersion: v}), suppliedWhole(t, hctx.Store, v))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestRevApplyRecordCarriesItsPrefix — G-20d-6: under a prefix with NO
// revision config, an apply stopped midway leaves a record naming the
// absolute prefix, the version applied and from; the next start
// (AutoVersioner.Load) completes it, before any operation of the prefix.
// Before the record carried its prefix, recovery skipped it and left it "for
// the first transcription", and a system/tree get in between read the
// half-applied tree.
func TestRevApplyRecordCarriesItsPrefix(t *testing.T) {
	const n = 20
	for _, withFrom := range []bool{false, true} {
		t.Run(fmt.Sprintf("from=%v", withFrom), func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			hctx := newTestContextWithFixture(f)
			ph := f.prefixHash("data/")
			abs := resolvePrefix("data/", f.nsID)
			if _, ok := loadConfig(hctx, ph); ok {
				t.Fatal("rig: data/ must have no revision config")
			}

			var from hash.Hash
			if withFrom {
				v0, _ := remoteVersion(t, f, "base", 3, hash.Hash{})
				if resp := mergeSupplied(t, h, hctx, "data/", v0); resp.Status != 200 {
					t.Fatalf("rig: the first merge answered %d", resp.Status)
				}
				from = v0
			}
			v, added := remoteVersion(t, f, "remote", n, from, nonZero(from)...)
			applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
			ahctx := f.underApplier(t, hctx)
			resp := mergeSupplied(t, h, ahctx, "data/", v)
			applyStopHook = nil
			if resp.Status != 500 {
				t.Fatalf("the stopped merge answered %d, want 500", resp.Status)
			}
			rec, ok := f.applying(t, ph)
			if !ok {
				t.Fatal("no apply record after the stop")
			}
			if rec.Prefix != abs || rec.Version != v || rec.From != from || rec.Capability != ahctx.CallerCapability.ContentHash {
				t.Fatalf("the record is {prefix %q, version %s, from %s, capability %s}; want {%q, %s, %s, %s} (§3j.2: the capability the apply ran under)", rec.Prefix, rec.Version, rec.From, rec.Capability, abs, v, from, ahctx.CallerCapability.ContentHash)
			}

			// The next start: a fresh load of the same index.
			f.av.Load()
			if _, ok := f.applying(t, ph); ok {
				t.Fatal("the apply under a prefix with no config is still unfinished after the start; G-20d-6 completes it there")
			}
			if got, _ := f.head("data/"); got != v {
				t.Errorf("after recovery head is %s, want %s", got, v)
			}
			assertBound(t, f, "data/", added)
		})
	}
}

// suppliedWhole supplies v with every node and leaf of its trie, as a caller
// that carries a version carries what it binds (core -L Amendment 3 items 2
// and 5). The peer's own act needed only v; a caller's apply (§3j) needs all.
func suppliedWhole(t *testing.T, cs store.ContentStore, v hash.Hash) supplied {
	t.Helper()
	sup := supplied{v: {}}
	ve, ok := loadVersionFromStore(cs, v)
	if !ok {
		return sup
	}
	visited := map[hash.Hash]bool{}
	collectMissingTrie(cs, ve.Root, func(hash.Hash, bool) bool { return true }, nil, visited, nil)
	for n := range visited {
		sup[n] = struct{}{}
	}
	empty, err := tree.BuildTrie(cs, nil)
	if err != nil {
		t.Fatal(err)
	}
	added, _, _, _, err := tree.TrieDiff(cs, empty, ve.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range added {
		sup[l] = struct{}{}
	}
	return sup
}

// nonZero is the parents list of a version built on h: none when h is zero.
func nonZero(h hash.Hash) []hash.Hash {
	if h.IsZero() {
		return nil
	}
	return []hash.Hash{h}
}

// TestRevApplyCompletionRunsUnderTheApplysCapability — §3j.2 (replacing
// §3f.3's "the peer's own act"): completing an unfinished apply on the
// handler's road (a running peer, the next operation of the prefix) binds
// under the capability the apply ran under, never the later caller's, with
// the peer as author.
func TestRevApplyCompletionRunsUnderTheApplysCapability(t *testing.T) {
	const n = 10
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	h.SetAutoVersioner(f.av)
	hctx := newTestContextWithFixture(f)
	ph := f.prefixHash("data/")
	peerIdentity := f.identity.ContentHash
	hctx.LocalIdentityHash = peerIdentity

	v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
	ahctx := f.underApplier(t, hctx)
	applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
	if resp := mergeSupplied(t, h, ahctx, "data/", v); resp.Status != 500 {
		t.Fatalf("rig: the stopped merge answered %d, want 500", resp.Status)
	}
	applyStopHook = nil
	applier := ahctx.CallerCapability.ContentHash

	type seen struct {
		path            string
		author, capHash hash.Hash
		callerCap       hash.Hash
	}
	var got []seen
	f.notifying.AddNamedSyncHook("own-act-watch", func(evt store.TreeChangeEvent) *store.ConsumerResult {
		if evt.Context != nil && evt.Context.Operation == opRecoverApply {
			got = append(got, seen{evt.Path, evt.Context.AuthorHash, evt.Context.CapabilityHash, evt.Context.CallerCapabilityHash})
		}
		return nil
	})

	// A later caller, with its own identity and capability, reaches the prefix.
	later := *hctx
	later.Origin = handler.OriginRequest
	later.AuthorHash = hash.Hash{Digest: hash.ExtendDigest([32]byte{0x02})}
	later.CallerCapability = entity.Entity{Type: types.TypeCapToken, ContentHash: hash.Hash{Digest: hash.ExtendDigest([32]byte{0x03})}}
	if resp := h.settlePrefix(&later, resolvePrefix("data/", f.nsID)); resp != nil {
		t.Fatalf("completing the apply answered %d", resp.Status)
	}
	if len(got) == 0 {
		t.Fatal("rig: the completion wrote nothing under recover-apply")
	}
	if _, ok := f.applying(t, ph); ok {
		t.Fatal("the apply is still unfinished")
	}
	bindings := 0
	for _, s := range got {
		if s.author != peerIdentity {
			t.Errorf("a completion write is authored by %s, want the peer %s: it ran under the later caller", s.author, peerIdentity)
		}
		if s.capHash == later.CallerCapability.ContentHash || s.callerCap == later.CallerCapability.ContentHash {
			t.Errorf("a completion write at %s ran under the later caller's capability", s.path)
		}
		if strings.Contains(s.path, "/data/") {
			bindings++
			if s.capHash != applier {
				t.Errorf("the completion bound %s under %s, want the apply's capability %s (§3j.2)", s.path, s.capHash, applier)
			}
		}
	}
	if bindings == 0 {
		t.Fatal("rig: the completion bound nothing under data/")
	}
	if got, _ := f.head("data/"); got != v {
		t.Errorf("head is %s, want %s", got, v)
	}
	assertBound(t, f, "data/", added)
}

// TestRevApplyBindingIsConditional — G-20d-7: each binding binds path p only
// if p still holds what the transcription read from `from`'s trie, skips it
// if p already holds the target's value, and otherwise leaves the live write
// alone. Driven on first apply (a direct put lands between two bindings) and
// on replay (a put lands after the stop, before recovery), at an added path
// and at a changed one.
func TestRevApplyBindingIsConditional(t *testing.T) {
	for _, road := range []string{"first apply", "replay"} {
		t.Run(road, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			hctx := newTestContextWithFixture(f)
			ph := f.prefixHash("data/")
			doc := func(v string) hash.Hash { return f.putEntity(t, "", "app/doc", map[string]string{"v": v}) }

			// from binds a..e; the target changes c and e and adds f..j.
			base := map[string]hash.Hash{}
			for _, p := range []string{"a", "b", "c", "d", "e"} {
				base[p] = doc("base-" + p)
			}
			v0 := versionOf(t, f.cs, base)
			if resp := mergeSupplied(t, h, hctx, "data/", v0); resp.Status != 200 {
				t.Fatalf("rig: the first merge answered %d", resp.Status)
			}
			target := map[string]hash.Hash{}
			for p, x := range base {
				target[p] = x
			}
			target["c"], target["e"] = doc("target-c"), doc("target-e")
			for _, p := range []string{"f", "g", "h", "i", "j"} {
				target[p] = doc("target-" + p)
			}
			v1 := versionOf(t, f.cs, target, v0)

			// The steps are sorted: c e f g h i j. A live write lands at e
			// (changed) and at i (added) once the apply has bound c.
			live := map[string]hash.Hash{"e": doc("live-e"), "i": doc("live-i")}
			write := func() {
				for p, x := range live {
					if err := f.li.Set("data/"+p, x); err != nil {
						t.Fatal(err)
					}
				}
			}
			wrote := false
			applyStopHook = func(at string, i int) bool {
				if at != "bind" || i != 1 {
					return false
				}
				if road == "first apply" {
					write()
					wrote = true
					return false
				}
				return true // replay: stop after c
			}
			resp := mergeSupplied(t, h, f.underApplier(t, hctx), "data/", v1)
			applyStopHook = nil
			if road == "first apply" {
				if !wrote || resp.Status != 200 {
					t.Fatalf("rig: the merge answered %d (wrote=%v)", resp.Status, wrote)
				}
			} else {
				if resp.Status != 500 {
					t.Fatalf("rig: the stopped merge answered %d, want 500", resp.Status)
				}
				write()
				f.av.Load()
				if _, ok := f.applying(t, ph); ok {
					t.Fatal("the apply is still unfinished after the start")
				}
			}

			if got, _ := f.head("data/"); got != v1 {
				t.Errorf("head is %s, want %s", got, v1)
			}
			for p, want := range target {
				if lw, ok := live[p]; ok {
					want = lw
				}
				if got, ok := f.li.Get("data/" + p); !ok || got != want {
					what := "the target's value"
					if _, ok := live[p]; ok {
						what = "the live write, which the apply must not clobber"
					}
					t.Errorf("data/%s is %v (bound=%v), want %s (%s)", p, got, ok, want, what)
				}
			}
		})
	}
}

// TestRevApplyBindingIsConditionalInTheGap — REV-APPLY-CONDITION-IS-ATOMIC
// (3.21; A-16c-1): a live write that lands at path p after the apply has read
// p and found `from`'s value, and before it binds p, survives, and the next
// auto-version holds it. The seam is tried after each read: every path the
// apply binds, changed and added. TestRevApplyBindingIsConditional lands its
// write between two paths, where the read sees it; this lands it inside one
// path's read and write, the window the S5/5 lost write fell into: a put is
// not in the head section, so nothing orders it against an apply's bind.
// Red under mut_applyrw (a read-then-write bind), while
// TestRevApplyBindingIsConditional stays green under it.
func TestRevApplyBindingIsConditionalInTheGap(t *testing.T) {
	for _, at := range []string{"c", "e", "f", "g", "h", "i", "j"} { // every path the apply binds
		t.Run(at, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			hctx := newTestContextWithFixture(f)
			doc := func(v string) hash.Hash { return f.putEntity(t, "", "app/doc", map[string]string{"v": v}) }

			base := map[string]hash.Hash{}
			for _, p := range []string{"a", "b", "c", "d", "e"} {
				base[p] = doc("base-" + p)
			}
			v0 := versionOf(t, f.cs, base)
			if resp := mergeSupplied(t, h, hctx, "data/", v0); resp.Status != 200 {
				t.Fatalf("rig: the first merge answered %d", resp.Status)
			}
			target := map[string]hash.Hash{}
			for p, x := range base {
				target[p] = x
			}
			target["c"], target["e"] = doc("target-c"), doc("target-e")
			for _, p := range []string{"f", "g", "h", "i", "j"} {
				target[p] = doc("target-" + p)
			}
			v1 := versionOf(t, f.cs, target, v0)

			live := doc("live-" + at)
			wrote := false
			applyGapHook = func(p string) {
				if !wrote && strings.HasSuffix(p, "data/"+at) {
					if err := f.li.Set("data/"+at, live); err != nil {
						t.Fatal(err)
					}
					wrote = true
				}
			}
			resp := mergeSupplied(t, h, f.underApplier(t, hctx), "data/", v1)
			applyGapHook = nil
			if !wrote || resp.Status != 200 {
				t.Fatalf("rig: the merge answered %d (wrote=%v)", resp.Status, wrote)
			}
			if got, ok := f.li.Get("data/" + at); !ok || got != live {
				t.Fatalf("data/%s is %v (bound=%v), want the live write %s: the apply clobbered a write that landed after its read", at, got, ok, live)
			}
			// The next auto-version holds it.
			f.enableTracking(t, "data/")
			f.enableAutoVersion(t, "data/", nil)
			f.putEntity(t, "data/next", "app/doc", map[string]string{"v": "next"})
			next, _ := f.head("data/")
			if next == v1 {
				t.Fatal("rig: the put after the apply made no auto-version")
			}
			ne, _ := loadVersionFromStore(f.cs, next)
			if got, found, err := tree.TrieGet(f.cs, ne.Root, at); err != nil || !found || got != live {
				t.Errorf("the next auto-version binds data/%s to %v (found=%v, %v), want the live write %s", at, got, found, err, live)
			}
		})
	}
}

// TestRevCheckoutLeavesALiveWrite — REV-CHECKOUT-LEAVES-A-LIVE-WRITE
// (FOLLOWING §25.5, A-16j-2): the seam of
// TestRevApplyBindingIsConditionalInTheGap inside a checkout. A put that lands
// at a path after the checkout has read it and before it binds it stands, at
// a changed path and at a removed one. Red under an unconditional checkout
// bind (bindMerged / removeUnlessReserved, as before A-16j-2).
func TestRevCheckoutLeavesALiveWrite(t *testing.T) {
	for _, at := range []string{"e", "i"} { // a changed path, a removed one
		t.Run(at, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			hctx := newTestContextWithFixture(f)
			doc := func(v string) hash.Hash { return f.putEntity(t, "", "app/doc", map[string]string{"v": v}) }

			base := map[string]hash.Hash{}
			for _, p := range []string{"a", "b", "c", "d", "e"} {
				base[p] = doc("base-" + p)
			}
			v0 := versionOf(t, f.cs, base)
			if resp := mergeSupplied(t, h, hctx, "data/", v0); resp.Status != 200 {
				t.Fatalf("rig: the first merge answered %d", resp.Status)
			}
			later := map[string]hash.Hash{}
			for p, x := range base {
				later[p] = x
			}
			later["c"], later["e"] = doc("later-c"), doc("later-e")
			for _, p := range []string{"f", "g", "h", "i", "j"} {
				later[p] = doc("later-" + p)
			}
			v1 := versionOf(t, f.cs, later, v0)
			if resp := mergeSupplied(t, h, hctx, "data/", v1); resp.Status != 200 {
				t.Fatalf("rig: the second merge answered %d", resp.Status)
			}

			live := doc("live-" + at)
			wrote := false
			applyGapHook = func(p string) {
				if !wrote && strings.HasSuffix(p, "data/"+at) {
					if err := f.li.Set("data/"+at, live); err != nil {
						t.Fatal(err)
					}
					wrote = true
				}
			}
			resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "checkout", types.RevisionCheckoutParamsData{Prefix: "data/", Version: v0}))
			applyGapHook = nil
			if err != nil || resp.Status != 200 || !wrote {
				t.Fatalf("rig: the checkout answered %v, %v (wrote=%v)", resp, err, wrote)
			}
			if got, ok := f.li.Get("data/" + at); !ok || got != live {
				t.Errorf("data/%s is %v (bound=%v), want the live write %s: the checkout clobbered a write that landed after its read", at, got, ok, live)
			}
			// Control: every other path is the checkout's target.
			for _, p := range []string{"c", "j"} {
				got, ok := f.li.Get("data/" + p)
				if want, in := base[p]; in {
					if !ok || got != want {
						t.Errorf("control: data/%s is %v (bound=%v), want v0's %s", p, got, ok, want)
					}
				} else if ok {
					t.Errorf("control: data/%s is still bound (%v); v0 does not bind it", p, got)
				}
			}
		})
	}
}
