package revision

import (
	"fmt"
	"math/rand"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// FOLLOWING Am. 10 §21.7's in-process rows. Each peer is its own store; the
// fixture is built identically in each, so one version is one hash at every
// peer, as it is between two real peers that exchanged them.

// sameRootFixture builds, in p: base (f=0); a (f=1, parent base); b0 (f=1,
// parent b00 where b00 is f=7 on base); b1 (f=9, parent b0); b (f=1, parent
// b1); c (f=1, parent c0 where c0 is f=5 on base). a, b0, b and c are content
// versions with one root, f=1, and b descends from b0.
type sameRootFixture struct {
	base, a, b0, b1, b, c hash.Hash
}

func buildSameRoot(t *testing.T, p *rulePeer) sameRootFixture {
	t.Helper()
	doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
	f := func(v string) map[string]hash.Hash { return map[string]hash.Hash{"f": doc(v)} }
	var x sameRootFixture
	x.base = p.version(t, f("0"))
	x.a = p.version(t, f("1"), x.base)
	b00 := p.version(t, f("7"), x.base)
	x.b0 = p.version(t, f("1"), b00)
	x.b1 = p.version(t, f("9"), x.b0)
	x.b = p.version(t, f("1"), x.b1)
	c0 := p.version(t, f("5"), x.base)
	x.c = p.version(t, f("1"), c0)
	return x
}

// crossLinkOf is the derived version {root, sorted(parents), derived: true}
// (EXTENSION-REVISION 4.0 §2.1, §3.6), stored at p.
func crossLinkOf(t *testing.T, p *rulePeer, root hash.Hash, parents ...hash.Hash) hash.Hash {
	t.Helper()
	e, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents), Derived: true}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.hctx.Store.Put(e); err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

func rootOf(t *testing.T, p *rulePeer, v hash.Hash) hash.Hash {
	t.Helper()
	ver, ok := loadVersion(p.hctx, v)
	if !ok {
		t.Fatalf("%s not held", v)
	}
	return ver.Root
}

func headOf(p *rulePeer) hash.Hash {
	h, _ := p.hctx.LocationIndex.Get(headPath(testPH(p.hctx, "data/")))
	return h
}

// isAncestor reports whether anc is an ancestor of (or is) v.
func isAncestor(p *rulePeer, anc, v hash.Hash) bool {
	rel, _ := checkRelationship(p.hctx.Store, anc, v)
	return rel == relBehind || rel == relInSync
}

// mergeFrom sets nothing but merges theirs into p's current head.
func mergeInto(t *testing.T, p *rulePeer, theirs hash.Hash) types.RevisionMergeResultData {
	t.Helper()
	_, res := p.merge(t, headOf(p), theirs, types.RevisionMergeParamsData{})
	return res
}

// REV-SAME-ROOT-ONE-CROSS-LINK and REV-SAME-ROOT-KEEPS-LINEAGE (4.0,
// restated): two peers at writing heads a and b, one root, neither
// descending. A merge each way leaves both heads at {root, sorted[a, b],
// derived: true}, one hash, answering merged; the next merge each way is in
// sync; and a and b are both under head at both peers. Mutations:
// a cross-link of the two heads themselves (the storm's mint, which this
// fixture's first merge cannot tell apart, so the STALE row carries it), and
// max(local, remote) → red here.
func TestSameRoot_OneCrossLinkAtBothPeersAndEveryLineageKept(t *testing.T) {
	pa, pb := newRulePeer(), newRulePeer()
	xa, xb := buildSameRoot(t, pa), buildSameRoot(t, pb)
	if xa != xb {
		t.Fatal("setup: the two peers' fixtures differ")
	}
	root := rootOf(t, pa, xa.a)
	want := crossLinkOf(t, pa, root, xa.a, xa.b)

	_, ra := pa.merge(t, xa.a, xa.b, types.RevisionMergeParamsData{})
	_, rb := pb.merge(t, xb.b, xb.a, types.RevisionMergeParamsData{})
	if ra.Status != "merged" || rb.Status != "merged" {
		t.Fatalf("statuses %q, %q; want merged both", ra.Status, rb.Status)
	}
	if ra.Version != want || rb.Version != want || headOf(pa) != want || headOf(pb) != want {
		t.Fatalf("heads %s, %s (answers %s, %s); want both {root, sorted[a, b], derived: true} = %s", headOf(pa), headOf(pb), ra.Version, rb.Version, want)
	}
	for _, p := range []*rulePeer{pa, pb} {
		for _, v := range []hash.Hash{xa.a, xa.b} {
			if !isAncestor(p, v, headOf(p)) {
				t.Fatalf("KEEPS-LINEAGE: %s is not under head %s", v, headOf(p))
			}
		}
	}
	// The next merge each way: in sync.
	if r := mergeInto(t, pa, rb.Version); r.Status != "already_in_sync" {
		t.Fatalf("second merge at a: %q, want already_in_sync", r.Status)
	}
	if r := mergeInto(t, pb, ra.Version); r.Status != "already_in_sync" {
		t.Fatalf("second merge at b: %q, want already_in_sync", r.Status)
	}
}

// REV-SAME-ROOT-STALE (4.0, restated): a head that is the derived version of
// a and b0, b0 an ancestor of b, merged with b: head is {root, sorted[a, b],
// derived: true}, answering merged, and no version names b0 beside b. This is the stale view that stormed: under the old
// mint, head became {X0, b}, a new pair every round.
func TestSameRoot_AStaleCrossLinkIsReplacedNotStacked(t *testing.T) {
	p := newRulePeer()
	x := buildSameRoot(t, p)
	root := rootOf(t, p, x.a)
	stale := crossLinkOf(t, p, root, x.a, x.b0)
	res := func() types.RevisionMergeResultData {
		_, r := p.merge(t, stale, x.b, types.RevisionMergeParamsData{})
		return r
	}()
	want := crossLinkOf(t, p, root, x.a, x.b)
	if res.Status != "merged" || headOf(p) != want {
		t.Fatalf("status %q head %s; want merged at {root, sorted[a, b], derived: true} %s", res.Status, headOf(p), want)
	}
	v, _ := loadVersion(p.hctx, headOf(p))
	for _, par := range v.Parents {
		if par == x.b0 || par == stale {
			t.Fatalf("head's parents %v name b0 or the stale cross-link", v.Parents)
		}
	}
}

// REV-SAME-ROOT-RING (4.0): three members in a chain (A–B–C), each at a
// writing head of one root. Every member ends at one head with all three content
// versions under it.
func TestSameRoot_AChainOfThreeEndsAtOneHeadWithEveryContentVersionUnderIt(t *testing.T) {
	pa, pb, pc := newRulePeer(), newRulePeer(), newRulePeer()
	x := buildSameRoot(t, pa)
	buildSameRoot(t, pb)
	buildSameRoot(t, pc)
	root := rootOf(t, pa, x.a)
	// Each peer's head, and what each holds of the others' merges: the
	// fixture plus every cross-link minted, copied as a pull would.
	set := func(p *rulePeer, v hash.Hash) {
		if err := p.hctx.LocationIndex.Set(headPath(testPH(p.hctx, "data/")), v); err != nil {
			t.Fatal(err)
		}
	}
	share := func(from *rulePeer, v hash.Hash, to ...*rulePeer) {
		e, ok := from.hctx.Store.Get(v)
		if !ok {
			t.Fatalf("%s not held at its minter", v)
		}
		for _, p := range to {
			if _, err := p.hctx.Store.Put(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	set(pa, x.a)
	set(pb, x.b)
	set(pc, x.c)
	// B takes A, then C; A and C each take B. Three rounds, the chain's diameter.
	for round := 0; round < 3; round++ {
		for _, step := range []struct{ to, from *rulePeer }{{pb, pa}, {pb, pc}, {pa, pb}, {pc, pb}} {
			theirs := headOf(step.from)
			share(step.from, theirs, step.to)
			if headOf(step.to) == theirs {
				continue
			}
			mergeInto(t, step.to, theirs)
		}
	}
	want := crossLinkOf(t, pa, root, x.a, x.b, x.c)
	for i, p := range []*rulePeer{pa, pb, pc} {
		if headOf(p) != want {
			t.Fatalf("member %d head %s, want {root, sorted[a, b, c], derived: true} %s", i, headOf(p), want)
		}
		for _, v := range []hash.Hash{x.a, x.b, x.c} {
			if !isAncestor(p, v, headOf(p)) {
				t.Fatalf("member %d: %s is not under head", i, v)
			}
		}
	}
}

// 4.0 §4.4.4: under dry_run nothing is stored or moved, and the answer is
// the word, would_merge, naming no version (§4.5).
func TestSameRoot_ADryRunAnswersTheSameAndMovesNothing(t *testing.T) {
	p := newRulePeer()
	x := buildSameRoot(t, p)
	root := rootOf(t, p, x.a)
	want := crossLinkOfUnstored(t, root, x.a, x.b)
	dry := true
	_, res := p.merge(t, x.a, x.b, types.RevisionMergeParamsData{DryRun: &dry})
	if res.Status != "would_merge" || !res.Version.IsZero() {
		t.Fatalf("dry run: %q %s, want would_merge and no version", res.Status, res.Version)
	}
	if headOf(p) != x.a {
		t.Fatal("a dry run moved head")
	}
	if _, ok := p.hctx.Store.Get(want); ok {
		t.Fatal("a dry run stored the cross-link")
	}
}

func crossLinkOfUnstored(t *testing.T, root hash.Hash, parents ...hash.Hash) hash.Hash {
	t.Helper()
	e, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents), Derived: true}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

// maximalByPairs is coverWalk.maximal as it was before 2026-12-16: every
// pair asked of checkRelationship, each a fresh walk of the whole history.
// The memoized walk must give the same members and the same shallow answer.
func maximalByPairs(cs store.ContentStore, set []hash.Hash) ([]hash.Hash, hash.Hash) {
	uniq := map[hash.Hash]bool{}
	var members []hash.Hash
	for _, m := range set {
		if !uniq[m] {
			uniq[m] = true
			members = append(members, m)
		}
	}
	var out []hash.Hash
	for _, a := range members {
		covered := false
		for _, b := range members {
			if a == b {
				continue
			}
			rel, shallow := checkRelationship(cs, a, b)
			if !shallow.IsZero() {
				return nil, shallow
			}
			if rel == relBehind {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, a)
		}
	}
	return tree.SortedParents(out), hash.Hash{}
}

// The memoized maximal answers as the pairwise one did, over random DAGs
// with versions not held (shallow boundaries) among them.
func TestSameRoot_MaximalMatchesThePairwiseWalk(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	shallowSeen, coveredSeen := 0, 0
	for trial := 0; trial < 400; trial++ {
		r := newDagRig()
		var vs []hash.Hash
		for i := 0; i < 24; i++ {
			var ps []hash.Hash
			for k := 0; k < len(vs) && len(ps) < 3; k++ {
				if rng.Intn(4) == 0 {
					ps = append(ps, vs[rng.Intn(len(vs))])
				}
			}
			held := trial%3 != 0 || rng.Intn(8) != 0
			vs = append(vs, r.version(t, held, ps...))
		}
		var set []hash.Hash
		for k := 0; k < 2+rng.Intn(6); k++ {
			c := vs[len(vs)/2+rng.Intn(len(vs)/2)]
			if _, ok := loadVersionFromStore(r.cs, c); ok {
				set = append(set, c)
			}
		}
		want, wantShallow := maximalByPairs(r.cs, set)
		w := newCoverWalk(r.cs)
		got := w.maximal(set)
		if w.shallow != wantShallow || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("trial %d: memoized %v shallow %s; pairwise %v shallow %s", trial, got, w.shallow, want, wantShallow)
		}
		if !wantShallow.IsZero() {
			shallowSeen++
		} else if len(want) < len(set) {
			coveredSeen++
		}
	}
	if shallowSeen == 0 || coveredSeen == 0 {
		t.Fatalf("the rig reached shallow %d times and a covered member %d times; both must be exercised", shallowSeen, coveredSeen)
	}
	t.Logf("400 trials: %d shallow, %d with a covered member", shallowSeen, coveredSeen)
}
