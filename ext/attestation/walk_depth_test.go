package attestation

import (
	"encoding/binary"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The §5.1 walk's visited set, as folded in ATTESTATION v1.6: "an
// attestation is explored again only when a path reaches it at a smaller
// depth than any earlier one". These tests drive the walk over a synthetic
// authorization graph so the order find_authorizing returns candidates in is
// the test's choice, not an artifact of content hashes.

// synthGraph is an in-memory attestation graph: node i is an attestation
// whose `attesting` is party i; parents[i] are the attestations that
// authorize party i, in the order find_authorizing returns them.
type synthGraph struct {
	parents map[int][]int
	// expansions counts find_authorizing calls per node (one per expansion).
	expansions map[int]int
	total      int
	budget     int // abort the walk past this many expansions (0 = none)
}

func synthHash(tag byte, i int) hash.Hash {
	var h hash.Hash
	h.Digest[0] = tag
	binary.BigEndian.PutUint64(h.Digest[1:9], uint64(i))
	return h
}

func (g *synthGraph) ref(i int) AttestationRef {
	return AttestationRef{
		Hash: synthHash(0xA7, i),
		Data: types.AttestationData{Attesting: synthHash(0x9A, i)},
	}
}

func (g *synthGraph) nodeOfParty(p hash.Hash) int {
	return int(binary.BigEndian.Uint64(p.Digest[1:9]))
}

func (g *synthGraph) find() FindAuthorizingFn {
	return func(party hash.Hash) []AttestationRef {
		i := g.nodeOfParty(party)
		g.expansions[i]++
		g.total++
		if g.budget > 0 && g.total > g.budget {
			return nil // runaway: stop feeding the walk; the test fails on total
		}
		var out []AttestationRef
		for _, p := range g.parents[i] {
			out = append(out, g.ref(p))
		}
		return out
	}
}

func newSynthGraph(parents map[int][]int) *synthGraph {
	return &synthGraph{parents: parents, expansions: map[int]int{}}
}

// TestWalkAttestingChain_DiamondReexploresAtSmallerDepth is X-10: a diamond
// under maxDepth 5. The first branch S→P1→P2→P3→X reaches X at depth 4,
// where expanding it would exceed the bound; the second branch S→Q→X reaches
// X at depth 2, and X→T terminates at depth 3. The folded text accepts
// [S, Q, X, T]. A global visited set marks X on the first branch and never
// re-explores it, so it rejects.
func TestWalkAttestingChain_DiamondReexploresAtSmallerDepth(t *testing.T) {
	const (
		S, P1, P2, P3, X, Q, T = 0, 1, 2, 3, 4, 5, 6
	)
	g := newSynthGraph(map[int][]int{
		S:  {P1, Q}, // the long branch first
		P1: {P2},
		P2: {P3},
		P3: {X},
		Q:  {X},
		X:  {T},
	})
	terminate := func(a AttestationRef) bool { return a.Hash == g.ref(T).Hash }
	start := g.ref(S)
	chain, ok := WalkAttestingChain(start.Hash, start.Data, terminate, g.find(), 5)
	if !ok {
		t.Fatalf("diamond, maxDepth 5: walk rejected; §5.1 (v1.6) accepts S→Q→X→T")
	}
	want := []int{S, Q, X, T}
	if len(chain) != len(want) {
		t.Fatalf("chain length %d, want %d", len(chain), len(want))
	}
	for k, n := range want {
		if chain[k].Hash != g.ref(n).Hash {
			t.Fatalf("chain[%d] = %s, want node %d", k, chain[k].Hash, n)
		}
	}
}

// TestWalkAttestingChain_LongerPathDoesNotReexplore: reaching an attestation
// again at an equal or greater depth is pruned — the converse of the diamond.
// X is reached first at depth 2 (failing: its only parent is a dead end), then
// at depth 4; it must not be expanded the second time.
func TestWalkAttestingChain_LongerPathDoesNotReexplore(t *testing.T) {
	const (
		S, Q, X, D, P1, P2, P3 = 0, 1, 2, 3, 4, 5, 6
	)
	g := newSynthGraph(map[int][]int{
		S:  {Q, P1}, // the short branch first this time
		Q:  {X},
		X:  {D}, // D has no parents: dead end
		P1: {P2},
		P2: {P3},
		P3: {X},
	})
	terminate := func(AttestationRef) bool { return false }
	start := g.ref(S)
	if _, ok := WalkAttestingChain(start.Hash, start.Data, terminate, g.find(), 10); ok {
		t.Fatalf("no terminator in the graph, walk accepted")
	}
	if got := g.expansions[X]; got != 1 {
		t.Fatalf("X expanded %d times, want 1 (second visit is deeper)", got)
	}
}

// TestWalkAttestingChain_AdversarialGraphStaysBounded: a complete DAG where
// node i is authorized by every node j > i, with no terminator. Depth-first
// in ascending order reaches each node first along the deepest path and then
// again at every smaller depth, which is the worst case for a min-depth map.
// A path-local visited set explores every path — 2^(n-1) — and is stopped by
// the budget. The folded bound: each attestation is expanded at most
// max_depth times.
func TestWalkAttestingChain_AdversarialGraphStaysBounded(t *testing.T) {
	const n, maxDepth = 40, 12
	parents := map[int][]int{}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			parents[i] = append(parents[i], j)
		}
	}
	g := newSynthGraph(parents)
	g.budget = n * maxDepth * 4
	terminate := func(AttestationRef) bool { return false }
	start := g.ref(0)
	if _, ok := WalkAttestingChain(start.Hash, start.Data, terminate, g.find(), maxDepth); ok {
		t.Fatalf("no terminator in the graph, walk accepted")
	}
	if g.total > n*maxDepth {
		t.Fatalf("walk made %d expansions over %d attestations; bound is %d (max_depth per attestation)",
			g.total, n, n*maxDepth)
	}
	for i, c := range g.expansions {
		if c > maxDepth {
			t.Fatalf("node %d expanded %d times, more than max_depth %d", i, c, maxDepth)
		}
	}
}

// TestWalkAttestingChain_CycleTerminates: a cycle with no terminator ends.
func TestWalkAttestingChain_CycleTerminates(t *testing.T) {
	g := newSynthGraph(map[int][]int{0: {1}, 1: {2}, 2: {0}})
	g.budget = 1000
	start := g.ref(0)
	if _, ok := WalkAttestingChain(start.Hash, start.Data, func(AttestationRef) bool { return false }, g.find(), 0); ok {
		t.Fatalf("cycle with no terminator accepted")
	}
	if g.total > 3 {
		t.Fatalf("cycle walk made %d expansions, want ≤ 3", g.total)
	}
}

// TestWalkAttestingChain_DefaultDepthCountsEdges is X-10′: under the default
// max_depth (32), a chain of 31 or 32 attestations terminates and one of 33
// does not — max_depth counts edges from the start, and the §5.1 pseudocode
// checks the bound before the predicate. Built on the real store, index and
// DefaultFindAuthorizing, so the whole normative path is driven.
func TestWalkAttestingChain_DefaultDepthCountsEdges(t *testing.T) {
	if DefaultMaxChainDepth != 32 {
		t.Fatalf("DefaultMaxChainDepth = %d, §5.1 default is 32", DefaultMaxChainDepth)
	}
	for _, tc := range []struct {
		nodes int
		ok    bool
	}{{31, true}, {32, true}, {33, false}} {
		f := newFixture()
		// parties p0..p_nodes; att_i: attesting=p_{i+1}, attested=p_i.
		parties := make([]hash.Hash, tc.nodes+1)
		for i := range parties {
			parties[i] = makeFakeHash(byte(0x40 + i))
		}
		var startHash hash.Hash
		var startData types.AttestationData
		for i := 0; i < tc.nodes; i++ {
			att := makeAttestationFor(parties[i+1], parties[i], "identity-cert")
			h := f.putAttestation(t, att)
			if i == 0 {
				startHash, startData = h, att
			}
		}
		top := parties[tc.nodes]
		terminate := func(a AttestationRef) bool { return a.Data.Attesting == top }
		chain, ok := WalkAttestingChain(startHash, startData, terminate, DefaultFindAuthorizing(f.cs, f.li, f.ix, 0), 0)
		if ok != tc.ok {
			t.Fatalf("%d-attestation chain: ok=%v, want %v", tc.nodes, ok, tc.ok)
		}
		if ok && len(chain) != tc.nodes {
			t.Fatalf("%d-attestation chain: returned %d links", tc.nodes, len(chain))
		}
	}
}

// TestWalkAttestingChain_MaxDepthIsNeverRaisedAbove32 is §9.1 as proposal
// POST-0.8.3.31-A §3 states it: an implementation MAY lower max_depth and
// MUST NOT raise it. A caller asking for 64 still gets a walk that refuses a
// 33-attestation chain.
func TestWalkAttestingChain_MaxDepthIsNeverRaisedAbove32(t *testing.T) {
	const nodes = 33
	parents := map[int][]int{}
	for i := 0; i < nodes; i++ {
		parents[i] = []int{i + 1}
	}
	g := newSynthGraph(parents)
	terminate := func(a AttestationRef) bool { return a.Hash == g.ref(nodes-1).Hash }
	start := g.ref(0)
	if _, ok := WalkAttestingChain(start.Hash, start.Data, terminate, g.find(), 64); ok {
		t.Fatal("maxDepth 64 accepted a 33-attestation chain; the bound MUST NOT be raised above 32")
	}
	if _, ok := WalkAttestingChain(start.Hash, start.Data, terminate, g.find(), 34); ok {
		t.Fatal("maxDepth 34 accepted a 33-attestation chain")
	}
	short := g.ref(1)
	if _, ok := WalkAttestingChain(short.Hash, short.Data, terminate, g.find(), 64); !ok {
		t.Fatal("control: a 32-attestation chain under maxDepth 64 must be accepted")
	}
}
