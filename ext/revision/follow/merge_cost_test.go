package follow

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Measurement for workbench-go W-30a-1 (ROUTING-2026-11-30-a) and arch's Q2
// (merge storms in a mesh, ANALYSIS-2026-11-25-c §6): two peers following
// each other on one auto-versioned folder, the soak's posture. The soak
// measured ≈410 trie nodes per write against go dev a3549efc. Numbers only;
// gated, because it is a measurement, not a test:
//
//	MERGE_COST=1 go test -run TestMergeCost -v -timeout 30m ./ext/revision/follow/
//
// Measured 2026-12-15 at 8bd1ff42 (go -15-g): ≈1.6 trie nodes per write
// issued, and a storm. Once two pulls each read the other's head one merge
// stale, every merge is a same-root cross-link on a pair the other side never
// merges, so the heads never meet. TwoPeersFollowingEachOther stops at the
// first round whose heads do not meet in 8 s and reports what 5 s more wrote.
// StormRate measures how often it starts and its rate. OneConcurrentWritePair
// is the control: one write on each side converges.
//
// MERGE_COST_ROUNDS sets TwoPeersFollowingEachOther's rounds (default 40);
// each round both peers write five files, as the soak's rounds do.
func TestMergeCost_TwoPeersFollowingEachOther(t *testing.T) {
	if os.Getenv("MERGE_COST") == "" {
		t.Skip("set MERGE_COST=1 to run")
	}
	rounds := 40
	if v := os.Getenv("MERGE_COST_ROUNDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
		rounds = n
	}
	a, b := newCostPeer(t, "a"), newCostPeer(t, "b")
	wireMesh(t, []*meshPeer{a.meshPeer, b.meshPeer})
	const perRound = 5
	nodes := func(c *costPeer) int { return c.cs.snapshot()[types.TypeTreeSnapshotNode] }
	writes := 0
	start := []int{nodes(a), nodes(b)}
	for r := 0; r < rounds; r++ {
		for i := 0; i < perRound; i++ {
			e := file(fmt.Sprintf("round %d write %d at a", r, i))
			a.put(t, fmt.Sprintf("a/f%d.txt", i), &e)
			e = file(fmt.Sprintf("round %d write %d at b", r, i))
			b.put(t, fmt.Sprintf("b/f%d.txt", i), &e)
			writes += 2
		}
		settleHeads(t, a, b, r)
		if (r+1)%10 == 0 || r == rounds-1 {
			na, nb := nodes(a)-start[0], nodes(b)-start[1]
			t.Logf("after round %d: %d writes issued; trie nodes a +%d, b +%d; per write issued %.1f (a), %.1f (b); entities a %d, b %d",
				r+1, writes, na, nb, float64(na)/float64(writes), float64(nb)/float64(writes), a.cs.Len(), b.cs.Len())
		}
	}
}

// settleHeads waits up to 90 s for one head on both peers with the same
// files, logging each head change with its root and parents.
func settleHeads(t *testing.T, a, b *costPeer, round int) {
	t.Helper()
	short := func(h hash.Hash) string { s := h.String(); return s[len(s)-8:] }
	desc := func(c *costPeer, h hash.Hash) string {
		e, ok := c.cs.Get(h)
		if !ok {
			return short(h) + "(not held)"
		}
		d, err := types.RevisionEntryDataFromEntity(e)
		if err != nil {
			return short(h) + "(?)"
		}
		ps := make([]string, len(d.Parents))
		for i, p := range d.Parents {
			ps[i] = short(p)
		}
		return fmt.Sprintf("%s root %s parents [%s]", short(h), short(d.Root), strings.Join(ps, " "))
	}
	start := time.Now()
	var la, lb hash.Hash
	for {
		ha, hb := a.head(), b.head()
		same := describe(a.files()) == describe(b.files())
		if ha == hb && !ha.IsZero() && same {
			if time.Since(start) > 2*time.Second {
				t.Logf("round %d converged after %s", round, time.Since(start).Round(time.Millisecond))
			}
			return
		}
		if time.Since(start) > 3*time.Second && (ha != la || hb != lb) {
			t.Logf("round %d +%s: a %s | b %s | files same %v", round, time.Since(start).Round(time.Millisecond), desc(a, ha), desc(b, hb), same)
			la, lb = ha, hb
		}
		if time.Since(start) > 8*time.Second {
			before := a.cs.snapshot()
			v0 := before[types.TypeRevisionEntry]
			time.Sleep(5 * time.Second)
			after := a.cs.snapshot()
			var parts []string
			for k, v := range after {
				if d := v - before[k]; d > 0 {
					parts = append(parts, fmt.Sprintf("%s +%d", k, d))
				}
			}
			t.Fatalf("round %d: no single head after 8 s; over 5 s more, peer a wrote %d versions and [%s]", round, after[types.TypeRevisionEntry]-v0, strings.Join(parts, ", "))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestMergeCost_OneConcurrentWritePair: one write on each peer at once, then
// nothing. Samples version entries for 10 s.
func TestMergeCost_OneConcurrentWritePair(t *testing.T) {
	if os.Getenv("MERGE_COST") == "" {
		t.Skip("set MERGE_COST=1 to run")
	}
	a, b := newCostPeer(t, "a"), newCostPeer(t, "b")
	wireMesh(t, []*meshPeer{a.meshPeer, b.meshPeer})
	vers := func(c *costPeer) int { return c.cs.snapshot()[types.TypeRevisionEntry] }
	nodes := func(c *costPeer) int { return c.cs.snapshot()[types.TypeTreeSnapshotNode] }
	time.Sleep(2 * time.Second)
	v0a, v0b, n0a, n0b := vers(a), vers(b), nodes(a), nodes(b)
	ea, eb := file("one at a"), file("one at b")
	done := make(chan struct{})
	go func() { a.put(t, "a.txt", &ea); close(done) }()
	b.put(t, "b.txt", &eb)
	<-done
	for i := 1; i <= 10; i++ {
		time.Sleep(time.Second)
		t.Logf("+%ds: versions a +%d b +%d; trie nodes a +%d b +%d; one head %v", i, vers(a)-v0a, vers(b)-v0b, nodes(a)-n0a, nodes(b)-n0b, a.head() == b.head())
	}
}

// TestMergeCost_StormRate: rounds of five writes on each peer at once until
// the two heads fail to meet in 5 s, then the version rate for 10 s.
func TestMergeCost_StormRate(t *testing.T) {
	if os.Getenv("MERGE_COST") == "" {
		t.Skip("set MERGE_COST=1 to run")
	}
	a, b := newCostPeer(t, "a"), newCostPeer(t, "b")
	wireMesh(t, []*meshPeer{a.meshPeer, b.meshPeer})
	vers := func(c *costPeer) int { return c.cs.snapshot()[types.TypeRevisionEntry] }
	for r := 0; r < 100; r++ {
		done := make(chan struct{})
		go func() {
			for i := 0; i < 5; i++ {
				e := file(fmt.Sprintf("r%d i%d a", r, i))
				a.put(t, fmt.Sprintf("a/f%d.txt", i), &e)
			}
			close(done)
		}()
		for i := 0; i < 5; i++ {
			e := file(fmt.Sprintf("r%d i%d b", r, i))
			b.put(t, fmt.Sprintf("b/f%d.txt", i), &e)
		}
		<-done
		met := false
		for w := 0; w < 50; w++ {
			if a.head() == b.head() && describe(a.files()) == describe(b.files()) {
				met = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if met {
			continue
		}
		va, vb := vers(a), vers(b)
		time.Sleep(10 * time.Second)
		t.Logf("round %d: the heads did not meet in 5 s; over the next 10 s a wrote %d versions, b %d; one head now %v; files same %v",
			r, vers(a)-va, vers(b)-vb, a.head() == b.head(), describe(a.files()) == describe(b.files()))
		return
	}
	t.Logf("100 rounds, every one met")
}
