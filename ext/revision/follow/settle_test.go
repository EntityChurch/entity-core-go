package follow

import (
	"fmt"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-MUTUAL-FOLLOW-SETTLES (FOLLOWING Am. 10 §21.7): two mutual standing
// follows on one auto-versioned prefix under a burst on both sides at once.
// After the last write both heads stop changing, are one hash, and the
// versions minted after the last write are bounded by the content versions
// the burst wrote. This is the posture that stormed at go (R-15g-1, B-568):
// each pull read the other's head one merge stale, every merge minted a new
// same-root pair, and both peers wrote ≈95 versions a second with nothing
// written.
//
// ⚠ The storm's onset is chance, so this row's red is too. Under the old mint
// (a cross-link of the two heads themselves, or this merge's same-root branch
// switched off) go measured 3 storms in ≈450 rounds of this posture, onset at
// rounds 40–56; under §21.3, none in 500. This row (100 rounds) ran red
// under the first mutation 3 times of 3, at rounds 33, 78 and 40, ≈100
// versions a second with nothing written. The deterministic teeth are
// ext/revision's TestSameRoot_AStaleCrossLinkIsReplacedNotStacked, which
// builds the storm's state (a stale cross-link merged with a newer head).
func TestFollow_TwoMutualFollowsSettleAfterABurstOnBothSides(t *testing.T) {
	a, b := newCostPeer(t, "a"), newCostPeer(t, "b")
	wireMesh(t, []*meshPeer{a.meshPeer, b.meshPeer})
	vers := func(c *costPeer) int { return c.cs.snapshot()[types.TypeRevisionEntry] }
	met := func(wait time.Duration) bool {
		for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if a.head() == b.head() && !a.head().IsZero() && describe(a.files()) == describe(b.files()) {
				return true
			}
		}
		return false
	}

	const rounds, perRound = 100, 5
	writes := 0
	for r := 0; r < rounds; r++ {
		done := make(chan struct{})
		go func() {
			for i := 0; i < perRound; i++ {
				e := file(fmt.Sprintf("r%d i%d a", r, i))
				a.put(t, fmt.Sprintf("a/f%d.txt", i), &e)
			}
			close(done)
		}()
		for i := 0; i < perRound; i++ {
			e := file(fmt.Sprintf("r%d i%d b", r, i))
			b.put(t, fmt.Sprintf("b/f%d.txt", i), &e)
		}
		<-done
		writes += 2 * perRound
		if !met(5 * time.Second) {
			va, vb := vers(a), vers(b)
			time.Sleep(2 * time.Second)
			t.Fatalf("round %d: the heads did not meet in 5 s; over 2 s more with nothing written a minted %d versions, b %d",
				r, vers(a)-va, vers(b)-vb)
		}
	}
	va, vb := vers(a), vers(b)

	// Quiet after the last write: no version minted for 2 s.
	deadline := time.Now().Add(20 * time.Second)
	lastA, lastB, quietSince := vers(a), vers(b), time.Now()
	for time.Since(quietSince) <= 2*time.Second {
		if na, nb := vers(a), vers(b); na != lastA || nb != lastB {
			lastA, lastB, quietSince = na, nb, time.Now()
		}
		if time.Now().After(deadline) {
			t.Fatalf("no quiet in 20 s after the last write: a minted %d versions, b %d", vers(a)-va, vers(b)-vb)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if a.head() != b.head() || a.head().IsZero() || describe(a.files()) != describe(b.files()) {
		t.Fatalf("quiet, but not one head with one set of files: a %s, b %s", a.head(), b.head())
	}
	if ma, mb := vers(a)-va, vers(b)-vb; ma > writes || mb > writes {
		t.Fatalf("after the last write a minted %d versions and b %d, more than the %d content versions the burst wrote", ma, mb, writes)
	}
}
