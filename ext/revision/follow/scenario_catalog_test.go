package follow

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// catalog is §4's S1–S14, and FOLLOWING Am. 12's S16, in phase 1's sizes. S13 (the stale directory) needs
// a repository and runs in ext/repos (TestScenario_S13). S15 is held for R-2.
// Each row's Checks are what it asserts; S1's and S7's K2 is the claim §4
// expects to FAIL in its positive form (a write held where it does not
// reach), asserted false.
func catalog() []Scenario {
	big := os.Getenv("MANY_PEER_BIG") != ""
	s12 := 100
	if v, err := strconv.Atoi(os.Getenv("MANY_PEER_S12_ROUNDS")); err == nil && v > 0 {
		s12 = v
	}
	all := []string{"K1", "K3", "K4", "K5", "K6", "K7"}
	out := []Scenario{
		{ID: "S1", Title: "one-way line", Graph: lineGraph(3, false), Writers: []int{0, 2},
			Rounds: 3, PerRound: 2, Overlap: Disjoint, Settle: true, Checks: []string{"K1", "K2", "K4", "K5"}},
		{ID: "S2", Title: "two-way line", Graph: lineGraph(3, true), Writers: []int{0, 2},
			Rounds: 5, PerRound: 2, Overlap: Mixed, Burst: true, Checks: all},
		{ID: "S3", Title: "star at an always-on peer", Graph: starGraph(6), Writers: []int{1, 2, 3, 4, 5},
			Rounds: 5, PerRound: 2, Overlap: Disjoint, Burst: true, Checks: all},
		{ID: "S4", Title: "one-way ring", Graph: ringGraph(5),
			Rounds: 4, PerRound: 2, Overlap: Disjoint, Burst: true, Checks: []string{"K1", "K3", "K4", "K7"}},
	}
	meshes := []int{3, 5, 10}
	if big {
		meshes = append(meshes, 20)
	}
	for _, n := range meshes {
		out = append(out, Scenario{ID: fmt.Sprintf("S5/%d", n), Title: "full mesh", Graph: meshGraph(n),
			Rounds: 4, PerRound: 2, Overlap: Mixed, Burst: true, Checks: all})
	}
	out = append(out,
		Scenario{ID: "S6", Title: "tree", Graph: treeGraph(7, 2), Writers: []int{3, 4, 5, 6},
			Rounds: 4, PerRound: 2, Overlap: Disjoint, Burst: true, Checks: []string{"K1", "K3"}},
		Scenario{ID: "S7", Title: "not strongly connected", Graph: twoMeshes(3, 3),
			Rounds: 3, PerRound: 2, Overlap: Disjoint, Burst: true, Checks: []string{"K1", "K2", "K4"}},
		Scenario{ID: "S8", Title: "partition and heal", Graph: meshGraph(4),
			Rounds: 5, PerRound: 2, Overlap: Mixed, Burst: true, Checks: all,
			Events: map[int][]Event{
				1: cutBetween([]int{0, 1}, []int{2, 3}, "cut"),
				4: cutBetween([]int{0, 1}, []int{2, 3}, "restore"),
			}},
		Scenario{ID: "S9", Title: "late joiner", Graph: meshGraph(4), Late: []int{3}, Writers: []int{0, 1, 2},
			Rounds: 6, PerRound: 3, Overlap: Disjoint, Burst: true, Checks: []string{"K1", "K4"},
			Events: map[int][]Event{6: {{Kind: "join", X: 3}}}},
		Scenario{ID: "S10", Title: "the phone", Graph: starGraph(5),
			Rounds: 5, PerRound: 2, Overlap: Mixed, Burst: true, Checks: all,
			Events: map[int][]Event{1: {{Kind: "offline", X: 4}}, 4: {{Kind: "online", X: 4}}}},
		Scenario{ID: "S11", Title: "churn", Graph: meshGraph(5),
			Rounds: 8, PerRound: 2, Overlap: Mixed, Burst: true, Churn: true, Checks: []string{"K4", "K5", "K7"}},
		Scenario{ID: "S12", Title: "the burst", Graph: meshGraph(2),
			Rounds: s12, PerRound: 5, Overlap: Shared, Burst: true, Onset: true, Checks: []string{"K6", "K7"}},
		Scenario{ID: "S14", Title: "two writers, one path", Graph: meshGraph(4), Writers: []int{0, 2},
			Rounds: 5, PerRound: 1, Overlap: SamePath, Burst: true, Checks: []string{"K3", "K4", "K5", "K7"}},
		// S14/manual: S14 with every follow under manual, so a same-path
		// conflict stays open and nothing is kept beside it. It separates
		// what §24.5's S16 measures from its deletes.
		Scenario{ID: "S14/manual", Title: "two writers, one path, manual", Graph: meshGraph(4), Writers: []int{0, 2},
			Rounds: 6, PerRound: 1, Overlap: SamePath, Burst: true, Strategy: "manual", Checks: []string{"K3", "K4", "K5", "K7"}},
		// S16 (FOLLOWING Am. 12 §23.8, Am. 13 §24.5): S14 with one writer
		// deleting the path on odd rounds, every follow under
		// three-way-fallthrough and manual, so an open delete against an edit
		// is formed, stays open, and must bind the edit (§23.3). K5 counts a
		// write named in the peer's own open conflict as held there.
		Scenario{ID: "S16", Title: "two writers, one deleting", Graph: meshGraph(4), Writers: []int{0, 2},
			Rounds: 6, PerRound: 1, Overlap: SamePath, Burst: true, Deletes: true,
			DeletionResolution: "three-way-fallthrough", Strategy: "manual", Checks: []string{"K3", "K4", "K5", "K7"}},
	)
	return out
}

// cutBetween is an event on every edge between the two sides, both ways.
func cutBetween(a, b []int, kind string) []Event {
	var out []Event
	for _, x := range a {
		for _, y := range b {
			out = append(out, Event{Kind: kind, X: x, Y: y}, Event{Kind: kind, X: y, Y: x})
		}
	}
	return out
}

func scenarioSeed(t *testing.T) int64 {
	if v := os.Getenv("MANY_PEER_SEED"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	return time.Now().UnixNano() % 1_000_000_007
}

// TestScenario runs the catalog (S13 aside), each scenario MANY_PEER_REPS
// times, and writes one report. It fails when a claim fails with no
// mutation in force; under a mutation it reports the red rate and passes,
// because red is what a mutation is for.
func TestScenario(t *testing.T) {
	if os.Getenv("MANY_PEER") == "" {
		t.Skip("set MANY_PEER=1 to run the many-peer scenario set")
	}
	only := map[string]bool{}
	for _, id := range strings.Split(os.Getenv("MANY_PEER_ONLY"), ",") {
		if id != "" {
			only[id] = true
		}
	}
	reps := 1
	if v, err := strconv.Atoi(os.Getenv("MANY_PEER_REPS")); err == nil && v > 0 {
		reps = v
	}
	seed := scenarioSeed(t)
	stamp := takeBuildStamp()
	t.Logf("seed %d · mutation %s · harness %s", seed, mutation(), harnessDigest())
	t.Logf("build: %s", stamp)
	defer func() { stamp.check(t, takeBuildStamp()) }()
	defer writeReport(t)
	for _, s := range catalog() {
		base := strings.SplitN(s.ID, "/", 2)[0]
		if len(only) > 0 && !only[s.ID] && !only[base] {
			continue
		}
		for rep := 0; rep < reps; rep++ {
			s, sd := s, seed+int64(rep)
			t.Run(fmt.Sprintf("%s/%d", s.ID, rep), func(t *testing.T) {
				r := runScenario(t, s, sd)
				record(t, r)
				if r.red() && mutation() == "none" {
					t.Errorf("%s is red with no mutation in force (seed %d)", s.ID, sd)
				}
			})
		}
	}
}
