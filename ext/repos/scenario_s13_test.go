package repos

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// S13 of the many-peer scenario set (arch REQUIREMENTS-2026-12-15-a §4; the
// rest is ext/revision/follow's TestScenario): two peers following each
// other on one repository, each with a directory that is never written from
// the head (a laptop that sleeps). Each round one peer, drawn from the seed,
// edits one of its own files and commits; the other's follow takes it; then
// the other, whose directory never saw that edit, edits one of ITS files and
// commits. K5: every edit is in both final heads (G-15o-1, REPOS Am. 8
// §13e.1, C27 over rounds), and K3: one head.
//
//	MANY_PEER=1 go test -run TestScenario_S13 -v ./ext/repos/
//	MANY_PEER=1 go test -tags mut_dirhead -run TestScenario_S13 -v ./ext/repos/   (the known-bad: red)
//
// MANY_PEER_SEED, MANY_PEER_REPS and MANY_PEER_S13_ROUNDS (default 10) as
// in the follow package.
func TestScenario_S13(t *testing.T) {
	if os.Getenv("MANY_PEER") == "" {
		t.Skip("set MANY_PEER=1 to run the many-peer scenario set")
	}
	rounds, reps := 10, 1
	if v, err := strconv.Atoi(os.Getenv("MANY_PEER_S13_ROUNDS")); err == nil && v > 0 {
		rounds = v
	}
	if v, err := strconv.Atoi(os.Getenv("MANY_PEER_REPS")); err == nil && v > 0 {
		reps = v
	}
	seed := time.Now().UnixNano() % 1_000_000_007
	if v, err := strconv.ParseInt(os.Getenv("MANY_PEER_SEED"), 10, 64); err == nil {
		seed = v
	}
	mut := "none"
	if mutDirHead {
		mut = "mut_dirhead"
	}
	red := 0
	for rep := 0; rep < reps; rep++ {
		sd := seed + int64(rep)
		t.Run(strconv.Itoa(rep), func(t *testing.T) {
			k5, k3, elapsed := runS13(t, sd, rounds)
			if k5 != "pass" || k3 != "pass" {
				red++
			}
			t.Logf("| S13 | %s | %d | K3 %s K5 %s | %d rounds, one stale commit each | %s |", mut, sd, mark(k3), mark(k5), rounds, elapsed.Round(100*time.Millisecond))
			if k5 != "pass" {
				t.Logf("S13 K5: %s", k5)
			}
			if k3 != "pass" {
				t.Logf("S13 K3: %s", k3)
			}
			if mut == "none" && (k5 != "pass" || k3 != "pass") {
				t.Errorf("S13 is red with no mutation in force (seed %d)", sd)
			}
		})
	}
	t.Logf("S13 under %s: red %d/%d", mut, red, reps)
}

func mark(v string) string {
	if v == "pass" {
		return "✓"
	}
	return "✗"
}

func runS13(t *testing.T, seed int64, rounds int) (k5, k3 string, elapsed time.Duration) {
	start := time.Now()
	ctx := context.Background()
	rng := rand.New(rand.NewSource(seed))
	hosts := []*Host{newFollowingHost(t), newFollowingHost(t)}
	repo := testRepo("s13")
	dirs := []string{t.TempDir(), t.TempDir()}
	const files = 4
	initial := map[string]string{}
	for i := 0; i < files; i++ {
		initial[fmt.Sprintf("a%d.txt", i)] = "a0"
		initial[fmt.Sprintf("b%d.txt", i)] = "b0"
	}
	for i, d := range dirs {
		writeTree(t, d, initial)
		if _, err := hosts[i].CreateFromDir(ctx, repo, d, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	startFollow(t, hosts[0], hosts[1], repo)
	startFollow(t, hosts[1], hosts[0], repo)

	own := []string{"a", "b"}
	var edits []hash.Hash // zero once superseded
	var editsAt []string  // the file each edit was made at
	edit := func(p, r int) {
		name := fmt.Sprintf("%s%d.txt", own[p], rng.Intn(files))
		body := fmt.Sprintf("round %d at %s seed %d", r, own[p], seed)
		if err := os.WriteFile(filepath.Join(dirs[p], name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		b, err := hosts[p].Lift(dirs[p], nil)
		if err != nil {
			t.Fatal(err)
		}
		// An edit made later at the same file by its owner supersedes it.
		blob := b.Entries[name].Content
		for i := range edits {
			if editsAt[i] == name {
				edits[i] = hash.Hash{}
			}
		}
		edits = append(edits, blob)
		editsAt = append(editsAt, name)
		if _, err := hosts[p].SyncDir(ctx, repo, dirs[p], nil, uint64(10+r)); err != nil {
			t.Fatalf("round %d: %s commits: %v", r, own[p], err)
		}
	}
	for r := 0; r < rounds; r++ {
		fresh := rng.Intn(2)
		edit(fresh, r)
		waitOneHead(t, hosts[0], hosts[1], repo, fmt.Sprintf("round %d after the first commit", r))
		edit(1-fresh, r) // its directory never saw the first edit
		waitOneHead(t, hosts[0], hosts[1], repo, fmt.Sprintf("round %d after the stale commit", r))
	}
	x := waitOneHead(t, hosts[0], hosts[1], repo, "at the end")
	k3, k5 = "pass", "pass"
	if hosts[0].prefixHead(t, repo) != hosts[1].prefixHead(t, repo) {
		k3 = "FAIL: two heads"
	}
	for i, h := range hosts {
		vf, err := ReadVersion(h.p.Store(), x)
		if err != nil {
			return "FAIL: " + err.Error(), k3, time.Since(start)
		}
		have := map[hash.Hash]bool{}
		for _, e := range vf.Entries {
			have[e.Content] = true
		}
		for j, blob := range edits {
			if !blob.IsZero() && !have[blob] {
				return fmt.Sprintf("FAIL: the edit of %s (number %d) is not in peer %d's head", editsAt[j], j, i), k3, time.Since(start)
			}
		}
	}
	return k5, k3, time.Since(start)
}
