package revision

// The per-file spike's cost in time and walk depth (arch -16-l A-16l-1;
// per-file §7 item 4): one going-in at the end of a long auto-versioned
// history, the walks timed apart, with and without what a peer keeps across
// operations (pfCache). 3.21's two history walks on the same store are the
// baseline. Run with PERFILE_COST=1 (PERFILE_COST_N=1000,10000 to choose the
// lengths); skipped otherwise.

import (
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
)

type costShape struct {
	name string
	doc  string
	// build returns the two heads that go in, on a history of about n
	// writing versions.
	build func(r *pfRig, rng *rand.Rand, n int) (local, remote hash.Hash)
}

func costFiles(i int) string { return fmt.Sprintf("files/f%02d.txt", i) }

// autoSaves is n one-parent versions on top of from, each writing pick(i).
func autoSaves(r *pfRig, from hash.Hash, n int, pick func(i int) string, tag string) hash.Hash {
	v := from
	for i := 0; i < n; i++ {
		v = r.commit(v, map[string]hash.Hash{pick(i): r.ent(map[string]any{"by": tag, "n": i})})
	}
	return v
}

var costShapes = []costShape{
	{"spread", "each save writes one of 50 files; the two heads each save a different file", func(r *pfRig, rng *rand.Rand, n int) (hash.Hash, hash.Hash) {
		v0 := r.commit(hash.Hash{}, map[string]hash.Hash{costFiles(0): r.ent(map[string]any{"n": -1})})
		shared := autoSaves(r, v0, n, func(int) string { return costFiles(rng.Intn(50)) }, "s")
		return r.commit(shared, map[string]hash.Hash{costFiles(1): r.ent(map[string]any{"p": 1})}),
			r.commit(shared, map[string]hash.Hash{costFiles(2): r.ent(map[string]any{"q": 1})})
	}},
	{"cold", "as spread, and one head saves a file last written by the first version", func(r *pfRig, rng *rand.Rand, n int) (hash.Hash, hash.Hash) {
		v0 := r.commit(hash.Hash{}, map[string]hash.Hash{"cold.txt": r.ent(map[string]any{"n": -1})})
		shared := autoSaves(r, v0, n, func(int) string { return costFiles(rng.Intn(50)) }, "s")
		return r.commit(shared, map[string]hash.Hash{"cold.txt": r.ent(map[string]any{"p": 1})}),
			r.commit(shared, map[string]hash.Hash{costFiles(2): r.ent(map[string]any{"q": 1})})
	}},
	{"hot", "every save writes one document; both heads save it, changing different keys (the field merge, against the whole history of the file)", func(r *pfRig, rng *rand.Rand, n int) (hash.Hash, hash.Hash) {
		doc := func(a, b, c int) hash.Hash { return r.ent(map[string]any{"a": a, "b": b, "c": c}) }
		v := r.commit(hash.Hash{}, map[string]hash.Hash{"doc.json": doc(0, 0, 0)})
		for i := 1; i <= n; i++ {
			v = r.commit(v, map[string]hash.Hash{"doc.json": doc(i, 0, 0)})
		}
		return r.commit(v, map[string]hash.Hash{"doc.json": doc(n, 1, 0)}),
			r.commit(v, map[string]hash.Hash{"doc.json": doc(n, 0, 1)})
	}},
	{"wide", "a folder of 20,000 files; each save writes one of them; the two heads each save a different file", func(r *pfRig, rng *rand.Rand, n int) (hash.Hash, hash.Hash) {
		set := map[string]hash.Hash{}
		for i := 0; i < 20000; i++ {
			set[fmt.Sprintf("w/%05d", i)] = r.ent(map[string]any{"i": i})
		}
		v0 := r.commit(hash.Hash{}, set)
		shared := autoSaves(r, v0, n, func(int) string { return fmt.Sprintf("w/%05d", rng.Intn(20000)) }, "s")
		return r.commit(shared, map[string]hash.Hash{"w/00001": r.ent(map[string]any{"p": 1})}),
			r.commit(shared, map[string]hash.Hash{"w/00002": r.ent(map[string]any{"q": 1})})
	}},
	{"pair", "two peers follow each other: each saves 5 files, then both go in (a derived version per round); a third peer's single save goes in to the result", func(r *pfRig, rng *rand.Rand, n int) (hash.Hash, hash.Hash) {
		v0 := r.commit(hash.Hash{}, map[string]hash.Hash{costFiles(0): r.ent(map[string]any{"n": -1})})
		P, Q := v0, v0
		for w := 0; w < n; w += 10 {
			P = autoSaves(r, P, 5, func(int) string { return costFiles(rng.Intn(50)) }, "p")
			Q = autoSaves(r, Q, 5, func(int) string { return costFiles(rng.Intn(50)) }, "q")
			P = r.goIn(P, Q)
			Q = P
		}
		return r.commit(v0, map[string]hash.Hash{"third.txt": r.ent(map[string]any{"r": 1})}), P
	}},
}

type costRow struct {
	shape                      string
	n, versions                int
	rel, base                  time.Duration // 3.21's walks
	checkCold, checkWarm       time.Duration
	mergeCold, mergeWarm       time.Duration
	readCold, readsCold, reads int
	open                       int
	allocMB                    float64
}

func allocated() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

func TestPerFile_Cost(t *testing.T) {
	if os.Getenv("PERFILE_COST") == "" {
		t.Skip("PERFILE_COST=1 to measure (A-16l-1)")
	}
	ns := []int{1000, 10000}
	if s := os.Getenv("PERFILE_COST_N"); s != "" {
		ns = nil
		for _, f := range strings.Split(s, ",") {
			n, err := strconv.Atoi(f)
			if err != nil {
				t.Fatal(err)
			}
			ns = append(ns, n)
		}
	}
	only := map[string]bool{}
	if s := os.Getenv("PERFILE_COST_SHAPES"); s != "" {
		for _, f := range strings.Split(s, ",") {
			only[f] = true
		}
	}
	var rows []costRow
	for _, sh := range costShapes {
		if len(only) > 0 && !only[sh.name] {
			continue
		}
		for _, n := range ns {
			r := newPfRig(t)
			local, remote := sh.build(r, rand.New(rand.NewSource(int64(n))), n)
			row := costRow{shape: sh.name, n: n, versions: r.cs.Len()}

			t0 := time.Now()
			rel, _ := checkRelationship(r.cs, local, remote)
			row.rel = time.Since(t0)
			if rel != relDiverged {
				t.Fatalf("%s/%d: rig: %s", sh.name, n, rel)
			}
			t0 = time.Now()
			mergeBase(r.cs, local, remote)
			row.base = time.Since(t0)

			// Cold: nothing kept from before, as at a peer that just
			// received this history.
			cache := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}
			t0 = time.Now()
			if mm := newPfWalk(newScratchContent(r.cs), cache).checkHistory(remote); mm != nil {
				t.Fatalf("%s/%d: refused: %+v", sh.name, n, mm)
			}
			row.checkCold = time.Since(t0)
			cold := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}
			w := newPfWalk(r.cs, cold)
			a0 := allocated()
			t0 = time.Now()
			m := w.syncMerge([]hash.Hash{local, remote})
			row.mergeCold = time.Since(t0)
			row.allocMB = float64(allocated()-a0) / (1 << 20)
			if w.err != nil {
				t.Fatalf("%s/%d: %v", sh.name, n, w.err)
			}
			row.readCold, row.readsCold, row.open = len(w.ents), w.reads, len(m.open)

			// Warm: the same peer's next going-in, everything kept.
			t0 = time.Now()
			newPfWalk(newScratchContent(r.cs), cache).checkHistory(remote)
			row.checkWarm = time.Since(t0)
			w = newPfWalk(r.cs, cold)
			t0 = time.Now()
			w.syncMerge([]hash.Hash{local, remote})
			row.mergeWarm = time.Since(t0)
			row.reads = len(w.ents)
			rows = append(rows, row)
		}
	}
	ms := func(d time.Duration) string { return fmt.Sprintf("%.2f", float64(d.Microseconds())/1000) }
	var b strings.Builder
	b.WriteString("| shape | writes | entities held | 3.21: relationship ms | 3.21: merge base ms | check cold ms | check warm ms | sync merge cold ms | sync merge warm ms | versions read | trie reads (cold) | allocated MB (cold merge) | open |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, x := range rows {
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %s | %s | %d | %d | %.1f | %d |\n", x.shape, x.n, x.versions,
			ms(x.rel), ms(x.base), ms(x.checkCold), ms(x.checkWarm), ms(x.mergeCold), ms(x.mergeWarm), x.readCold, x.readsCold, x.allocMB, x.open)
	}
	for _, sh := range costShapes {
		fmt.Fprintf(&b, "\n- **%s**: %s", sh.name, sh.doc)
	}
	t.Log("\n" + b.String())
}
