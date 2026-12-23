package revision

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// A refused version is refused again, and a check that cannot finish never
// lets a version in (§3.7: going in answers 409 derived_mismatch or 502
// incomplete_walk; only a shallow boundary leaves a version unchecked).
//
// Found by cmd/disk-sync, go A against a rust peer on its default build:
// rust's merge of an edit at both ends is a writing version with two parents
// that shows one side and binds no record under .conflicts/. go refused it
// once; the next pull of a head above it went in. The check's base root,
// computed into the first check's scratch store and kept in the shared
// cache, was read by the second check, whose store did not hold it: the
// walk failed, and the failure read as no refusal.
//
// Mutations: baseRoot trusts a cached root its store does not hold (go
// before this test) → the second check is not 409, red; checkGoingIn reads a
// failed walk as a pass → the incomplete arm answers nothing, red.
func TestPerFile_ARefusedVersionIsRefusedAgainAndAnIncompleteCheckRefuses(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0})})
	a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
	// Nothing merges a and b into r.cs: the merge root must exist only in
	// a check's scratch store, as at a peer that refused it.
	be, _ := loadVersionFromStore(r.cs, b)
	parents := []hash.Hash{a, b}
	if hashLess(b, a) {
		parents = []hash.Hash{b, a}
	}
	// The rust-default shape: a writing merge, one side shown, no record.
	merge := r.version(be.Root, false, parents...)
	shared := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}

	for i := 1; i <= 2; i++ {
		w := newPfWalk(newScratchContent(r.cs), shared)
		w.marks = &checkMarks{li: store.NewMemoryLocationIndex(), ph: "p"}
		resp := w.checkGoingIn(merge, "merge")
		if resp == nil || resp.Status != 409 {
			t.Fatalf("check %d of the recordless merge answered %v (walk error %v), want 409 derived_mismatch every time", i, resp, w.err)
		}
	}

	// A walk that cannot finish refuses: a cached base root held here with
	// its children held nowhere, as a scratch store leaves one, read with
	// the cache trusted.
	sc := newScratchContent(r.cs)
	var bs []tree.Binding
	for i := 0; i < 200; i++ {
		bs = append(bs, tree.Binding{Path: fmt.Sprintf("f%03d", i), Hash: r.ent(map[string]any{"i": i})})
	}
	deep, err := tree.TriePutAll(sc, hash.Hash{}, bs)
	if err != nil {
		t.Fatal(err)
	}
	top, ok := sc.held[deep]
	if !ok {
		t.Fatal("setup: the trie root was not written to the scratch store")
	}
	if _, err := r.cs.Put(top); err != nil {
		t.Fatal(err)
	}
	w := newPfWalk(newScratchContent(r.cs), &pfCache{base: map[hash.Hash]hash.Hash{merge: deep}, checked: map[hash.Hash]bool{}})
	w.marks = &checkMarks{li: store.NewMemoryLocationIndex(), ph: "p"}
	if resp := w.checkGoingIn(merge, "merge"); resp == nil || (resp.Status != 502 && resp.Status != 500) {
		t.Fatalf("a check whose walk failed answered %v (walk error %v), want 502 incomplete_walk or 500", resp, w.err)
	}
}

// Every going-in check reads the walk's failure: checkHistory is called from
// checkGoingIn alone, so no caller can take a nil from a walk that failed
// for a pass. Source-reading; fails if it finds no definition to check.
func TestPerFile_CheckHistoryIsCalledOnlyThroughCheckGoingIn(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	defs := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fn := ""
		for i, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(line, "func ") {
				fn = line
				if strings.Contains(line, ") checkHistory(") {
					defs++
				}
				continue
			}
			if strings.Contains(line, ".checkHistory(") && !strings.Contains(fn, ") checkGoingIn(") {
				t.Errorf("%s:%d calls checkHistory outside checkGoingIn: a walk that failed would read as a pass", f, i+1)
			}
		}
	}
	if defs != 1 {
		t.Fatalf("found %d definitions of checkHistory, want 1: the gate reads nothing", defs)
	}
}
