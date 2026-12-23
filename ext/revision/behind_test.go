package revision

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The reference: behind since computed whole, as go did before A5.
// behindSinceWhole is every member of `since` and every held version reachable
// from one by parent links (KEPT §3g.1): behind the list is behind any member
// (per-file DRAFT 5 §12.4). No member, or a zero one, is behind nothing. An ancestor that is
// not held cannot be walked past, and is not returned by any walk either.
func behindSinceWhole(cs store.ContentStore, since []hash.Hash) map[hash.Hash]bool {
	behind := make(map[hash.Hash]bool)
	var queue []hash.Hash
	for _, s := range since {
		if !s.IsZero() && !behind[s] {
			behind[s] = true
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		v, ok := loadVersionFromStore(cs, cur)
		if !ok {
			continue
		}
		for _, p := range v.Parents {
			if !p.IsZero() && !behind[p] {
				behind[p] = true
				queue = append(queue, p)
			}
		}
	}
	return behind
}

// countingStore counts reads.
type countingStore struct {
	store.ContentStore
	gets int
}

func (c *countingStore) Get(h hash.Hash) (entity.Entity, bool) {
	c.gets++
	return c.ContentStore.Get(h)
}

func behindVersion(t *testing.T, cs store.ContentStore, tag int, parents ...hash.Hash) hash.Hash {
	t.Helper()
	raw, _ := ecf.Encode(map[string]string{"root": fmt.Sprintf("%d", tag)})
	root, err := entity.NewEntity("test/behind-root", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(root); err != nil {
		t.Fatal(err)
	}
	e, err := types.RevisionEntryData{Root: root.ContentHash, Parents: parents}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h, err := cs.Put(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// A5: the bounded set answers exactly what the whole set does, for held
// versions, versions not held (a shallow store), and hashes of nothing; asked
// one at a time on fresh sets and in any order on one set.
func TestBehind_AgreesWithTheWholeSet(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		full := store.NewMemoryContentStore()
		var vs []hash.Hash
		for i := range 50 {
			var parents []hash.Hash
			if i > 0 && rng.Intn(8) != 0 {
				for range 1 + rng.Intn(3) {
					parents = append(parents, vs[rng.Intn(len(vs))])
				}
			}
			vs = append(vs, behindVersion(t, full, int(seed)*1000+i, parents...))
		}
		// A shallow copy: some versions not held.
		cs := store.NewMemoryContentStore()
		for _, v := range vs {
			if rng.Intn(6) == 0 {
				continue
			}
			e, _ := full.Get(v)
			if _, err := cs.Put(e); err != nil {
				t.Fatal(err)
			}
		}
		stray := behindVersion(t, store.NewMemoryContentStore(), -int(seed))
		asked := append(append([]hash.Hash{}, vs...), stray, hash.Hash{})
		for _, st := range []store.ContentStore{full, cs} {
			for range 6 {
				var since []hash.Hash
				for range rng.Intn(4) {
					since = append(since, vs[rng.Intn(len(vs))])
				}
				want := behindSinceWhole(st, since)
				shared := newBehindSet(st, since)
				for _, i := range rng.Perm(len(asked)) {
					v := asked[i]
					if v.IsZero() {
						continue
					}
					if got := newBehindSet(st, since).has(v); got != want[v] {
						t.Fatalf("seed %d: behind %v has(%s) = %v on a fresh set, whole = %v", seed, since, v, got, want[v])
					}
					if got := shared.has(v); got != want[v] {
						t.Fatalf("seed %d: behind %v has(%s) = %v on a shared set, whole = %v", seed, since, v, got, want[v])
					}
				}
			}
		}
	}
}

// A5's row: a caller one version behind on a long history costs a fetch a
// handful of reads, not the history. Counted, never timed. Red under
// mut_behindunbounded (the whole set) and mut_genuncached (each fetch
// recomputes generations).
func TestBehind_ANearlyCurrentCallerReadsAHandful(t *testing.T) {
	const n = 3000
	mem := store.NewMemoryContentStore()
	vs := []hash.Hash{behindVersion(t, mem, 0)}
	for i := 1; i < n; i++ {
		vs = append(vs, behindVersion(t, mem, i, vs[i-1]))
	}
	head, since := vs[n-1], vs[n-2]
	// One earlier operation has walked this history (a peer that has served
	// it before; generations are kept for the process).
	walkHistoryFrom(mem, []hash.Hash{head}, 0, []hash.Hash{vs[0]}, false)

	cs := &countingStore{ContentStore: mem}
	_, got, more := walkHistoryFrom(cs, []hash.Hash{head}, 0, []hash.Hash{since}, false)
	if len(got) != 1 || got[0] != head || more {
		t.Fatalf("fetch since the version before the head returned %d versions (has_more %v), want the head alone", len(got), more)
	}
	if cs.gets > 8 {
		t.Fatalf("a fetch one version behind on a %d-version history read %d entities: the walk below since is not bounded", n, cs.gets)
	}
	t.Logf("one version behind on %d versions: %d reads", n, cs.gets)
}
