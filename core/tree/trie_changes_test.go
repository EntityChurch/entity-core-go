package tree

import (
	"fmt"
	"math/rand"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// countingStore counts reads, and does not hold the hashes in hide.
type countingStore struct {
	store.ContentStore
	gets int
	hide map[hash.Hash]bool
}

func (s *countingStore) Get(h hash.Hash) (entity.Entity, bool) {
	s.gets++
	if s.hide[h] {
		return entity.Entity{}, false
	}
	return s.ContentStore.Get(h)
}

func (s *countingStore) Has(h hash.Hash) bool { return !s.hide[h] && s.ContentStore.Has(h) }

// TrieChanges answers TrieDiff's added, removed and changed, on trees from
// empty to a few thousand bindings and changes from one binding to most.
func TestTrieChanges_TheSameChangesAsTrieDiff(t *testing.T) {
	cs := store.NewMemoryContentStore()
	val := func(i int) hash.Hash {
		e, _ := entity.NewEntity("test/v", []byte{0x18, byte(i % 200)})
		h, _ := cs.Put(e)
		return h
	}
	rng := rand.New(rand.NewSource(7))
	for _, size := range []int{0, 1, 3, 40, 700, 3000} {
		for _, edits := range []int{1, 5, 200} {
			var a []Binding
			for i := 0; i < size; i++ {
				a = append(a, Binding{Path: fmt.Sprintf("p/%05d", i), Hash: val(i)})
			}
			ra, err := BuildTrie(cs, a)
			if err != nil {
				t.Fatal(err)
			}
			rb := ra
			for k := 0; k < edits; k++ {
				p := fmt.Sprintf("p/%05d", rng.Intn(size+10))
				if rng.Intn(3) == 0 {
					rb, err = TrieRemove(cs, rb, p)
				} else {
					rb, err = TriePut(cs, rb, p, val(rng.Intn(1000)))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, pair := range [][2]hash.Hash{{ra, rb}, {rb, ra}, {ra, ra}, {hash.Hash{}, rb}, {ra, hash.Hash{}}} {
				ad, rd, cd, _, err1 := TrieDiff(cs, pair[0], pair[1])
				ac, rc, cc, err2 := TrieChanges(cs, pair[0], pair[1])
				if err1 != nil || err2 != nil {
					t.Fatal(err1, err2)
				}
				if fmt.Sprint(ad, rd, cd) != fmt.Sprint(ac, rc, cc) {
					t.Fatalf("size %d, %d edits: TrieChanges differs from TrieDiff", size, edits)
				}
			}
		}
	}
}

// One changed binding in a wide tree: TrieChanges reads the nodes on the
// changed path, TrieDiff reads the tree. A node the change needs that does
// not resolve still fails it (§3.8 R1).
func TestTrieChanges_ReadsTheChangeNotTheTree(t *testing.T) {
	base := store.NewMemoryContentStore()
	var bs []Binding
	for i := 0; i < 20000; i++ {
		e, _ := entity.NewEntity("test/v", []byte{0x19, byte(i >> 8), byte(i)})
		h, _ := base.Put(e)
		bs = append(bs, Binding{Path: fmt.Sprintf("w/%05d", i), Hash: h})
	}
	ra, _ := BuildTrie(base, bs)
	e, _ := entity.NewEntity("test/v", []byte{0x01})
	h, _ := base.Put(e)
	rb, _ := TriePut(base, ra, "w/00042", h)

	cs := &countingStore{ContentStore: base}
	_, _, cd, _, _ := TrieDiff(cs, ra, rb)
	diffGets := cs.gets
	cs.gets = 0
	_, _, cc, err := TrieChanges(cs, ra, rb)
	if err != nil || len(cc) != 1 || len(cd) != 1 {
		t.Fatalf("one change: TrieChanges %v (%v), TrieDiff %v", cc, err, cd)
	}
	if cs.gets*20 > diffGets {
		t.Fatalf("TrieChanges read %d nodes, TrieDiff %d: not O(changes)", cs.gets, diffGets)
	}
	t.Logf("one change in 20,000 bindings: TrieDiff read %d nodes, TrieChanges %d", diffGets, cs.gets)

	cs.hide = map[hash.Hash]bool{rb: true}
	if _, _, _, err := TrieChanges(cs, ra, rb); err == nil {
		t.Fatal("a root that does not resolve did not fail TrieChanges")
	} else if _, ok := AsIncompleteWalk(err); !ok {
		t.Fatalf("a root that does not resolve: %v, want an incomplete walk", err)
	}
	_ = types.DiffChangeData{}
}
