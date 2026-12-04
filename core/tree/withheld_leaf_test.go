package tree

// A-67 Amendment 2 §14.1, "TREE §6.2, a withheld leaf" (-21-r G-20d-8): R1
// reaches a leaf value entity exactly when the operation's result carries
// or depends on its bytes. An extract (full, paths, since) carries them, so
// a leaf it cannot resolve is 502 incomplete_walk with declared_by the
// bucket node that binds it. A walk over keys and value_hash only (the
// node-only carrier, diff) never loads a leaf and is unaffected.

import (
	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

const withheldLeafN = 200

// bucketNodeOf answers the hash of the trie node whose bucket binds leaf.
func bucketNodeOf(t *testing.T, cs store.ContentStore, nodeHash, leaf hash.Hash) (hash.Hash, bool) {
	t.Helper()
	node, ok := LoadTrieNode(cs, nodeHash)
	if !ok {
		t.Fatalf("rig: node %s not held", nodeHash)
	}
	for _, e := range node.Data {
		if e.IsLink() {
			if h, ok := bucketNodeOf(t, cs, *e.Link, leaf); ok {
				return h, true
			}
			continue
		}
		for _, tu := range e.Bucket {
			if tu.ValueHash == leaf {
				return nodeHash, true
			}
		}
	}
	return hash.Hash{}, false
}

type withheldLeaf struct {
	h      *Handler
	cs     store.ContentStore
	li     store.LocationIndex
	pid    crypto.PeerID
	bs     []Binding
	leaf   hash.Hash // the leaf to withhold: one below the root
	bucket hash.Hash // the node whose bucket binds it
	root   hash.Hash // the trie root extract builds
}

// newWithheldLeaf binds withheldLeafN entities under local/w/ and picks a
// leaf that sits below the root, so declared_by its bucket node is
// distinguishable from declared_by the root.
func newWithheldLeaf(t *testing.T) *withheldLeaf {
	t.Helper()
	h, cs, li, pid := setup(t)
	r := &withheldLeaf{h: h, cs: cs, li: li, pid: pid}
	for i := 0; i < withheldLeafN; i++ {
		e := makeEntity(t, "test/doc", fmt.Sprintf("withheld-leaf %d", i))
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		key := fmt.Sprintf("k%03d", i)
		li.Set("local/w/"+key, e.ContentHash)
		r.bs = append(r.bs, Binding{Path: key, Hash: e.ContentHash})
	}
	root, err := BuildTrie(cs, r.bs)
	if err != nil {
		t.Fatal(err)
	}
	r.root = root
	for _, b := range r.bs {
		bucket, ok := bucketNodeOf(t, cs, root, b.Hash)
		if !ok {
			t.Fatalf("rig: leaf %s not bound by the trie", b.Hash)
		}
		if bucket != root {
			r.leaf, r.bucket = b.Hash, bucket
			return r
		}
	}
	t.Fatal("rig: every leaf sits in the root bucket; raise withheldLeafN")
	return nil
}

func (r *withheldLeaf) request(t *testing.T, mode string) *handler.Request {
	t.Helper()
	res := &types.ResourceTarget{Targets: []string{"local/w/"}}
	switch mode {
	case "full":
		return makeRequest(r.cs, r.li, r.pid, "system/tree", "extract", entity.Entity{}, res)
	case "paths":
		// Every key, so the paths-mode trie is the full one.
		var keys []string
		for _, b := range r.bs {
			keys = append(keys, b.Path)
		}
		p, _ := types.ExtractRequestData{Prefix: "local/w/", Paths: keys}.ToEntity()
		return makeRequest(r.cs, r.li, r.pid, "system/tree", "extract", p, res)
	case "since":
		since, err := BuildTrie(r.cs, nil)
		if err != nil {
			t.Fatal(err)
		}
		sinceEnt, _ := r.cs.Get(since)
		p, _ := types.ExtractRequestData{Prefix: "local/w/", Since: since}.ToEntity()
		req := makeRequest(r.cs, r.li, r.pid, "system/tree", "extract", p, res)
		req.Context.Included = map[hash.Hash]entity.Entity{since: sinceEnt}
		return req
	}
	t.Fatalf("rig: unknown mode %q", mode)
	return nil
}

func (r *withheldLeaf) extract(t *testing.T, mode string) (uint, entity.Envelope, types.ErrorData) {
	t.Helper()
	resp, err := r.h.Handle(context.Background(), r.request(t, mode))
	if err != nil {
		t.Fatal(err)
	}
	var env entity.Envelope
	var ed types.ErrorData
	if resp.Status == 200 {
		if err := ecf.Decode(resp.Result.Data, &env); err != nil {
			t.Fatal(err)
		}
	} else {
		ed, _ = types.ErrorDataFromEntity(resp.Result)
	}
	return resp.Status, env, ed
}

func TestWithheldLeaf_ExtractIsIncompleteWalk(t *testing.T) {
	for _, mode := range []string{"full", "paths", "since"} {
		t.Run(mode, func(t *testing.T) {
			r := newWithheldLeaf(t)
			// Control: every leaf held → 200, the leaf carried, the rig's root.
			st, env, ed := r.extract(t, mode)
			if st != 200 {
				t.Fatalf("control: %d %+v; want 200", st, ed)
			}
			if _, ok := env.Included[r.leaf]; !ok {
				t.Fatal("control: the leaf must ride in included")
			}
			if snap, _ := types.SnapshotDataFromEntity(env.Root); snap.Root != r.root {
				t.Fatalf("control: extract root %s, rig root %s", snap.Root, r.root)
			}
			// Withheld: the binding stays, the value entity is gone.
			if !r.cs.Remove(r.leaf) {
				t.Fatal("rig: leaf not removed")
			}
			st, _, ed = r.extract(t, mode)
			if st != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != r.leaf || ed.DeclaredBy != r.bucket {
				t.Fatalf("withheld leaf: %d %+v; want 502 incomplete_walk missing %s declared_by its bucket node %s (not the root %s)",
					st, ed, r.leaf, r.bucket, r.root)
			}
		})
	}
}

// The closure collector is strict on a leaf it must ship and skips one the
// receiver already holds. CollectTrieEntitiesExcept stays leaf-tolerant for
// a caller that filters what it carries afterwards (revision fetch-diff's
// readable filter): failing there on a leaf it would then drop would answer
// a held and a not-held unreadable leaf differently. The node-only carrier
// never loads a leaf.
func TestWithheldLeaf_Collectors(t *testing.T) {
	r := newWithheldLeaf(t)
	if !r.cs.Remove(r.leaf) {
		t.Fatal("rig: leaf not removed")
	}
	got := map[hash.Hash]entity.Entity{}
	wantIncomplete(t, "CollectTrieClosure", CollectTrieClosure(r.cs, r.root, nil, got), r.leaf, r.bucket)

	// A leaf in skip (the receiver's since closure) is not shipped, so its
	// absence here is not a miss.
	got = map[hash.Hash]entity.Entity{}
	if err := CollectTrieClosure(r.cs, r.root, map[hash.Hash]bool{r.leaf: true}, got); err != nil {
		t.Fatalf("skipped leaf: %v; want nil", err)
	}

	got = map[hash.Hash]entity.Entity{}
	if err := CollectTrieEntitiesExcept(r.cs, r.root, nil, got); err != nil {
		t.Fatalf("CollectTrieEntitiesExcept: %v; it omits a leaf, its caller decides", err)
	}
	if _, ok := got[r.leaf]; ok {
		t.Fatal("CollectTrieEntitiesExcept carried a leaf the store does not hold")
	}

	nodes := map[hash.Hash]entity.Entity{}
	if err := CollectTrieNodes(r.cs, r.root, nodes); err != nil {
		t.Fatalf("CollectTrieNodes: %v; a node-only walk never loads a leaf", err)
	}
	for _, b := range r.bs {
		if _, ok := nodes[b.Hash]; ok {
			t.Fatalf("CollectTrieNodes carried leaf %s; it carries nodes only", b.Hash)
		}
	}
	if _, ok := nodes[r.root]; !ok {
		t.Fatal("CollectTrieNodes: the root node must be carried")
	}
}
