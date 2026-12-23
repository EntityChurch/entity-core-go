package tree

import (
	"context"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Regression teeth for two of the three tree defects fixed 2026-11-19 (the
// third, since-mode extract's per-binding filter, left with the withdrawn
// `since` parameter: EXTENSION-TREE 4.19 §6.1).

func treeReq(h *Handler, hctx *handler.HandlerContext, op string, params entity.Entity, res *types.ResourceTarget) (*handler.Response, error) {
	hctx.Resource = res
	return h.Handle(context.Background(), &handler.Request{Path: "system/tree", Operation: op, Params: params, Context: hctx})
}

// TestPutCAS409DoesNotNameTheCurrentHash: a CAS miss on tree:put answers 409
// hash_mismatch without printing the hash currently bound, which a caller that
// may write the path but not read it must not learn (A-67's hash-learning
// half). Both arms: CAS-create over a bound path, and CAS-replace with a wrong
// expected_hash.
func TestPutCAS409DoesNotNameTheCurrentHash(t *testing.T) {
	h, cs, li, pid, _ := filterHarness(t)
	current := makeEntity(t, "test/doc", "bound by someone else")
	cs.Put(current)
	li.Set("test/a", current.ContentHash)
	mine := makeEntity(t, "test/doc", "the writer's bytes")

	for _, tc := range []struct {
		name     string
		expected *hash.Hash
	}{
		{"create", &hash.Hash{}},
		{"replace", &mine.ContentHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, res, err := CreatePutRequestCAS("test/a", &mine, tc.expected)
			if err != nil {
				t.Fatal(err)
			}
			hctx := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li, HandlerPattern: "system/tree"}
			resp, err := treeReq(h, hctx, "put", p, res)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 409 {
				t.Fatalf("CAS miss: got %d, want 409", resp.Status)
			}
			ed, err := types.ErrorDataFromEntity(resp.Result)
			if err != nil {
				t.Fatal(err)
			}
			if ed.Code != "hash_mismatch" {
				t.Fatalf("CAS miss: code %q, want hash_mismatch", ed.Code)
			}
			if strings.Contains(ed.Message, current.ContentHash.String()) {
				t.Errorf("the 409 names the current binding's hash: %q", ed.Message)
			}
		})
	}
}

// TestCheckPathPermRefusesAnUndecodableCapability: a caller capability that is
// present and does not decode is refused by the shared per-path check, so
// merge (put on its targets) and extract (get on its prefix) answer 403. It
// failed open until 2026-11-19.
func TestCheckPathPermRefusesAnUndecodableCapability(t *testing.T) {
	h, cs, li, pid, _ := filterHarness(t)
	garbage, err := entity.NewEntity("system/capability/token", cbor.RawMessage{0x01})
	if err != nil {
		t.Fatal(err)
	}
	hctx := func() *handler.HandlerContext {
		return &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li, HandlerPattern: "system/tree", CallerCapability: garbage}
	}
	if checkPathPerm(hctx(), "get", "test/a") {
		t.Fatal("checkPathPerm passed an undecodable caller capability")
	}

	leaf := makeEntity(t, "test/doc", "leaf")
	cs.Put(leaf)
	root, _ := BuildTrie(cs, []Binding{{Path: "a", Hash: leaf.ContentHash}})
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	snap, _ := cs.Put(snapEnt)
	mp, _ := types.MergeRequestData{Source: snap, TargetPrefix: "test/"}.ToEntity()
	// The snapshot and its trie are carried, so they are admitted (A-67: a
	// held snapshot named by hash alone answers as not held; core -L Am. 3
	// item 5: so does a held trie node) and the put check is what refuses.
	mctx := hctx()
	mctx.Included = map[hash.Hash]entity.Entity{snap: snapEnt}
	CollectTrieEntitiesExcept(cs, root, nil, mctx.Included)
	if resp, err := treeReq(h, mctx, "merge", mp, nil); err != nil || resp.Status != 403 {
		t.Errorf("merge under an undecodable capability: got %v / %v, want 403", resp, err)
	}
	if li.Has("test/a") {
		t.Error("merge under an undecodable capability bound test/a")
	}
	ep, _ := types.ExtractRequestData{Prefix: "test/"}.ToEntity()
	if resp, err := treeReq(h, hctx(), "extract", ep, &types.ResourceTarget{Targets: []string{"test/"}}); err != nil || resp.Status != 403 {
		t.Errorf("extract under an undecodable capability: got %v / %v, want 403", resp, err)
	}
}
