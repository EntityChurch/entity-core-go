package revision

// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// §13.1, the REVISION `merge` `source_envelope` row [MUST], and its §13.3
// conformance row: supplied bytes are staged for the operation, and the peer
// persists only what the operation binds and the nodes it computes. A dry_run
// and a refused merge carrying N bytes leave the store holding none of them.

import (
	"context"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// stagingCarry is a remote version of test/ with n files, the envelope that
// carries it (the version, every trie node and leaf, and `junk` entities no
// version names), and the hashes of each group.
type stagingCarry struct {
	raw      []byte
	version  hash.Hash
	fetchRes hash.Hash
	named    []hash.Hash // the version, its trie nodes and leaves
	junk     []hash.Hash
}

func doRev(t *testing.T, h *Handler, hctx *handler.HandlerContext, op string, params any) *handler.Response {
	t.Helper()
	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, op, params))
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return resp
}

func commitPrefix(t *testing.T, h *Handler, hctx *handler.HandlerContext, prefix string) hash.Hash {
	t.Helper()
	resp := doRev(t, h, hctx, "commit", types.RevisionCommitParamsData{Prefix: prefix})
	if resp.Status != 200 {
		t.Fatalf("commit %s: %d", prefix, resp.Status)
	}
	res, err := types.RevisionCommitResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res.Version
}

func newStagingCarry(t *testing.T, n, junk int) stagingCarry {
	t.Helper()
	src := newTestContext()
	h := NewHandler()
	for i := 0; i < n; i++ {
		storeEntity(t, src, fmt.Sprintf("test/remote-%03d", i), "test/document", map[string]string{"c": fmt.Sprintf("remote %d", i)})
	}
	v := commitPrefix(t, h, src, "test/")
	vEnt, _ := src.Store.Get(v)
	ver, _ := types.RevisionEntryDataFromEntity(vEnt)
	reach := map[hash.Hash]bool{}
	tree.CollectReachableHashes(src.Store, ver.Root, reach)

	c := stagingCarry{version: v}
	included := map[hash.Hash]entity.Entity{v: vEnt}
	c.named = append(c.named, v)
	for rh := range reach {
		e, ok := src.Store.Get(rh)
		if !ok {
			t.Fatalf("source store lacks %s", rh)
		}
		included[rh] = e
		c.named = append(c.named, rh)
	}
	for i := 0; i < junk; i++ {
		e, err := entity.NewEntity("test/padding", cbor.RawMessage(fmt.Appendf(nil, "\x6c%012d", i)))
		if err != nil {
			t.Fatal(err)
		}
		included[e.ContentHash] = e
		c.junk = append(c.junk, e.ContentHash)
	}
	root, err := types.RevisionFetchResultData{Head: v}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	c.fetchRes = root.ContentHash
	envEnt, err := entity.Envelope{Root: root, Included: included}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if c.raw, err = ecf.Encode(envEnt); err != nil {
		t.Fatal(err)
	}
	return c
}

func heldOf(cs store.ContentStore, hs []hash.Hash) int {
	n := 0
	for _, h := range hs {
		if store.DurableContent(cs).Has(h) {
			n++
		}
	}
	return n
}

func TestStaging_RefusedAndDryRunMergePersistNothing(t *testing.T) {
	const n, junk = 40, 25
	yes := true
	for _, tc := range []struct {
		name     string
		diverged bool
		refuse   bool
		dryRun   bool
		want     uint
	}{
		{"fast-forward refused", false, true, false, 403},
		{"fast-forward dry_run", false, false, true, 200},
		{"three-way refused", true, true, false, 403},
		{"three-way dry_run", true, false, true, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newStagingCarry(t, n, junk)
			hctx := newTestContext()
			h := NewHandler()
			if tc.diverged {
				storeEntity(t, hctx, "test/mine", "test/document", map[string]string{"c": "mine"})
				commitPrefix(t, h, hctx, "test/")
			}
			if tc.refuse {
				capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
					Operations: types.CapabilityScope{Include: []string{"*"}},
					Resources:  types.CapabilityScope{Include: []string{"other/*"}},
				}}, CreatedAt: 1000}.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				hctx.CallerCapability = capEnt
			}
			params := types.RevisionMergeParamsData{Prefix: "test/", SourceEnvelope: c.raw}
			if tc.dryRun {
				params.DryRun = &yes
			}
			before := hctx.Store.Len()
			resp := doRev(t, h, hctx, "merge", params)
			if resp.Status != tc.want {
				t.Fatalf("merge answered %d, want %d", resp.Status, tc.want)
			}
			if got := heldOf(hctx.Store, c.named); got != 0 {
				t.Errorf("the store holds %d of the %d entities the carried version names; a %s persists none", got, len(c.named), tc.name)
			}
			if got := heldOf(hctx.Store, c.junk); got != 0 {
				t.Errorf("the store holds %d of %d carried padding entities", got, len(c.junk))
			}
			if store.DurableContent(hctx.Store).Has(c.fetchRes) {
				t.Errorf("the store holds the envelope's fetch-result root")
			}
			// Nothing carried reached the store; a three-way dry_run may
			// still compute (and keep) the empty trie as its base.
			if after := hctx.Store.Len(); after > before+1 {
				t.Errorf("the store grew from %d to %d entities", before, after)
			}
		})
	}
}

func TestStaging_MergePersistsWhatItBindsAndNothingElse(t *testing.T) {
	c := newStagingCarry(t, 30, 20)
	for _, diverged := range []bool{false, true} {
		t.Run(fmt.Sprintf("diverged=%v", diverged), func(t *testing.T) {
			hctx := newTestContext()
			h := NewHandler()
			if diverged {
				storeEntity(t, hctx, "test/mine", "test/document", map[string]string{"c": "mine"})
				commitPrefix(t, h, hctx, "test/")
			}
			resp := doRev(t, h, hctx, "merge", types.RevisionMergeParamsData{Prefix: "test/", SourceEnvelope: c.raw})
			if resp.Status != 200 {
				t.Fatalf("merge answered %d", resp.Status)
			}
			if got := heldOf(hctx.Store, c.named); got != len(c.named) {
				t.Errorf("the store holds %d of the %d entities the taken version names; all are kept", got, len(c.named))
			}
			if got := heldOf(hctx.Store, c.junk); got != 0 {
				t.Errorf("the store holds %d carried entities no version names", got)
			}
			if store.DurableContent(hctx.Store).Has(c.fetchRes) {
				t.Errorf("the store holds the envelope's fetch-result root, which nothing binds")
			}
		})
	}
}
