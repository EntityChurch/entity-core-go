package revision

// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// §14.1 corrects §13.1's staging row: REVISION `merge` has no
// `source_envelope`, so it stages nothing. These tests drove that road until
// 2026-11-21; what is left proves a merge carrying one reads as if it did not.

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

// TestRevisionMergeHasNoSourceEnvelope — PROPOSAL-A-BINDING-ADMITS-ONLY-
// WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1 (the staging row's
// sites; arch -21-r §5, SA-PY-132): REVISION merge declares no
// source_envelope. A merge that carries one is read as if it did not: with no
// remote_version it names no version (400 invalid_params), and with one that
// only the envelope carries the version is not held (404 version_not_found).
// Either way none of the carried bytes reach the store and nothing is bound.
// go accepted the field until 2026-11-21, so the same request was a merge at
// go and a refusal at a peer that does not declare it.
func TestRevisionMergeHasNoSourceEnvelope(t *testing.T) {
	c := newStagingCarry(t, 20, 10)
	for _, tc := range []struct {
		name   string
		params map[string]any
		want   uint
		code   string
	}{
		{"envelope alone", map[string]any{"prefix": "test/", "source_envelope": cbor.RawMessage(c.raw)}, 400, "invalid_params"},
		{"envelope and its head", map[string]any{"prefix": "test/", "remote_version": c.version, "source_envelope": cbor.RawMessage(c.raw)}, 404, "version_not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hctx := newTestContext()
			h := NewHandler()
			before := snapshotIndex(hctx)
			resp := doRev(t, h, hctx, "merge", tc.params)
			if code := errorCode(resp); resp.Status != tc.want || code != tc.code {
				t.Fatalf("a REVISION merge carrying a source_envelope answered %d %q, want %d %q: the field is not merge's", resp.Status, code, tc.want, tc.code)
			}
			if got := heldOf(hctx.Store, c.named); got != 0 {
				t.Errorf("the store holds %d of the %d entities the envelope's version names", got, len(c.named))
			}
			if got := heldOf(hctx.Store, c.junk); got != 0 {
				t.Errorf("the store holds %d of %d carried padding entities", got, len(c.junk))
			}
			if store.DurableContent(hctx.Store).Has(c.fetchRes) {
				t.Errorf("the store holds the envelope's fetch-result root")
			}
			if after := snapshotIndex(hctx); !sameIndex(before, after) {
				t.Errorf("the merge bound something: %d bindings before, %d after", len(before), len(after))
			}
		})
	}
}
