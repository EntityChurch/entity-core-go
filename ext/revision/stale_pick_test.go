package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestStalePickAndRevert_CarryNoVersionAndNameWhatWasAsked is REV-STALE-PICK-1
// (kept-version §3q.3, rust R-11e-1 taken): a stale cherry-pick or revert made
// no version, so its answer carries none, and source / reverted are as the
// request named them. go sent a zero hash for all three until 2026-12-11.
// Mutation: drop omitzero from either result's version → a version key, red;
// drop Source / Reverted from staleCherryPick / staleRevert → a zero hash, red.
func TestStalePickAndRevert_CarryNoVersionAndNameWhatWasAsked(t *testing.T) {
	asked := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: hash.ExtendDigest([32]byte{0x5a})}
	for _, c := range []struct {
		name, field string
		resp        *handler.Response
	}{
		{"cherry-pick", "source", staleCherryPick(asked)},
		{"revert", "reverted", staleRevert(asked)},
	} {
		var m map[string]any
		if err := ecf.Decode(c.resp.Result.Data, &m); err != nil {
			t.Fatalf("%s: decode: %v", c.name, err)
		}
		if c.resp.Status != 200 || m["status"] != "stale_local_head_retry" {
			t.Fatalf("%s: %d %v, want 200 stale_local_head_retry", c.name, c.resp.Status, m["status"])
		}
		if _, has := m["version"]; has {
			t.Errorf("%s: a stale answer carries version %v; it made none", c.name, m["version"])
		}
		var got hash.Hash
		raw, _ := ecf.Encode(m[c.field])
		if err := ecf.Decode(raw, &got); err != nil || got != asked {
			t.Errorf("%s: %s = %v (%v), want the version the request named", c.name, c.field, got, err)
		}
	}
}

// headMovingStore moves head the first time the handler stores a version
// entry after arm: between the operation's read of head and its
// compare-and-swap, the race no wire caller can order (REV-STALE-PICK-1,
// kept-version §3s.2: an in-process row, a hook at that point).
type headMovingStore struct {
	store.ContentStore
	li    store.LocationIndex
	path  string
	to    hash.Hash
	armed bool
	moved bool
}

func (s *headMovingStore) Put(e entity.Entity) (hash.Hash, error) {
	h, err := s.ContentStore.Put(e)
	if s.armed && !s.moved && e.Type == types.TypeRevisionEntry && h != s.to {
		s.moved = true
		s.li.Set(s.path, s.to)
	}
	return h, err
}

// TestStalePickAndRevert_HeadMovesBeforeTheSwap is REV-STALE-PICK-1 through
// the handler: head moves after cherry-pick / revert read it and before the
// swap → 200 stale_local_head_retry, no version key, source / reverted as
// asked, and head left where the other writer put it. Mutation (executed
// 2026-12-12): fill Version with the built version in staleCherryPick /
// staleRevert's callers → a version key, red.
func TestStalePickAndRevert_HeadMovesBeforeTheSwap(t *testing.T) {
	for _, op := range []string{"cherry-pick", "revert"} {
		t.Run(op, func(t *testing.T) {
			h := NewHandler()
			hctx := newTestContext()
			ms := &headMovingStore{ContentStore: hctx.Store, li: hctx.LocationIndex}
			hctx.Store = ms
			ph := testPH(hctx, "data/")

			storeEntity(t, hctx, "data/f", "test/document", map[string]string{"v": "base"})
			resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
			base, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
			storeEntity(t, hctx, "data/g", "test/document", map[string]string{"v": "next"})
			resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
			next, _ := types.RevisionCommitResultDataFromEntity(resp.Result)

			asked, field := next.Version, "reverted"
			var params any = types.RevisionRevertParamsData{Prefix: "data/", Version: next.Version}
			if op == "cherry-pick" {
				// Head back at base; next is the version picked.
				keepOnBranch(t, hctx, "data/", "feature", next.Version)
				hctx.LocationIndex.Set(headPath(ph), base.Version)
				hctx.LocationIndex.Remove("data/g")
				field = "source"
				params = types.RevisionCherryPickParamsData{Prefix: "data/", Version: next.Version}
			}
			curHead, _ := hctx.LocationIndex.Get(headPath(ph))
			baseVer, _ := loadVersion(hctx, base.Version)
			other, _ := types.RevisionEntryData{Root: baseVer.Root, Parents: []hash.Hash{curHead}}.ToEntity()
			ms.ContentStore.Put(other)
			ms.path, ms.to, ms.armed = headPath(ph), other.ContentHash, true

			resp, err := h.Handle(context.Background(), makeRequest(t, hctx, op, params))
			if err != nil {
				t.Fatal(err)
			}
			if !ms.moved {
				t.Fatal("rig: head never moved; the operation stored no version entry")
			}
			var m map[string]any
			if err := ecf.Decode(resp.Result.Data, &m); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.Status != 200 || m["status"] != "stale_local_head_retry" {
				t.Fatalf("%d %v; want 200 stale_local_head_retry", resp.Status, m)
			}
			if _, has := m["version"]; has {
				t.Errorf("a stale answer carries version %v; it made none", m["version"])
			}
			var got hash.Hash
			raw, _ := ecf.Encode(m[field])
			if err := ecf.Decode(raw, &got); err != nil || got != asked {
				t.Errorf("%s = %v (%v); want %s, the version the request named", field, got, err, asked)
			}
			if hd, _ := hctx.LocationIndex.Get(headPath(ph)); hd != other.ContentHash {
				t.Errorf("head = %s; want %s, where the other writer put it", hd, other.ContentHash)
			}
		})
	}
}
