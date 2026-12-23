package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// H-7 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3c): a merge rule for one call. Both halves outrank every step of §5.1, a
// half left empty falls to the cascade, the values are never written, and a
// value outside §2.3's tables is refused before anything moves.

func writeMatchAllDeletionCfg(t *testing.T, h *Handler, hctx *handler.HandlerContext, resolution string) {
	t.Helper()
	resp, err := h.Handle(context.Background(), makeMergeConfigRequest(t, hctx, types.RevisionMergeConfigParamsData{
		Scope:  "path",
		Name:   "all",
		Action: "set",
		Config: &types.RevisionMergeConfigData{Pattern: "*", DeletionResolution: resolution},
	}))
	if err != nil || resp.Status != 200 {
		t.Fatalf("write match-all cfg: status=%v err=%v", resp, err)
	}
}

// REV-PULL-PER-CALL-RULE's merge half: a match-all preserve-on-conflict
// config, a delete on one side and an edit on the other. The per-call
// deletion-wins resolves it as a delete; the same merge without it keeps the
// edit. And the call wrote nothing: the config still answers preserve.
func TestPerCallDeletionResolution_OutranksTheCascade(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	cs := hctx.Store
	writeMatchAllDeletionCfg(t, h, hctx, string(deletionStrategyPreserveOnConflict))

	mustPutMarker(t, cs)
	base := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	edit := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "edit"})
	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "f", Hash: base}})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "f", Hash: types.CanonicalDeletionMarkerHash()}})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "f", Hash: edit}})

	run := func(o mergeOverride) hash.Hash {
		t.Helper()
		merged, _, conflicts := mustTrieMerge(context.Background(), cs, hctx, "data/", o,
			baseRoot, localRoot, remoteRoot, hash.Hash{}, hash.Hash{})
		if len(conflicts) != 0 {
			t.Fatalf("override %+v: unexpected conflicts %v", o, conflicts)
		}
		return merged["f"]
	}
	if got := run(mergeOverride{deletionResolution: string(deletionStrategyDeletionWins)}); !types.IsDeletionMarker(got) {
		t.Fatalf("per-call deletion-wins under a match-all preserve config: f = %s, want the marker", got)
	}
	if got := run(mergeOverride{}); got != edit {
		t.Fatalf("no per-call rule: f = %s, want the edit (the cascade's preserve-on-conflict)", got)
	}
	// A per-call strategy is the OTHER half: it must not decide a delete.
	if got := run(mergeOverride{strategy: string(strategySourceWins)}); got != edit {
		t.Fatalf("per-call strategy alone decided a delete-against-edit path: f = %s", got)
	}
	if got := resolveDeletionStrategy(hctx, "data/", "f"); got != deletionStrategyPreserveOnConflict {
		t.Fatalf("the per-call value was written: the cascade now answers %q", got)
	}
}

// REV-PER-CALL-OUTRANKS-PATH: a path config on *.md with strategy manual
// leaves an edit-against-edit path a conflict; a per-call strategy decides it.
func TestPerCallStrategy_OutranksAPathConfig(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	cs := hctx.Store
	writeMergeCfg(t, h, hctx, "md", "*.md", strategyManual)

	base := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	loc := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "local"})
	rem := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "remote"})
	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "a.md", Hash: base}})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "a.md", Hash: loc}})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{{Path: "a.md", Hash: rem}})

	_, _, conflicts := mustTrieMerge(context.Background(), cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot, hash.Hash{}, hash.Hash{})
	if len(conflicts) != 1 {
		t.Fatalf("control: the manual path config should leave a.md a conflict, got %d conflicts", len(conflicts))
	}
	merged, _, conflicts := mustTrieMerge(context.Background(), cs, hctx, "data/", mergeOverride{strategy: string(strategyTargetWins)},
		baseRoot, localRoot, remoteRoot, hash.Hash{}, hash.Hash{})
	if len(conflicts) != 0 || merged["a.md"] != loc {
		t.Fatalf("per-call target-wins: conflicts=%d a.md=%s, want 0 and the local value", len(conflicts), merged["a.md"])
	}
}

// REV-PER-CALL-REJECTS: merge and pull refuse a per-call value outside §2.3's
// tables with 400 invalid_strategy, and move nothing. pull refuses before its
// first outbound call.
func TestPerCallRule_RejectsBeforeAnythingMoves(t *testing.T) {
	bad := []mergeOverride{
		{deletionResolution: "keep-both"},
		{deletionResolution: "lww"},
		{deletionResolution: "no-such-rule"},
		{strategy: "no-such-strategy"},
		{strategy: "handler"}, // the sentinel needs a companion field a call cannot carry
	}
	for _, o := range bad {
		h := NewHandler()
		hctx := newTestContext()
		storeEntity(t, hctx, "data/f", "test/document", map[string]string{"k": "v"})
		if r, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})); r.Status != 200 {
			t.Fatal("setup commit")
		}
		head, _ := hctx.LocationIndex.Get(headPath(testPH(hctx, "data/")))

		resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "merge", types.RevisionMergeParamsData{
			Prefix: "data/", RemoteVersion: head, Strategy: o.strategy, DeletionResolution: o.deletionResolution,
		}))
		if code := errCode(t, resp); resp.Status != 400 || code != "invalid_strategy" {
			t.Errorf("merge %+v: %d %q, want 400 invalid_strategy", o, resp.Status, code)
		}

		calls := 0
		hctx.Execute = func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
			calls++
			return nil, nil
		}
		resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "pull", types.RevisionPullParamsData{
			Prefix: "data/", Remote: testRemote, Strategy: o.strategy, DeletionResolution: o.deletionResolution,
		}))
		if code := errCode(t, resp); resp.Status != 400 || code != "invalid_strategy" {
			t.Errorf("pull %+v: %d %q, want 400 invalid_strategy", o, resp.Status, code)
		}
		if calls != 0 {
			t.Errorf("pull %+v made %d outbound calls before refusing", o, calls)
		}
		if now, _ := hctx.LocationIndex.Get(headPath(testPH(hctx, "data/"))); now != head {
			t.Errorf("%+v moved the head", o)
		}
	}
}

func errCode(t *testing.T, resp *handler.Response) string {
	t.Helper()
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return ed.Code
}

// EXTENSION-REVISION 4.0 §5.1, end to end through pull (two in-memory peers;
// the outbound fetch/fetch-entities route to the remote's handler): "a
// per-call value never reaches a path the sync merge decided". The follower
// deletes f, the remote edits it; the default preserve-on-conflict decides
// the edit with no record, so a pull carrying deletion_resolution:
// deletion-wins keeps the edit, as the same pull without it does. Restated
// from the retired REV-PULL-PER-CALL-RULE, whose per-call deletion-wins landed
// the delete; the asked merge over an open path is REV-ASKED-MERGE-DECIDES.
func TestPull_APerCallRuleNeverReachesADecidedPath(t *testing.T) {
	for _, tc := range []struct {
		name       string
		resolution string
		wantDelete bool
	}{
		{"per-call deletion-wins", string(deletionStrategyDeletionWins), false},
		{"no per-call rule", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler()
			local, remote := newTestContext(), newTestContext()
			remoteH := NewHandler()
			local.Execute = func(ctx context.Context, uri, op string, params entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
				return remoteH.Handle(ctx, &handler.Request{Operation: op, Params: params, Context: remote})
			}
			do := func(hh *Handler, hctx *handler.HandlerContext, op string, p interface{}) *handler.Response {
				t.Helper()
				resp, err := hh.Handle(context.Background(), makeRequest(t, hctx, op, p))
				if err != nil {
					t.Fatalf("%s: %v", op, err)
				}
				return resp
			}
			pull := func(resolution string) *handler.Response {
				return do(h, local, "pull", types.RevisionPullParamsData{
					Prefix: "data/", RemotePrefix: "/" + string(remote.LocalPeerID) + "/data/",
					Remote: string(remote.LocalPeerID), DeletionResolution: resolution,
				})
			}
			writeMatchAllDeletionCfg(t, h, local, string(deletionStrategyPreserveOnConflict))

			storeEntity(t, remote, "data/f", "test/document", map[string]string{"k": "base"})
			storeEntity(t, remote, "data/stable", "test/document", map[string]string{"k": "s"})
			if r := do(remoteH, remote, "commit", types.RevisionCommitParamsData{Prefix: "data/"}); r.Status != 200 {
				t.Fatalf("remote base commit: %d", r.Status)
			}
			if r := pull(""); r.Status != 200 {
				t.Fatalf("initial pull: %d %s", r.Status, errCode(t, r))
			}
			if _, ok := local.LocationIndex.Get("data/f"); !ok {
				t.Fatal("setup: the initial pull did not land f")
			}
			edit := storeEntity(t, remote, "data/f", "test/document", map[string]string{"k": "edit"})
			if r := do(remoteH, remote, "commit", types.RevisionCommitParamsData{Prefix: "data/"}); r.Status != 200 {
				t.Fatal("remote edit commit")
			}
			local.LocationIndex.Remove("data/f")
			if r := do(h, local, "commit", types.RevisionCommitParamsData{Prefix: "data/"}); r.Status != 200 {
				t.Fatal("local delete commit")
			}

			r := pull(tc.resolution)
			if r.Status != 200 {
				t.Fatalf("pull: %d %s", r.Status, errCode(t, r))
			}
			got, bound := local.LocationIndex.Get("data/f")
			deleted := !bound || types.IsDeletionMarker(got)
			if deleted != tc.wantDelete {
				t.Fatalf("after pull: f bound=%v (%s), deleted=%v, want deleted=%v", bound, got, deleted, tc.wantDelete)
			}
			if !tc.wantDelete && got != edit {
				t.Fatalf("after pull: f = %s, want the remote's edit", got)
			}
		})
	}
}
