package revision

// H-11 item 3 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-
// DELETE-NAMES-ITS-PREFIX §3e.3 [MUST]): an apply that does not finish is
// completed before the peer serves the prefix. Every REVISION operation that
// reads the prefix's tree or head, or moves head, completes it first — not
// only the transcriptions. Each is driven through the applyStopHook seam: a
// merge stops partway, then the operation runs, and the apply must already
// be complete when it answers.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestH11_EveryOperationCompletesAPendingApply(t *testing.T) {
	const n = 40
	ops := []struct {
		op     string
		params func(v hash.Hash) interface{}
		// check is the operation's own consequence, read after it answered.
		check func(t *testing.T, f *autoVersionFixture, v hash.Hash)
	}{
		{"commit", func(hash.Hash) interface{} { return types.RevisionCommitParamsData{Prefix: "data/"} },
			func(t *testing.T, f *autoVersionFixture, v hash.Hash) {
				// The commit was taken over the whole tree, from the applied
				// version: head is v, or a version descending from v.
				head, _ := f.head("data/")
				if head != v {
					hv := f.loadVersion(t, head)
					if len(hv.Parents) != 1 || hv.Parents[0] != v {
						t.Errorf("commit recorded %s with parents %v; want v %s or its child — it committed from the half-applied tree", head, hv.Parents, v)
					}
				}
			}},
		{"checkout", func(v hash.Hash) interface{} { return types.RevisionCheckoutParamsData{Prefix: "data/", Version: v} }, nil},
		{"status", func(hash.Hash) interface{} { return types.RevisionStatusParamsData{Prefix: "data/"} }, nil},
		{"log", func(hash.Hash) interface{} { return types.RevisionLogParamsData{Prefix: "data/"} }, nil},
		{"branch", func(hash.Hash) interface{} {
			return types.RevisionBranchParamsData{Prefix: "data/", Action: "create", Name: "b"}
		}, func(t *testing.T, f *autoVersionFixture, v hash.Hash) {
			if got, _ := f.li.Get(branchPath(f.prefixHash("data/"), "b")); got != v {
				t.Errorf("branch created at %s, want the applied version %s", got, v)
			}
		}},
		{"tag", func(hash.Hash) interface{} {
			return types.RevisionTagParamsData{Prefix: "data/", Action: "create", Name: "t"}
		}, func(t *testing.T, f *autoVersionFixture, v hash.Hash) {
			if got, _ := f.li.Get(tagPath(f.prefixHash("data/"), "t")); got != v {
				t.Errorf("tag created at %s, want the applied version %s", got, v)
			}
		}},
		{"resolve", func(hash.Hash) interface{} {
			return types.RevisionResolveParamsData{Prefix: "data/", Path: "no-such-conflict"}
		}, nil},
		{"fetch", func(hash.Hash) interface{} { return types.RevisionFetchParamsData{Prefix: "data/"} }, nil},
		{"fetch-diff", func(hash.Hash) interface{} { return types.RevisionFetchDiffParamsData{Prefix: "data/"} }, nil},
		{"push", func(hash.Hash) interface{} { return types.RevisionPushParamsData{Prefix: "data/", Remote: testRemote} },
			func(t *testing.T, f *autoVersionFixture, v hash.Hash) {
				if got, _ := f.li.Get(remotePath(f.prefixHash("data/"), testRemote)); got != v {
					t.Errorf("push recorded %s for the remote, want the applied version %s", got, v)
				}
			}},
	}
	for _, tc := range ops {
		t.Run(tc.op, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			f.enableTracking(t, "data/")
			f.enableAutoVersion(t, "data/", nil)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			hctx := newTestContextWithFixture(f)
			ph := f.prefixHash("data/")

			v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
			applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
			resp, err := h.merge(context.Background(), makeRequest(t, f.underApplier(t, hctx), "merge", suppliedMerge("data/", v)), suppliedWhole(t, f.cs, v))
			applyStopHook = nil
			if err != nil || resp.Status != 500 {
				t.Fatalf("the stopped merge answered %v / %d, want 500", err, resp.Status)
			}
			if rec, ok := f.applying(t, ph); !ok || rec.Version != v {
				t.Fatalf("rig: after the stop the apply record is %v (bound=%v), want %s", rec, ok, v)
			}

			resp = runWithin(t, tc.op, func() *handler.Response {
				r, err := h.Handle(context.Background(), makeRequest(t, hctx, tc.op, tc.params(v)))
				if err != nil {
					t.Errorf("%s: %v", tc.op, err)
				}
				return r
			})
			if resp != nil && resp.Status >= 500 {
				t.Errorf("%s answered %d", tc.op, resp.Status)
			}
			if _, ok := f.li.Get(applyingPath(ph)); ok {
				t.Errorf("%s ran over an unfinished apply: the apply record survived it", tc.op)
			}
			if tc.op != "commit" {
				if got, _ := f.head("data/"); got != v {
					t.Errorf("after %s head is %s, want the applied version %s", tc.op, got, v)
				}
			}
			assertBound(t, f, "data/", added)
			if tc.check != nil {
				tc.check(t, f, v)
			}
		})
	}
}
