package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestNotFound_NamedCodes pins the (status, code) pair at every REVISION site
// where the text names a specific not-found code. Each of these answered the
// generic `not_found` until it was aligned with the text:
//
//   - EXTENSION-REVISION §4.4.5 resolve: error(404, "no_conflict")
//   - §4.4.11 branch delete, §4.4.12 checkout by branch: error(404, "branch_not_found")
//   - §4.4.13 tag delete: error(404, "tag_not_found")
//   - §4.4.14 diff, §4.4.15 cherry-pick, §4.4.16 revert: error(404, "version_not_found")
//   - merge `remote_version`, checkout by version, branch create `from`, tag
//     create `version`: 404 version_not_found, per
//     PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
//     (DRAFT 3 Am. 1) §3 — landed text names no code for these.
func TestNotFound_NamedCodes(t *testing.T) {
	// A syntactically valid hash the store does not hold.
	unheld := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for i := range unheld.Digest[:hash.SHA256DigestSize] {
		unheld.Digest[i] = 0xEE
	}

	rows := []struct {
		name     string
		op       string
		params   func(held hash.Hash) interface{}
		wantCode string
	}{
		{"diff base not held", "diff", func(held hash.Hash) interface{} {
			return types.RevisionDiffParamsData{Prefix: "data/", Base: unheld, Target: held}
		}, "version_not_found"},
		{"diff target not held", "diff", func(held hash.Hash) interface{} {
			return types.RevisionDiffParamsData{Prefix: "data/", Base: held, Target: unheld}
		}, "version_not_found"},
		{"cherry-pick version not held", "cherry-pick", func(hash.Hash) interface{} {
			return types.RevisionCherryPickParamsData{Prefix: "data/", Version: unheld}
		}, "version_not_found"},
		{"revert version not held", "revert", func(hash.Hash) interface{} {
			return types.RevisionRevertParamsData{Prefix: "data/", Version: unheld}
		}, "version_not_found"},
		{"merge remote_version not held", "merge", func(hash.Hash) interface{} {
			return types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: unheld}
		}, "version_not_found"},
		{"checkout version not held", "checkout", func(hash.Hash) interface{} {
			return types.RevisionCheckoutParamsData{Prefix: "data/", Version: unheld}
		}, "version_not_found"},
		{"checkout branch not held", "checkout", func(hash.Hash) interface{} {
			return types.RevisionCheckoutParamsData{Prefix: "data/", Branch: "no-such-branch"}
		}, "branch_not_found"},
		{"branch create from not held", "branch", func(hash.Hash) interface{} {
			return types.RevisionBranchParamsData{Prefix: "data/", Action: "create", Name: "b", From: unheld}
		}, "version_not_found"},
		{"branch delete name not held", "branch", func(hash.Hash) interface{} {
			return types.RevisionBranchParamsData{Prefix: "data/", Action: "delete", Name: "no-such-branch"}
		}, "branch_not_found"},
		{"tag create version not held", "tag", func(hash.Hash) interface{} {
			return types.RevisionTagParamsData{Prefix: "data/", Action: "create", Name: "t", Version: unheld}
		}, "version_not_found"},
		{"tag delete name not held", "tag", func(hash.Hash) interface{} {
			return types.RevisionTagParamsData{Prefix: "data/", Action: "delete", Name: "no-such-tag"}
		}, "tag_not_found"},
		{"resolve with no conflict", "resolve", func(held hash.Hash) interface{} {
			return types.RevisionResolveParamsData{Prefix: "data/", Path: "file", Resolved: &held}
		}, "no_conflict"},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			h := NewHandler()
			hctx := newTestContext()
			storeEntity(t, hctx, "data/file", "test/document", map[string]string{"x": "y"})
			resp, err := h.Handle(context.Background(),
				makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
			if err != nil || resp.Status != 200 {
				t.Fatalf("setup commit: status %d err %v", resp.Status, err)
			}
			commit, _ := types.RevisionCommitResultDataFromEntity(resp.Result)

			resp, err = h.Handle(context.Background(), makeRequest(t, hctx, row.op, row.params(commit.Version)))
			if err != nil {
				t.Fatal(err)
			}
			e, _ := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != 404 || e.Code != row.wantCode {
				t.Fatalf("got (%d, %q), want (404, %q)", resp.Status, e.Code, row.wantCode)
			}
		})
	}
}
