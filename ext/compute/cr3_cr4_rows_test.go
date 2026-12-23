package compute

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The compute rows EXTENSION-COMPUTE 3.40 folded with (compute proposal
// Amendment 1 §9.3), in process:
//
//	CR-3 a store read that fails does not freeze
//	CR-4 the allowance is the authorizing entry's

// faultyContent is a content store whose checked read of one hash fails
// while fail is set, and whose plain Get reports that read as a miss, as a
// store does whose error channel is only GetErr.
type faultyContent struct {
	store.ContentStore
	target hash.Hash
	fail   bool
}

func (f *faultyContent) Get(h hash.Hash) (entity.Entity, bool) {
	if f.fail && h == f.target {
		return entity.Entity{}, false
	}
	return f.ContentStore.Get(h)
}

func (f *faultyContent) GetErr(h hash.Hash) (entity.Entity, bool, error) {
	if f.fail && h == f.target {
		return entity.Entity{}, false, errors.New("injected read failure")
	}
	return store.GetEntityChecked(f.ContentStore, h)
}

// TestCR3_AStoreReadThatFailsDoesNotFreeze is row CR-3: as CR-1 without a
// revocation, the store fails the verification's read of the installation
// token (a chain link); a dependency changes → nothing written, the subgraph
// active. The store recovers; a dependency changes → the re-evaluated result.
// Control: CR-1, a revocation freezes (TestPost084CR1_ARevokedInstallationStops).
func TestCR3_AStoreReadThatFailsDoesNotFreeze(t *testing.T) {
	r, tok := installedRig(t)
	r.change(2)
	_, _, before := r.result()

	faulty := &faultyContent{ContentStore: r.cs, target: tok.ContentHash, fail: true}
	r.engine.store = faulty
	r.change(3)
	if _, _, h := r.result(); h != before {
		t.Fatal("CR-3: the verification's read failed and the re-evaluation wrote to the result path")
	}
	if r.frozen() {
		t.Fatal("CR-3: a failed read froze the subgraph; only a refusal freezes (compute Am. 1 §9.1)")
	}

	faulty.fail = false
	r.change(4)
	typ, code, h := r.result()
	if typ != types.TypeComputeResult || h == before {
		t.Fatalf("CR-3: after the store recovered, a change: %s %q, want the re-evaluated result", typ, code)
	}
}

// allowance encodes allowances {content_store_access: true}.
func allowance(t *testing.T) cbor.RawMessage {
	t.Helper()
	raw, err := ecf.Encode(map[string]any{"content_store_access": true})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestCR4_TheAllowanceIsTheAuthorizingEntrys is row CR-4: the installation
// token's first entry authorizes system/compute install with no allowance;
// its second, for another resource, carries allowances.content_store_access.
// An expression that resolves a non-compute hash with no path hint is
// re-evaluated on a dependency change → not_found at the result path.
// Control: the allowance on the first entry → the entity resolves. Before
// 3.40 go set the allowance from no entry, so the control answered not_found.
//
// The row's input is not installable as written: install refuses a
// compute/lookup/hash with no path hint whatever the allowance (§3.3's
// no_authorization_path, at all three kernels). A re-evaluation resolves the
// expression bound at the root path when it runs, so the row installs one
// that reads app/x and then binds, at the same path, one that reads app/x and
// looks up the hash. The read of the allowance is the reactive road's.
func TestCR4_TheAllowanceIsTheAuthorizingEntrys(t *testing.T) {
	for _, onMatched := range []bool{false, true} {
		r := newComputeRig(t)
		install := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", nil)
		other := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/elsewhere/*", nil)
		if onMatched {
			install.Allowances = allowance(t)
		} else {
			other.Allowances = allowance(t)
		}
		tok := r.token([]types.GrantEntry{install, other,
			grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil)})
		if st, code := r.install(tok); st != 200 {
			t.Fatalf("install (allowance on the matched entry: %v): %d %s", onMatched, st, code)
		}

		// A non-compute entity, held and bound nowhere, looked up by hash.
		target := mustE(entity.NewEntity("app/note", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x01}))
		r.cs.Put(target)
		byHash := mustE(types.ComputeLookupHashData{Hash: target.ContentHash}.ToEntity())
		r.cs.Put(byHash)
		dep := mustE(types.ComputeLookupTreeData{Path: r.xPath}.ToEntity())
		r.cs.Put(dep)
		let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: dep.ContentHash}}, Body: byHash.ContentHash}.ToEntity())
		r.cs.Put(let)
		if err := r.li.Set(r.exprPath, let.ContentHash); err != nil {
			t.Fatal(err)
		}

		r.change(7)
		typ, code, _ := r.result()
		if !onMatched && code != ErrNotFound {
			t.Fatalf("CR-4 (the allowance on another entry): %s %q, want %s", typ, code, ErrNotFound)
		}
		if onMatched && (typ == types.TypeComputeError || typ == "") {
			t.Fatalf("CR-4 control (the allowance on install's matched entry): %s %q, want the entity resolved", typ, code)
		}
	}
}
