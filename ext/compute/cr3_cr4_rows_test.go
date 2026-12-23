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

// The retentions pass through (store.Retainer): the fault is the token's
// read, never the proof that install wrote the record.
func (f *faultyContent) RetainsUnder(prefix string) (bool, error) {
	return store.RetainsUnder(f.ContentStore, prefix)
}

func (f *faultyContent) Retain(h hash.Hash, effect string) error {
	return store.Retain(f.ContentStore, h, effect)
}

func (f *faultyContent) Release(effect string) error {
	return store.Release(f.ContentStore, effect)
}

func (f *faultyContent) ReleaseExcept(prefix, except string) error {
	return store.ReleaseExcept(f.ContentStore, prefix, except)
}

func (f *faultyContent) Retains(h hash.Hash) (bool, error) {
	return store.Retained(f.ContentStore, h)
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

// allowanceOf encodes allowances {content_store_access: v}.
func allowanceOf(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	raw, err := ecf.Encode(map[string]any{"content_store_access": v})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// bindHintlessLookup binds at the rig's root path an expression that reads
// app/x (a dependency) and resolves, with no path hint, a non-compute entity
// held and bound nowhere. Returns that entity.
func bindHintlessLookup(r *computeRig) entity.Entity {
	r.t.Helper()
	target := mustE(entity.NewEntity("app/note", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x01}))
	r.cs.Put(target)
	byHash := mustE(types.ComputeLookupHashData{Hash: target.ContentHash}.ToEntity())
	r.cs.Put(byHash)
	dep := mustE(types.ComputeLookupTreeData{Path: r.xPath}.ToEntity())
	r.cs.Put(dep)
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: dep.ContentHash}}, Body: byHash.ContentHash}.ToEntity())
	r.cs.Put(let)
	if err := r.li.Set(r.exprPath, let.ContentHash); err != nil {
		r.t.Fatal(err)
	}
	return target
}

// TestCR4_TheAllowanceIsTheAuthorizingEntrys is row CR-4 as arch COMPUTE C2
// (DRAFT 1) restates it, under companion DRAFT 3 §2: the installation
// token's first entry authorizes system/compute install with no allowance;
// its second, for another resource, carries allowances.content_store_access:
// true. An install naming content_store_access → 403, because the entry
// that authorizes install is the one whose allowance decides, and the term
// refuses. Control: the allowance on the first entry → install admits, and
// on a dependency change the entity resolves at Tier 0. And under that
// entry, an install that does not name it answers 400 no_authorization_path
// for the hint-less lookup: an entry gives Tier 0 to nothing that did not
// ask.
//
// Until C2 this row installed one expression and rebound the root path to
// another, because install refused a hint-less lookup whatever the allowance.
// That route is B-474's defect (K1): a rebound root now freezes.
func TestCR4_TheAllowanceIsTheAuthorizingEntrys(t *testing.T) {
	for _, onMatched := range []bool{false, true} {
		r := newComputeRig(t)
		install := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", nil)
		other := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/elsewhere/*", nil)
		if onMatched {
			install.Allowances = allowanceOf(t, true)
		} else {
			other.Allowances = allowanceOf(t, true)
		}
		tok := r.token([]types.GrantEntry{install, other,
			grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil)})
		target := bindHintlessLookup(r)
		if st, code := r.install(tok); st != 400 || code != "no_authorization_path" {
			t.Fatalf("CR-4 (not named, allowance on matched=%v): install answered %d %q, want 400 no_authorization_path", onMatched, st, code)
		}
		st, code := r.installAsking(tok, types.ComputeInstallRequestData{ContentStoreAccess: true})
		if !onMatched {
			if st != 403 || code != "capability_denied" {
				t.Fatalf("CR-4 (named, the allowance on another entry): install answered %d %q, want 403 capability_denied", st, code)
			}
			continue
		}
		if st != 200 {
			t.Fatalf("CR-4 control (the allowance on install's matched entry): install answered %d %q, want 200 (C2)", st, code)
		}
		r.change(7)
		typ, code, h := r.result()
		if typ == types.TypeComputeError || typ == "" {
			t.Fatalf("CR-4 control: on the change the result is %s %q, want the entity resolved at Tier 0", typ, code)
		}
		if got, _ := r.cs.Get(h); got.ContentHash != target.ContentHash {
			var d types.ComputeResultData
			if err := ecf.Decode(got.Data, &d); err != nil || got.Type != types.TypeComputeResult {
				t.Fatalf("CR-4 control: result %s is neither the entity nor a compute/result", got.Type)
			}
		}
	}
}

// TestCR5_TheAllowanceIsTrueOnly is row CR-5 (arch COMPUTE C1): as CR-4's
// control, an install naming content_store_access, with the allowance's
// value 1, "yes", false → 403 (the term refuses, companion DRAFT 3); the
// value true → admitted.
func TestCR5_TheAllowanceIsTrueOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		v     any
		admit bool
	}{
		{"1", uint64(1), false},
		{`"yes"`, "yes", false},
		{"false", false, false},
		{"true", true, true},
	} {
		r := newComputeRig(t)
		install := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", nil)
		install.Allowances = allowanceOf(t, tc.v)
		tok := r.token([]types.GrantEntry{install, grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil)})
		bindHintlessLookup(r)
		st, code := r.installAsking(tok, types.ComputeInstallRequestData{ContentStoreAccess: true})
		if tc.admit && st != 200 {
			t.Errorf("CR-5 content_store_access: %s: install answered %d %q, want 200", tc.name, st, code)
		}
		if !tc.admit && (st != 403 || code != "capability_denied") {
			t.Errorf("CR-5 content_store_access: %s: install answered %d %q, want 403 capability_denied", tc.name, st, code)
		}
	}
}
