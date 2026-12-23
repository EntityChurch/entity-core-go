package compute

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// bindHelperLookup binds at the rig's root path an expression that reads
// app/x (a dependency) and applies a lambda reached by hash whose body
// resolves, with no path hint, an entity held and bound nowhere. Returns
// that entity.
func bindHelperLookup(r *computeRig) entity.Entity {
	r.t.Helper()
	target := mustE(entity.NewEntity("app/note", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x02}))
	r.cs.Put(target)
	byHash := mustE(types.ComputeLookupHashData{Hash: target.ContentHash}.ToEntity())
	r.cs.Put(byHash)
	lam := mustE(types.ComputeLambdaData{Params: []string{}, Body: byHash.ContentHash}.ToEntity())
	r.cs.Put(lam)
	call := mustE(types.ComputeApplyData{Fn: lam.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	r.cs.Put(call)
	dep := mustE(types.ComputeLookupTreeData{Path: r.xPath}.ToEntity())
	r.cs.Put(dep)
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: dep.ContentHash}}, Body: call.ContentHash}.ToEntity())
	r.cs.Put(let)
	if err := r.li.Set(r.exprPath, let.ContentHash); err != nil {
		r.t.Fatal(err)
	}
	return target
}

func (r *computeRig) recordAsks() bool {
	r.t.Helper()
	h, ok := r.li.Get(r.sgPath)
	if !ok {
		r.t.Fatal("no subgraph bound")
	}
	e, _ := r.cs.Get(h)
	var d types.ComputeSubgraphData
	if err := ecf.Decode(e.Data, &d); err != nil {
		r.t.Fatal(err)
	}
	return d.ContentStoreAccess
}

// C-P-5 (companion DRAFT 3 Amendment 1, §2): an install naming
// content_store_access: true under [{install, eval}, {install, eval,
// content_store_access: true}], whose expression holds a pathless lookup
// (here in a helper reached by hash, as C-P-2's): the subgraph record
// carries true, and a re-evaluation after a dependency changes resolves the
// lookup. The same install not naming it: the draft says the record carries
// false and the re-evaluation answers not_found, but COMPUTE §3.3's
// audit_walk reaches every lookup the root reaches by hash, lambda bodies
// included, so Phase 2b refuses it first: 400 no_authorization_path, no
// record (routed to arch as a wording defect in the row). Mutation: re-derive the
// re-evaluation's entry without the record's ask (installationEntry(...,
// false)) → the named arm resolves nothing; red.
func TestCP5_InstallsRecordedAskReachesItsReEvaluation(t *testing.T) {
	for _, named := range []bool{true, false} {
		r := newComputeRig(t)
		plain := grantOf("system/compute", []string{"install", "eval"}, "/"+r.peer+"/app/*", nil)
		withCS := grantOf("system/compute", []string{"install", "eval"}, "/"+r.peer+"/app/*", nil)
		withCS.Allowances = allowanceOf(t, true)
		tok := r.token([]types.GrantEntry{plain, withCS,
			grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil)})
		target := bindHelperLookup(r)
		st, code := r.installAsking(tok, types.ComputeInstallRequestData{ContentStoreAccess: named})
		if !named {
			if st != 400 || code != "no_authorization_path" {
				t.Fatalf("C-P-5 (not named): install answered %d %q, want 400 no_authorization_path (Phase 2b audits the helper's lookup)", st, code)
			}
			if _, ok := r.li.Get(r.sgPath); ok {
				t.Fatal("C-P-5 (not named): a refused install bound a subgraph record")
			}
			continue
		}
		if st != 200 {
			t.Fatalf("C-P-5 (named): install answered %d %q, want 200", st, code)
		}
		if !r.recordAsks() {
			t.Fatal("C-P-5 (named): the subgraph record does not carry content_store_access true")
		}
		r.change(9)
		typ, code, h := r.result()
		if typ == types.TypeComputeError || typ == "" {
			t.Fatalf("C-P-5 (named): the re-evaluation answered %s %q, want the lookup resolved", typ, code)
		}
		if got, _ := r.cs.Get(h); got.ContentHash != target.ContentHash && got.Type != types.TypeComputeResult {
			t.Fatalf("C-P-5 (named): result %s is neither the entity nor a compute/result", got.Type)
		}
	}
}
