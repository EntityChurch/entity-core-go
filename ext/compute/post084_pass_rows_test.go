package compute

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The compute rows of the pass arch -07-i closes, in process:
//
//	C-1  install's reads and writes are tree accesses (arch -07-h §2 item 1)
//	C-2  lookup/tree is bounded by compute's serve bound (-07-h §2 item 2)
//	C-3  no capability reads only as the peer's own act (-07-h §2 item 3)
//	G-7  a reactive budget is install's matched entry (core -G Amendment 3)
//	CR-1 a revoked installation stops (compute proposal §5, B-455)
//	CR-2 an installation whose root's record is dropped stops

// computeRig is one peer with an expression at app/expr that reads app/x.
type computeRig struct {
	t         *testing.T
	peer      string
	kp        crypto.Keypair
	identity  entity.Entity
	callerID  entity.Entity
	cs        store.ContentStore
	li        store.LocationIndex
	engine    *Engine
	exprPath  string
	xPath     string
	sgPath    string
	resultRel string
}

func newComputeRig(t *testing.T) *computeRig {
	t.Helper()
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	peer := string(kp.PeerID())
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	cs.Put(callerID)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), peer)
	r := &computeRig{t: t, peer: peer, kp: kp, identity: identity, callerID: callerID, cs: cs, li: li,
		exprPath: "/" + peer + "/app/expr", xPath: "/" + peer + "/app/x"}
	r.setX(1)
	lookup := mustE(types.ComputeLookupTreeData{Path: r.xPath}.ToEntity())
	cs.Put(lookup)
	li.Set(r.exprPath, lookup.ContentHash)
	r.engine = NewEngine(cs, li, nil)
	r.engine.SetLocalPeerID(peer)
	computeGrant(t, r.engine, cs, li)
	r.sgPath = store.QualifyPath(peer, subgraphPrefix+deterministicID(r.exprPath))
	return r
}

func (r *computeRig) setX(v uint64) hash.Hash {
	r.t.Helper()
	e := mustE(types.ComputeLiteralData{Value: v}.ToEntity())
	r.cs.Put(e)
	if err := r.li.Set(r.xPath, e.ContentHash); err != nil {
		r.t.Fatal(err)
	}
	return e.ContentHash
}

// change moves app/x and delivers the tree change to the engine, as the
// peer's notifying index would.
func (r *computeRig) change(v uint64) {
	h := r.setX(v)
	r.engine.OnTreeChange(store.TreeChangeEvent{Path: r.xPath, Hash: h, ChangeType: store.ChangeModified})
}

// token mints a root the local peer grants the caller, recorded.
func (r *computeRig) token(grants []types.GrantEntry) entity.Entity {
	r.t.Helper()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	tok, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(r.identity.ContentHash),
		Grantee: r.callerID.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := capability.RecordIssuance(r.cs, r.li.Set, tok); err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func (r *computeRig) hctx(presented entity.Entity, target string) *handler.HandlerContext {
	return &handler.HandlerContext{Store: r.cs, LocationIndex: r.li, LocalPeerID: r.kp.PeerID(),
		HandlerPattern: "system/compute",
		Resource:       &types.ResourceTarget{Targets: []string{target}},
		AuthorHash:     r.callerID.ContentHash, CallerCapability: presented,
		ServeBound: reactiveServeBound(),
		Included:   map[hash.Hash]entity.Entity{}}
}

// install installs the expression under tok and returns the answer.
func (r *computeRig) install(tok entity.Entity) (int, string) {
	r.t.Helper()
	return r.installAsking(tok, types.ComputeInstallRequestData{})
}

// installAsking installs with the given request (companion DRAFT 3:
// content_store_access is asked by naming it).
func (r *computeRig) installAsking(tok entity.Entity, req types.ComputeInstallRequestData) (int, string) {
	r.t.Helper()
	resp, err := r.engine.HandleInstall(context.Background(), &handler.Request{Operation: "install",
		Params: mustE(req.ToEntity()), Context: r.hctx(tok, r.exprPath)})
	if err != nil {
		r.t.Fatal(err)
	}
	e, _ := types.ErrorDataFromEntity(resp.Result)
	return int(resp.Status), e.Code
}

// result reads the result path: its type, and the code when it is an error.
func (r *computeRig) result() (string, string, hash.Hash) {
	r.t.Helper()
	h, ok := r.li.Get(r.exprPath + "/result")
	if !ok {
		return "", "", hash.Hash{}
	}
	e, ok := r.cs.Get(h)
	if !ok {
		r.t.Fatal("result bound and not held")
	}
	if e.Type == types.TypeComputeError {
		return e.Type, decodeErrorFields(r.t, e)["code"].(string), h
	}
	return e.Type, "", h
}

func (r *computeRig) frozen() bool {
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
	return d.Status == "frozen"
}

func grantOf(handlerPattern string, ops []string, resources string, constraints cbor.RawMessage) types.GrantEntry {
	return types.GrantEntry{
		Handlers:    types.CapabilityScope{Include: []string{handlerPattern}},
		Operations:  types.CapabilityScope{Include: ops},
		Resources:   types.CapabilityScope{Include: []string{resources}},
		Constraints: constraints,
	}
}

func opsLimit(t *testing.T, n uint64) cbor.RawMessage {
	t.Helper()
	raw, err := ecf.Encode(map[string]any{"system/compute": map[string]any{"max_compute_operations": n}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// installedRig installs under a token holding compute install and tree
// get/put over app/*, and checks the install's own result.
func installedRig(t *testing.T) (*computeRig, entity.Entity) {
	r := newComputeRig(t)
	app := "/" + r.peer + "/app/*"
	tok := r.token([]types.GrantEntry{
		grantOf("system/compute", []string{"install"}, app, nil),
		grantOf("system/tree", []string{"get", "put"}, app, nil),
	})
	if st, code := r.install(tok); st != 200 {
		t.Fatalf("install: %d %s, want 200", st, code)
	}
	return r, tok
}

// TestPost084C1_InstallChecksItsTreeAccessesInTheTreeFrame is row C-1: a
// caller with system/compute install over app/* and tree put but no tree
// read installs an expression that reads app/x → refused 403. Control: the
// caller also holds system/tree get on app/* → installed. Checked in
// compute's own frame, the control was refused too (no compute get).
func TestPost084C1_InstallChecksItsTreeAccessesInTheTreeFrame(t *testing.T) {
	for _, withRead := range []bool{false, true} {
		r := newComputeRig(t)
		app := "/" + r.peer + "/app/*"
		grants := []types.GrantEntry{
			grantOf("system/compute", []string{"install"}, app, nil),
			grantOf("system/tree", []string{"put"}, app, nil),
		}
		if withRead {
			grants = append(grants, grantOf("system/tree", []string{"get"}, app, nil))
		}
		st, code := r.install(r.token(grants))
		if withRead && st != 200 {
			t.Fatalf("C-1 control (tree get held): %d %s, want installed", st, code)
		}
		if !withRead && (st != 403 || code != ErrCapabilityDenied) {
			t.Fatalf("C-1 (no tree read): %d %s, want 403 %s", st, code, ErrCapabilityDenied)
		}
	}
}

// TestPost084C2_LookupTreeIsBoundedByComputesServeBound is row C-2: the
// caller holds system/tree get on app/x, compute's serve bound excludes it,
// and an explicit eval of lookup/tree on app/x is refused. Control: app/x
// inside the bound → read.
func TestPost084C2_LookupTreeIsBoundedByComputesServeBound(t *testing.T) {
	for _, inside := range []bool{false, true} {
		r := newComputeRig(t)
		tok := r.token([]types.GrantEntry{grantOf("system/tree", []string{"get"}, r.xPath, nil)})
		bound := "/" + r.peer + "/app/other"
		if inside {
			bound = "/" + r.peer + "/app/*"
		}
		hctx := r.hctx(tok, r.exprPath)
		hctx.ServeBound = []types.GrantEntry{grantOf("system/tree", []string{"get"}, bound, nil)}
		resp, err := NewHandler(r.engine).Handle(context.Background(), &handler.Request{Operation: "eval", Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			t.Fatalf("eval answered %d", resp.Status)
		}
		if inside {
			if resp.Result.Type != types.TypeComputeResult {
				t.Fatalf("C-2 control (app/x inside the bound): %s, want the value read", resp.Result.Type)
			}
			continue
		}
		if resp.Result.Type != types.TypeComputeError || decodeErrorFields(t, resp.Result)["code"] != ErrPermissionDenied {
			t.Fatalf("C-2 (app/x outside compute's serve bound): %s %v, want %s", resp.Result.Type, resp.Result, ErrPermissionDenied)
		}
	}
}

// TestPost084C3_NoCapabilityReadsOnlyAsThePeersOwnAct is row C-3: an
// evaluation context with no capability that is not the peer's own act →
// lookup/tree refused. Control: the peer's own act → read.
func TestPost084C3_NoCapabilityReadsOnlyAsThePeersOwnAct(t *testing.T) {
	for _, own := range []bool{false, true} {
		r := newComputeRig(t)
		lookup := mustE(types.ComputeLookupTreeData{Path: r.xPath}.ToEntity())
		ctx := &EvalContext{ContentStore: r.cs, LocationIndex: r.li, LocalPeerID: r.peer,
			Included: map[hash.Hash]entity.Entity{}, PeerOwnAct: own}
		_, err := Evaluate(lookup, NewScope(), DefaultBudget(), ctx)
		if own {
			if err != nil {
				t.Fatalf("C-3 control (the peer's own act): %v, want read", err)
			}
			continue
		}
		ce, ok := err.(*ComputeError)
		if !ok || ce.Code != ErrPermissionDenied {
			t.Fatalf("C-3 (no capability, not the peer's own act): %v, want %s", err, ErrPermissionDenied)
		}
	}

	// The same rule at the evaluator's second site: compute/apply's override
	// dual check, whose ceiling is the evaluation capability.
	r := newComputeRig(t)
	override := r.token([]types.GrantEntry{grantOf("system/tree", []string{"get"}, r.xPath, nil)})
	for _, own := range []bool{false, true} {
		ctx := &EvalContext{ContentStore: r.cs, LocationIndex: r.li, LocalPeerID: r.peer, PeerOwnAct: own}
		err := dualCheck(ctx, &override, "system/tree", "get", &types.ResourceTarget{Targets: []string{r.xPath}})
		refused := err != nil && strings.Contains(err.Error(), "no evaluation capability")
		if !own && !refused {
			t.Fatalf("C-3 at compute/apply's override (no capability, not the peer's own act): %v, want refused", err)
		}
		if own && refused {
			t.Fatalf("C-3 control at compute/apply's override (the peer's own act): refused for having no capability: %v", err)
		}
	}
}

// TestPost084G7_AReactiveBudgetIsTheEntryInstallMatched is core -G
// Amendment 3 row G-7: the installation token's first entry authorizes
// install with max_compute_operations 1000; its second, for another
// resource, carries 2. A dependency changes and the re-evaluation (two
// operations) completes under the matched entry's 1000. Control: the two
// limits exchanged → budget_exhausted at the result path. The tightest limit
// across entries answered budget_exhausted to both.
func TestPost084G7_AReactiveBudgetIsTheEntryInstallMatched(t *testing.T) {
	for _, exchanged := range []bool{false, true} {
		r := newComputeRig(t)
		matched, other := uint64(1000), uint64(2)
		if exchanged {
			matched, other = other, matched
		}
		tok := r.token([]types.GrantEntry{
			grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", opsLimit(t, matched)),
			grantOf("system/compute", []string{"install"}, "/"+r.peer+"/elsewhere/*", opsLimit(t, other)),
			grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil),
		})
		if st, code := r.install(tok); st != 200 {
			t.Fatalf("install: %d %s", st, code)
		}
		r.change(5)
		typ, code, _ := r.result()
		if !exchanged && typ != types.TypeComputeResult {
			t.Fatalf("G-7 (the matched entry carries 1000): %s %s, want the re-evaluation to complete", typ, code)
		}
		if exchanged && code != ErrBudgetExhausted {
			t.Fatalf("G-7 control (the matched entry carries 2): %s %q, want %s", typ, code, ErrBudgetExhausted)
		}
	}
}

// TestPost084CR1_ARevokedInstallationStops is the compute proposal's row
// CR-1: a subgraph is installed under T and its result written; T is
// revoked; a dependency changes → installation_grant_invalid at the result
// path, the subgraph frozen, and a further change writes nothing. Control:
// no revocation → the re-evaluated result.
func TestPost084CR1_ARevokedInstallationStops(t *testing.T) {
	r, _ := installedRig(t)
	r.change(2)
	if typ, code, _ := r.result(); typ != types.TypeComputeResult {
		t.Fatalf("CR-1 control (no revocation): %s %s, want the re-evaluated result", typ, code)
	}

	r, tok := installedRig(t)
	if err := r.li.Set(capability.RevocationPathFor(tok.ContentHash), tok.ContentHash); err != nil {
		t.Fatal(err)
	}
	r.change(2)
	typ, code, h := r.result()
	if code != ErrInstallationGrantInvalid || !r.frozen() {
		t.Fatalf("CR-1 (T revoked): %s %q frozen=%v, want %s and frozen", typ, code, r.frozen(), ErrInstallationGrantInvalid)
	}
	r.change(3)
	if _, _, again := r.result(); again != h {
		t.Fatal("CR-1: a frozen installation wrote again on a further change")
	}
}

// TestPost084CR2_AnInstallationWhoseRootsRecordIsDroppedStops is row CR-2:
// as CR-1, with T's issuance record dropped in place of the revocation.
func TestPost084CR2_AnInstallationWhoseRootsRecordIsDroppedStops(t *testing.T) {
	r, tok := installedRig(t)
	if _, _, err := r.li.Remove(capability.IssuancePathFor(tok.ContentHash)); err != nil {
		t.Fatal(err)
	}
	r.change(2)
	if typ, code, _ := r.result(); code != ErrInstallationGrantInvalid || !r.frozen() {
		t.Fatalf("CR-2 (T's record dropped): %s %q, want %s and frozen", typ, code, ErrInstallationGrantInvalid)
	}
}

// -P DRAFT 3 on the reactive road: install's authorizing entry is the first
// that admits what its re-evaluations ask (the defaults), so an entry over
// the same resource capped at 2 operations does not hide one that admits the
// default, in either order. Control: the capped entry alone → budget_exhausted.
// Mutation: re-derive install's entry as the first passing (first-wins) →
// the capped-first arm exhausts, red.
func TestPost084P_AReactiveBudgetIsTheEntryThatAdmitsTheDefault(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cappedOne bool
		reversed  bool
		exhausted bool
	}{
		{"capped first", false, false, false},
		{"capped second", false, true, false},
		{"control: capped alone", true, false, true},
	} {
		r := newComputeRig(t)
		capped := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", opsLimit(t, 2))
		open := grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", nil)
		tree := grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil)
		entries := []types.GrantEntry{capped, open, tree}
		if tc.reversed {
			entries = []types.GrantEntry{open, capped, tree}
		}
		if tc.cappedOne {
			entries = []types.GrantEntry{capped, tree}
		}
		if st, code := r.install(r.token(entries)); st != 200 {
			t.Fatalf("%s: install: %d %s", tc.name, st, code)
		}
		r.change(5)
		typ, code, _ := r.result()
		if !tc.exhausted && typ != types.TypeComputeResult {
			t.Errorf("%s: %s %q, want the re-evaluation to complete", tc.name, typ, code)
		}
		if tc.exhausted && code != ErrBudgetExhausted {
			t.Errorf("%s: %s %q, want %s", tc.name, typ, code, ErrBudgetExhausted)
		}
	}
}
