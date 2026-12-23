package compute

import (
	"context"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestDeterministicID(t *testing.T) {
	id1 := deterministicID("app/cell/A1")
	id2 := deterministicID("app/cell/A1")
	id3 := deterministicID("app/cell/A2")

	if id1 != id2 {
		t.Fatalf("same path should produce same ID: %s vs %s", id1, id2)
	}
	if id1 == id3 {
		t.Fatalf("different paths should produce different IDs")
	}
	if len(id1) != 52 {
		t.Fatalf("expected 52-char base32, got %d chars: %s", len(id1), id1)
	}
}

func TestWalkTreeLookups(t *testing.T) {
	cs := store.NewMemoryContentStore()

	// Build: lookup/tree("path/a") + lookup/tree("path/b")
	lookupA := mustE(types.ComputeLookupTreeData{Path: "/peer/path/a"}.ToEntity())
	lookupB := mustE(types.ComputeLookupTreeData{Path: "/peer/path/b"}.ToEntity())
	hashA, _ := cs.Put(lookupA)
	hashB, _ := cs.Put(lookupB)

	// arithmetic: lookupA + lookupB
	arith := mustE(types.ComputeArithmeticData{
		Op: "add", Left: hashA, Right: hashB,
	}.ToEntity())
	cs.Put(arith)

	deps := walkTreeLookups(arith, cs, "", "")
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %d: %v", len(deps), deps)
	}

	found := map[string]bool{}
	for _, d := range deps {
		found[d] = true
	}
	if !found["/peer/path/a"] || !found["/peer/path/b"] {
		t.Fatalf("expected both paths, got %v", deps)
	}
}

func TestAuditSubgraph(t *testing.T) {
	cs := store.NewMemoryContentStore()

	lookupTree := mustE(types.ComputeLookupTreeData{Path: "/peer/data"}.ToEntity())
	cs.Put(lookupTree)

	result := auditSubgraph(lookupTree, cs, "", "", auditConfig{})
	if len(result.ReadPaths) != 1 || result.ReadPaths[0] != "/peer/data" {
		t.Fatalf("expected 1 read path, got %v", result.ReadPaths)
	}
}

func TestWalkTreeLookupsRelativePaths(t *testing.T) {
	cs := store.NewMemoryContentStore()

	lookupRel := mustE(types.ComputeLookupTreeData{Path: "data/input", Relative: true}.ToEntity())
	lookupAbs := mustE(types.ComputeLookupTreeData{Path: "/peer/other/value"}.ToEntity())
	relHash, _ := cs.Put(lookupRel)
	absHash, _ := cs.Put(lookupAbs)

	arith := mustE(types.ComputeArithmeticData{
		Op: "add", Left: relHash, Right: absHash,
	}.ToEntity())
	cs.Put(arith)

	deps := walkTreeLookups(arith, cs, "/peer/app/job", "")
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %d: %v", len(deps), deps)
	}

	found := map[string]bool{}
	for _, d := range deps {
		found[d] = true
	}
	if !found["/peer/app/job/data/input"] {
		t.Fatalf("expected resolved relative path, got %v", deps)
	}
	if !found["/peer/other/value"] {
		t.Fatalf("expected absolute path preserved, got %v", deps)
	}
}

func TestAuditSubgraphRelativePaths(t *testing.T) {
	cs := store.NewMemoryContentStore()

	lookupRel := mustE(types.ComputeLookupTreeData{Path: "data/x", Relative: true}.ToEntity())
	cs.Put(lookupRel)

	result := auditSubgraph(lookupRel, cs, "/peer/root", "", auditConfig{})
	if len(result.ReadPaths) != 1 {
		t.Fatalf("expected 1 read path, got %v", result.ReadPaths)
	}
	if result.ReadPaths[0] != "/peer/root/data/x" {
		t.Fatalf("expected resolved path /peer/root/data/x, got %s", result.ReadPaths[0])
	}
}

// EXTENSION-COMPUTE v3.20 / S8: a bare (peer-relative) lookup_tree path with
// relative absent/false must be canonicalized to /{local_peer_id}/path for
// both resolution and dep-tracking. Without canonicalization, the dep-index
// keys on the verbatim bare string while tree writes notify on the canonical
// path → reactive subgraph silently never recomputes.
func TestWalkTreeLookupsCanonicalizesBarePaths(t *testing.T) {
	cs := store.NewMemoryContentStore()

	bare := mustE(types.ComputeLookupTreeData{Path: "app/x"}.ToEntity()) // relative:false implicit
	absolute := mustE(types.ComputeLookupTreeData{Path: "/peer/other/y"}.ToEntity())
	bareHash, _ := cs.Put(bare)
	absHash, _ := cs.Put(absolute)

	arith := mustE(types.ComputeArithmeticData{
		Op: "add", Left: bareHash, Right: absHash,
	}.ToEntity())
	cs.Put(arith)

	deps := walkTreeLookups(arith, cs, "", "testpeer")
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %d: %v", len(deps), deps)
	}

	found := map[string]bool{}
	for _, d := range deps {
		found[d] = true
	}
	if !found["/testpeer/app/x"] {
		t.Fatalf("expected bare path canonicalized to /testpeer/app/x, got %v", deps)
	}
	if !found["/peer/other/y"] {
		t.Fatalf("expected absolute path preserved, got %v", deps)
	}
}

func TestAuditSubgraphCanonicalizesBarePath(t *testing.T) {
	cs := store.NewMemoryContentStore()

	bare := mustE(types.ComputeLookupTreeData{Path: "app/x"}.ToEntity())
	cs.Put(bare)

	result := auditSubgraph(bare, cs, "", "testpeer", auditConfig{})
	if len(result.ReadPaths) != 1 || result.ReadPaths[0] != "/testpeer/app/x" {
		t.Fatalf("expected canonical /testpeer/app/x, got %v", result.ReadPaths)
	}
}

func TestAuditSubgraphRelativeHashPath(t *testing.T) {
	cs := store.NewMemoryContentStore()

	lookupHash := mustE(types.ComputeLookupHashData{
		Hash: hash.Hash{}, Path: "data/sealed", Relative: true,
	}.ToEntity())
	cs.Put(lookupHash)

	result := auditSubgraph(lookupHash, cs, "/peer/root", "", auditConfig{})
	if len(result.DataHashes) != 1 {
		t.Fatalf("expected 1 data hash entry, got %v", result.DataHashes)
	}
	if result.DataHashes[0].Path != "/peer/root/data/sealed" {
		t.Fatalf("expected resolved hint path, got %s", result.DataHashes[0].Path)
	}
}

// testPeer is a canonical peer-id for the reactive tests: a re-evaluation
// re-derives install's matched entry (core -G Amendment 3), and the peers
// dimension admits no target that is not a canonical peer-id.
var testPeer = func() string {
	kp, err := crypto.Generate()
	if err != nil {
		panic(err)
	}
	return string(kp.PeerID())
}()

// makeTestGrant creates a minimal capability token for test use, a root
// whose issuance record li holds: a re-evaluation verifies the installation
// token as stored authority before it runs (CR-1), root trust included.
func makeTestGrant(t *testing.T, cs store.ContentStore, li store.LocationIndex) hash.Hash {
	t.Helper()
	capData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
		}},
		CreatedAt: 1000,
	}
	capEnt, err := capData.ToEntity()
	if err != nil {
		t.Fatalf("failed to create test grant: %v", err)
	}
	if err := capability.RecordIssuance(cs, li.Set, capEnt); err != nil {
		t.Fatal(err)
	}
	return capEnt.ContentHash
}

func TestReactiveReEvaluation(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	engine := NewEngine(cs, li, nil)
	computeGrant(t, engine, cs, li)
	engine.localPeerID = testPeer

	grantHash := makeTestGrant(t, cs, li)

	// Create a simple expression: lookup/tree("/"+testPeer+"/app/value")
	lookupPath := "/" + testPeer + "/app/value"
	lookupEnt := mustE(types.ComputeLookupTreeData{Path: lookupPath}.ToEntity())
	lookupHash, _ := cs.Put(lookupEnt)

	// Place the expression in the tree.
	exprPath := store.QualifyPath(testPeer, "app/expr")
	li.Set(exprPath, lookupHash)

	// Place a value at the lookup path.
	valueEnt := mustE(types.ComputeLiteralData{Value: uint64(42)}.ToEntity())
	valueHash, _ := cs.Put(valueEnt)
	li.Set(lookupPath, valueHash)

	// Manually register dependencies (simulating install).
	resultPath := store.QualifyPath(testPeer, "app/expr/result")
	subgraphPath := subgraphPrefix + deterministicID(exprPath)

	sgData := types.ComputeSubgraphData{
		RootExpressionPath: exprPath,
		RootExpression:     lookupHash,
		InstallationGrant:  grantHash,
		ResultPath:         resultPath,
		Status:             "active",
	}
	sgEnt, _ := sgData.ToEntity()
	sgHash, _ := cs.Put(sgEnt)
	li.Set(store.QualifyPath(testPeer, subgraphPath), sgHash)
	armSubgraph(t, cs, testPeer, store.QualifyPath(testPeer, subgraphPath), sgData, sgHash)

	engine.registerSubgraphDependencies(subgraphPath, exprPath, lookupEnt)

	// Trigger re-evaluation by changing the dependency.
	newValueEnt := mustE(types.ComputeLiteralData{Value: uint64(100)}.ToEntity())
	newValueHash, _ := cs.Put(newValueEnt)

	evt := store.TreeChangeEvent{
		Path:       lookupPath,
		Hash:       newValueHash,
		ChangeType: store.ChangeModified,
	}

	engine.OnTreeChange(evt)

	// Check that a result was written.
	resultHash, ok := li.Get(resultPath)
	if !ok {
		t.Fatal("expected result to be written at result path")
	}
	resultEnt, ok := cs.Get(resultHash)
	if !ok {
		t.Fatal("expected result entity in store")
	}
	// The result should be a compute/result wrapping the value 100.
	if resultEnt.Type != types.TypeComputeResult {
		t.Fatalf("expected compute/result, got %s", resultEnt.Type)
	}
}

func TestReactiveConvergence(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	engine := NewEngine(cs, li, nil)
	computeGrant(t, engine, cs, li)
	engine.localPeerID = testPeer

	grantHash := makeTestGrant(t, cs, li)

	lookupPath := "/" + testPeer + "/app/value"
	lookupEnt := mustE(types.ComputeLookupTreeData{Path: lookupPath}.ToEntity())
	lookupHash, _ := cs.Put(lookupEnt)

	exprPath := store.QualifyPath(testPeer, "app/expr")
	li.Set(exprPath, lookupHash)

	// Put value at path.
	valueEnt := mustE(types.ComputeLiteralData{Value: uint64(42)}.ToEntity())
	valueHash, _ := cs.Put(valueEnt)
	li.Set(lookupPath, valueHash)

	resultPath := store.QualifyPath(testPeer, "app/expr/result")
	subgraphPath := subgraphPrefix + deterministicID(exprPath)

	sgData := types.ComputeSubgraphData{
		RootExpressionPath: exprPath,
		RootExpression:     lookupHash,
		InstallationGrant:  grantHash,
		ResultPath:         resultPath,
		Status:             "active",
	}
	sgEnt, _ := sgData.ToEntity()
	sgHash, _ := cs.Put(sgEnt)
	li.Set(store.QualifyPath(testPeer, subgraphPath), sgHash)
	armSubgraph(t, cs, testPeer, store.QualifyPath(testPeer, subgraphPath), sgData, sgHash)

	engine.registerSubgraphDependencies(subgraphPath, exprPath, lookupEnt)

	// First evaluation: should write result.
	evt := store.TreeChangeEvent{
		Path:       lookupPath,
		Hash:       valueHash,
		ChangeType: store.ChangeModified,
	}
	engine.OnTreeChange(evt)

	resultHash1, ok := li.Get(resultPath)
	if !ok {
		t.Fatal("expected result after first evaluation")
	}

	// Trigger again with same value — convergence should prevent duplicate write.
	engine.OnTreeChange(evt)

	resultHash2, _ := li.Get(resultPath)
	if resultHash1 != resultHash2 {
		t.Fatal("convergence check should have prevented re-write of same result")
	}
}

func TestFrozenSubgraphSkipped(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	engine := NewEngine(cs, li, nil)
	computeGrant(t, engine, cs, li)
	engine.localPeerID = "testpeer"

	lookupPath := "/testpeer/app/value"
	lookupEnt := mustE(types.ComputeLookupTreeData{Path: lookupPath}.ToEntity())
	lookupHash, _ := cs.Put(lookupEnt)

	exprPath := store.QualifyPath("testpeer", "app/expr")
	li.Set(exprPath, lookupHash)

	resultPath := store.QualifyPath("testpeer", "app/expr/result")
	subgraphPath := subgraphPrefix + deterministicID(exprPath)

	// Create a frozen subgraph.
	sgData := types.ComputeSubgraphData{
		RootExpressionPath: exprPath,
		RootExpression:     lookupHash,
		ResultPath:         resultPath,
		Status:             "frozen",
	}
	sgEnt, _ := sgData.ToEntity()
	sgHash, _ := cs.Put(sgEnt)
	li.Set(store.QualifyPath("testpeer", subgraphPath), sgHash)
	armSubgraph(t, cs, "testpeer", store.QualifyPath("testpeer", subgraphPath), sgData, sgHash)

	engine.registerSubgraphDependencies(subgraphPath, exprPath, lookupEnt)

	// Trigger — should be skipped because frozen.
	valueEnt := mustE(types.ComputeLiteralData{Value: uint64(99)}.ToEntity())
	valueHash, _ := cs.Put(valueEnt)
	li.Set(lookupPath, valueHash)

	evt := store.TreeChangeEvent{
		Path:       lookupPath,
		Hash:       valueHash,
		ChangeType: store.ChangeModified,
	}
	engine.OnTreeChange(evt)

	_, ok := li.Get(resultPath)
	if ok {
		t.Fatal("frozen subgraph should not have produced a result")
	}
}

func TestCascadeDepthFreeze(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	engine := NewEngine(cs, li, nil)
	computeGrant(t, engine, cs, li)
	engine.localPeerID = "testpeer"

	lookupPath := "/testpeer/app/value"
	lookupEnt := mustE(types.ComputeLookupTreeData{Path: lookupPath}.ToEntity())
	lookupHash, _ := cs.Put(lookupEnt)

	exprPath := store.QualifyPath("testpeer", "app/expr")
	li.Set(exprPath, lookupHash)

	valueEnt := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	valueHash, _ := cs.Put(valueEnt)
	li.Set(lookupPath, valueHash)

	resultPath := store.QualifyPath("testpeer", "app/expr/result")
	subgraphPath := subgraphPrefix + deterministicID(exprPath)

	// The frozen subgraph's error is written on the installer's authority,
	// so the installation names a token covering the result path.
	sgData := types.ComputeSubgraphData{
		RootExpressionPath: exprPath,
		RootExpression:     lookupHash,
		InstallationGrant:  makeTestGrant(t, cs, li),
		ResultPath:         resultPath,
		Status:             "active",
	}
	sgEnt, _ := sgData.ToEntity()
	sgHash, _ := cs.Put(sgEnt)
	li.Set(store.QualifyPath("testpeer", subgraphPath), sgHash)
	armSubgraph(t, cs, "testpeer", store.QualifyPath("testpeer", subgraphPath), sgData, sgHash)

	engine.registerSubgraphDependencies(subgraphPath, exprPath, lookupEnt)

	// Trigger with cascade depth at limit.
	depth := uint64(DefaultMaxCascadeDepth)
	evt := store.TreeChangeEvent{
		Path:       lookupPath,
		Hash:       valueHash,
		ChangeType: store.ChangeModified,
		Context:    &store.MutationContext{CascadeDepth: &depth},
	}
	engine.OnTreeChange(evt)

	// Check that the subgraph was frozen.
	updatedSGHash, ok := li.Get(store.QualifyPath("testpeer", subgraphPath))
	if !ok {
		t.Fatal("subgraph should still exist")
	}
	updatedSG, _ := cs.Get(updatedSGHash)
	var updatedData types.ComputeSubgraphData
	if err := ecf.Decode(updatedSG.Data, &updatedData); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if updatedData.Status != "frozen" {
		t.Fatalf("expected frozen, got %s", updatedData.Status)
	}

	// Check error at result path.
	errHash, ok := li.Get(resultPath)
	if !ok {
		t.Fatal("expected error entity at result path")
	}
	errEnt, _ := cs.Get(errHash)
	if errEnt.Type != types.TypeComputeError {
		t.Fatalf("expected compute/error at result, got %s", errEnt.Type)
	}
}

// PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH §7.1: dispatch MUST fail-closed
// when the handler grant is missing, instead of falling back to caller cap.
func TestEvaluateAtPathFailsClosedWhenGrantMissing(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	exprPath := "/peer1/app/handler/expr"
	exprEnt, _ := types.ComputeLiteralData{Value: int64(1)}.ToEntity()
	exprHash, _ := cs.Put(exprEnt)
	li.Set(exprPath, exprHash)

	hctx := &handler.HandlerContext{
		LocalPeerID:    "peer1",
		Store:          cs,
		LocationIndex:  li,
		HandlerPattern: "app/handler",
		// HandlerGrant intentionally omitted (zero-valued).
		CallerCapability: makeCapEntity(t, []string{"*"}, []string{"*"}, []string{"*"}),
	}
	req := &handler.Request{
		Path:      "app/handler",
		Operation: "process",
		Context:   hctx,
	}

	h := NewHandler(nil)
	resp, err := h.EvaluateAtPath(context.Background(), exprPath, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("expected 403 permission_denied, got status %d", resp.Status)
	}
	if resp.Result.Type != types.TypeError {
		t.Fatalf("expected error result, got %s", resp.Result.Type)
	}
}

// EXTENSION-COMPUTE v3.19c §3.2 (arch b2be616): an impure-op
// permission_denied that arises *during* evaluation surfaces as the F10
// value-form — status 200 + compute/error{code:"permission_denied"} — not
// a transport 4xx. 4xx/403 is reserved for pre-eval authz failures (the
// EXECUTE/install being unauthorized, or §3.3 install pre-audit reject).
//
// Without this dedicated pin, a future change that re-raises eval-time
// permission_denied as 4xx could pass the existing eval-layer denial tests
// (which check ErrPermissionDenied at the Evaluate() boundary) AND the F10
// pin (which uses index_out_of_range) while silently regressing §3.2's
// permission_denied path. Mirrors Python's TestInEvalPermissionDenied and
// Rust's test_v319c_3_2_impure_op_permission_denied_during_eval_returns_200.
func TestInEvalPermissionDeniedReturns200(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	// Build a value at a path OUTSIDE the handler's grant scope.
	forbiddenPath := "/peer1/system/secret/value"
	valueEnt, _ := types.ComputeLiteralData{Value: int64(42)}.ToEntity()
	li.Set(forbiddenPath, mustPut(t, cs, valueEnt))

	// Expression: compute/lookup/tree at the forbidden path. Lives under
	// the handler's slot so the dispatch authorizes the handler EXECUTE,
	// but the lookup target is out of scope — the denial fires during
	// evaluation.
	exprPath := "/peer1/app/handler/expr"
	lookupEnt := mustE(types.ComputeLookupTreeData{Path: forbiddenPath}.ToEntity())
	exprHash, _ := cs.Put(lookupEnt)
	li.Set(exprPath, exprHash)
	// The system/handler register writes, recording the expression (core -J).
	hdEnt := mustE(types.HandlerData{Interface: "system/handler/app/handler", ExpressionPath: exprPath, Expression: &exprHash}.ToEntity())
	li.Set("/peer1/app/handler", mustPut(t, cs, hdEnt))

	// Handler grant restricted to its own subtree only — does NOT cover
	// /peer1/system/secret. The dispatch reaches the handler (no pre-eval
	// 403), eval starts, the lookup hits the capability check, denial
	// fires *during* evaluation.
	handlerGrant := makeCapEntity(t, []string{"get"}, []string{"system/tree"}, []string{"/peer1/app/handler/*"})

	hctx := &handler.HandlerContext{
		LocalPeerID:      "peer1",
		Store:            cs,
		LocationIndex:    li,
		HandlerPattern:   "app/handler",
		HandlerGrant:     handlerGrant,
		CallerCapability: makeCapEntity(t, []string{"*"}, []string{"*"}, []string{"*"}),
	}
	req := &handler.Request{
		Path:      "app/handler",
		Operation: "process",
		Context:   hctx,
	}

	h := NewHandler(nil)
	resp, err := h.EvaluateAtPath(context.Background(), exprPath, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200 (in-eval denial surfaces as F10 value per §3.2 v3.19c), got status %d", resp.Status)
	}
	if resp.Result.Type != types.TypeComputeError {
		t.Fatalf("expected compute/error body at status 200, got %s", resp.Result.Type)
	}
	errData, err := types.ComputeErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode compute/error: %v", err)
	}
	if errData.Code != ErrPermissionDenied {
		t.Fatalf("expected compute/error{code=permission_denied}, got code=%s", errData.Code)
	}
}

// PROPOSAL §4 / E3: bare primitives are wrapped at the dispatch boundary.
// Entity type comes from the operation's declared output_type; defaults to
// primitive/any when no output_type is declared.
func TestUnwrapEntityNativeResult(t *testing.T) {
	t.Run("primitive_wraps_in_output_type", func(t *testing.T) {
		ent, err := unwrapEntityNativeResult(int64(42), "app/result")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ent.Type != "app/result" {
			t.Fatalf("expected app/result, got %s", ent.Type)
		}
		var v int64
		if err := ecf.Decode(ent.Data, &v); err != nil {
			t.Fatalf("decode bare primitive data: %v", err)
		}
		if v != 42 {
			t.Fatalf("expected 42, got %d", v)
		}
	})

	t.Run("primitive_defaults_to_primitive_any", func(t *testing.T) {
		ent, err := unwrapEntityNativeResult("hello", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ent.Type != "primitive/any" {
			t.Fatalf("expected primitive/any default, got %s", ent.Type)
		}
		var s string
		if err := ecf.Decode(ent.Data, &s); err != nil {
			t.Fatalf("decode bare primitive data: %v", err)
		}
		if s != "hello" {
			t.Fatalf("expected \"hello\", got %q", s)
		}
	})

	t.Run("entity_passes_through_unchanged", func(t *testing.T) {
		original, _ := types.ComputeLiteralData{Value: int64(7)}.ToEntity()
		ent, err := unwrapEntityNativeResult(original, "primitive/any")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ent.Type != original.Type || ent.ContentHash != original.ContentHash {
			t.Fatalf("entity should pass through unchanged; got type=%s", ent.Type)
		}
	})
}

// PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING F3: audit walker collects the static
// literal resource from compute/apply.resource and the install-time check uses
// it instead of the handler path.
func TestAuditSubgraphCollectsStaticResource(t *testing.T) {
	cs := store.NewMemoryContentStore()

	resourceLit := mustE(types.ComputeLiteralData{
		Value: types.ResourceTarget{Targets: []string{"/peer/system/secret/x"}},
	}.ToEntity())
	resourceHash, _ := cs.Put(resourceLit)

	apply := mustE(types.ComputeApplyData{
		Path:      "system/tree",
		Operation: "get",
		Resource:  resourceHash,
	}.ToEntity())
	cs.Put(apply)

	result := auditSubgraph(apply, cs, "", "", auditConfig{})
	if result.Err != nil {
		t.Fatalf("unexpected audit error: %v", result.Err)
	}
	if len(result.HandlerTargets) != 1 {
		t.Fatalf("expected 1 handler target, got %d", len(result.HandlerTargets))
	}
	tgt := result.HandlerTargets[0]
	if tgt.Resource == nil {
		t.Fatal("expected static resource to be collected, got nil")
	}
	if len(tgt.Resource.Targets) != 1 || tgt.Resource.Targets[0] != "/peer/system/secret/x" {
		t.Fatalf("expected resource [/peer/system/secret/x], got %v", tgt.Resource.Targets)
	}
}

// F3: dynamic resource (non-literal expression) is deferred to runtime — the
// audit walker leaves Resource nil so the install-time check_grant_covers
// passes the resource dimension.
func TestAuditSubgraphDynamicResourceDeferred(t *testing.T) {
	cs := store.NewMemoryContentStore()

	// A lookup/scope is not a compute/literal — the static resolver returns nil.
	dynamicResource := mustE(types.ComputeLookupScopeData{Name: "target_path"}.ToEntity())
	resourceHash, _ := cs.Put(dynamicResource)

	apply := mustE(types.ComputeApplyData{
		Path:      "system/tree",
		Operation: "get",
		Resource:  resourceHash,
	}.ToEntity())
	cs.Put(apply)

	result := auditSubgraph(apply, cs, "", "", auditConfig{})
	if result.Err != nil {
		t.Fatalf("unexpected audit error: %v", result.Err)
	}
	if len(result.HandlerTargets) != 1 {
		t.Fatalf("expected 1 handler target, got %d", len(result.HandlerTargets))
	}
	if result.HandlerTargets[0].Resource != nil {
		t.Fatal("dynamic resource expression must leave handler target Resource nil for runtime")
	}
}

// F5 install-time: capability override without resource fails the audit walk.
func TestAuditSubgraphF5RejectsCapabilityWithoutResource(t *testing.T) {
	cs := store.NewMemoryContentStore()

	// A compute/literal capability — value doesn't matter for F5.
	capLit := mustE(types.ComputeLiteralData{Value: "anything"}.ToEntity())
	capHash, _ := cs.Put(capLit)

	apply := mustE(types.ComputeApplyData{
		Path:       "system/tree",
		Operation:  "get",
		Capability: capHash,
		// No Resource — F5 violation.
	}.ToEntity())
	cs.Put(apply)

	result := auditSubgraph(apply, cs, "", "", auditConfig{})
	if result.Err == nil {
		t.Fatal("expected audit error for capability without resource")
	}
	if result.Err.Code != ErrInvalidExpression {
		t.Fatalf("expected invalid_expression code, got %q", result.Err.Code)
	}
}

// Install-time Q23 (arch 67708b1 / ROUTING-2026-08-16-j §2): a static-literal
// builtin-path apply carrying capability/resource MUST be rejected at INSTALL,
// not just at eval — the shape is decidable statically. All three sub-shapes
// reject uniformly; before the ruling, capability+resource and resource-only
// installed clean (only capability-only was caught, incidentally, by F5). This
// is the install-time complement of TestBuiltinApplyRejectsCapabilityOrResource.
func TestAuditSubgraphRejectsBuiltinApplyCarryingCapabilityOrResource(t *testing.T) {
	cs := store.NewMemoryContentStore()
	capLit := mustE(types.ComputeLiteralData{Value: "cap-ref"}.ToEntity())
	capHash, _ := cs.Put(capLit)
	resLit := mustE(types.ComputeLiteralData{
		Value: types.ResourceTarget{Targets: []string{"/peer/system/x"}},
	}.ToEntity())
	resHash, _ := cs.Put(resLit)

	cases := []struct {
		name string
		mut  func(d *types.ComputeApplyData)
	}{
		{"capability+resource", func(d *types.ComputeApplyData) { d.Capability = capHash; d.Resource = resHash }},
		{"resource only", func(d *types.ComputeApplyData) { d.Resource = resHash }},
		{"capability only (the F5 shape, now on the builtin path)", func(d *types.ComputeApplyData) { d.Capability = capHash }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := types.ComputeApplyData{
				Path:      BuiltinStore, // security-critical impure builtin
				Operation: "eval",
			}
			tc.mut(&d)
			apply := mustE(d.ToEntity())
			cs.Put(apply)
			result := auditSubgraph(apply, cs, "", "", auditConfig{})
			if result.Err == nil {
				t.Fatalf("builtin apply carrying %s must be rejected at install", tc.name)
			}
			if result.Err.Code != ErrInvalidExpression {
				t.Fatalf("expected invalid_expression, got %q", result.Err.Code)
			}
		})
	}

	// Negative control 1: a clean builtin apply (no capability/resource) still
	// installs — the reject did not narrow the legal builtin path.
	cleanBuiltin := mustE(types.ComputeApplyData{Path: BuiltinArithmetic, Operation: "eval"}.ToEntity())
	cs.Put(cleanBuiltin)
	if r := auditSubgraph(cleanBuiltin, cs, "", "", auditConfig{}); r.Err != nil {
		t.Fatalf("clean builtin apply must install, got %v", r.Err)
	}

	// Negative control 2: a HANDLER-path apply legitimately carries a resource
	// (it dispatches a real EXECUTE) and must still install — the reject is
	// scoped to builtin paths, not all applies with a resource.
	handlerApply := mustE(types.ComputeApplyData{Path: "system/tree", Operation: "get", Resource: resHash}.ToEntity())
	cs.Put(handlerApply)
	if r := auditSubgraph(handlerApply, cs, "", "", auditConfig{}); r.Err != nil {
		t.Fatalf("handler-path apply carrying a resource must install, got %v", r.Err)
	}
}

// TestARMReplay1_TheActiveRecordAFreezeReplacedReEvaluatesNothing is
// ARM-REPLAY-1 at COMPUTE (binding-admission §24.1: a proof ends with its
// record). A cascade-depth trigger freezes the installation, rebinding its
// record with status frozen; the active record, put back at the subgraph
// path, re-evaluates nothing on the next trigger, so a freeze cannot be
// undone by a put. Control: the same installation, never frozen, writes its
// result on the same trigger.
//
// Red before: InstallationAuthority names the record without its status, so
// the generation survived the freeze and the put-back record re-evaluated.
// Mutation: make Engine.armed skip handler.RecordWritten → red.
func TestARMReplay1_TheActiveRecordAFreezeReplacedReEvaluatesNothing(t *testing.T) {
	for _, freeze := range []bool{true, false} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		engine := NewEngine(cs, li, nil)
		computeGrant(t, engine, cs, li)
		engine.localPeerID = "testpeer"

		lookupPath := "/testpeer/app/value"
		lookupEnt := mustE(types.ComputeLookupTreeData{Path: lookupPath}.ToEntity())
		lookupHash, _ := cs.Put(lookupEnt)
		exprPath := store.QualifyPath("testpeer", "app/expr")
		li.Set(exprPath, lookupHash)
		valueHash, _ := cs.Put(mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity()))
		li.Set(lookupPath, valueHash)
		resultPath := store.QualifyPath("testpeer", "app/expr/result")
		sgPath := store.QualifyPath("testpeer", subgraphPrefix+deterministicID(exprPath))
		sgData := types.ComputeSubgraphData{
			RootExpressionPath: exprPath,
			RootExpression:     lookupHash,
			InstallationGrant:  makeTestGrant(t, cs, li),
			ResultPath:         resultPath,
			Status:             "active",
		}
		sgEnt, _ := sgData.ToEntity()
		sgHash, _ := cs.Put(sgEnt)
		li.Set(sgPath, sgHash)
		armSubgraph(t, cs, "testpeer", sgPath, sgData, sgHash)
		engine.registerSubgraphDependencies(subgraphPrefix+deterministicID(exprPath), exprPath, lookupEnt)

		if freeze {
			depth := uint64(DefaultMaxCascadeDepth)
			engine.OnTreeChange(store.TreeChangeEvent{Path: lookupPath, Hash: valueHash, ChangeType: store.ChangeModified, Context: &store.MutationContext{CascadeDepth: &depth}})
			if cur, _ := li.Get(sgPath); cur == sgHash {
				t.Fatal("rig: the cascade-depth trigger did not freeze the installation")
			}
			li.Set(sgPath, sgHash) // the active record, put back
		}
		before, _ := li.Get(resultPath)
		next, _ := cs.Put(mustE(types.ComputeLiteralData{Value: uint64(2)}.ToEntity()))
		li.Set(lookupPath, next)
		engine.OnTreeChange(store.TreeChangeEvent{Path: lookupPath, Hash: next, ChangeType: store.ChangeModified})
		after, _ := li.Get(resultPath)
		switch {
		case freeze && after != before:
			t.Fatalf("the active record a freeze replaced, put back, re-evaluated: the result path moved %s → %s; want unchanged", before, after)
		case !freeze && (after.IsZero() || after == before):
			t.Fatalf("control: the installation never frozen did not write its result (%s → %s)", before, after)
		}
	}
}
