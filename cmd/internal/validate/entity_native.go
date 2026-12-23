package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// noBodyCatchAllNotApplicableMarker is the stable phrase
// no_body_handler_written_into_tree_501 stamps at a catch-all peer (see
// notApplicableMarkers).
const noBodyCatchAllNotApplicableMarker = "not-applicable: a catch-all handler serves every unregistered path (ENTITY-CORE-PROTOCOL §3.3 total-handler exception; -D Am. 5 section 10.1)"

const catEntityNative = "entity_native"

// runEntityNative validates the entity-native handler dispatch contract from
// PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH (V7 §3.7, §6.6; COMPUTE §3, §4).
//
// Handlers are registered via the spec-defined system/handler:register
// operation (V7 §3.12, §6.2). Patterns live under app/validate/entity-native/*
// because V7 §6.6 reserves system/* for bootstrap handlers only.
//
// Each test registers a fresh handler under app/validate/entity-native/{slot}
// with its own expression and scope, so tests are independent and can be run
// individually via -category entity_native.
func runEntityNative(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catEntityNative)

	r.Declare("dispatch_basic", "V7 §6.6, PROPOSAL §1")
	r.Declare("scope_params", "PROPOSAL §2 (E1)")
	r.Declare("scope_operation", "PROPOSAL §2 (E1)")
	r.Declare("result_unwrapped", "PROPOSAL §4 (E3)")
	r.Declare("missing_grant_fail_closed", "PROPOSAL §7.1")
	r.Declare("lookup_tree_within_scope", "PROPOSAL §3.1")
	r.Declare("lookup_tree_outside_scope", "PROPOSAL §7.2")
	r.Declare("dual_check_handler_grant_blocks", "PROPOSAL §3.2")
	r.Declare("dual_check_both_pass", "PROPOSAL §3.2")
	r.Declare("handler_grant_must_cover_its_program", "COMPUTE §4.1 D6")
	r.Declare("multiple_operations", "PROPOSAL §2 (E1)")
	r.Declare("en_pin_rebound_body_403", "ENTITY-CORE-PROTOCOL §6.1, §6.8 as core proposal post-0.8.4 -J DRAFT 1 J1 amends them, EN-PIN-1: register a handler whose expression_path holds literal(1), rebind the path to literal(99), dispatch → 403 permission_denied, nothing evaluated (control: without the rebinding → 1)")
	r.Declare("en_pin_reregister_runs_new_body", "ENTITY-CORE-PROTOCOL §6.1, §6.2 as core proposal post-0.8.4 -J DRAFT 1 J1 amends them, EN-PIN-2: as EN-PIN-1, then register again → 99")
	r.Declare("en_pin_bound_after_register_403", "ENTITY-CORE-PROTOCOL §6.1 as core proposal post-0.8.4 -J DRAFT 1 J1 amends it, EN-PIN-3: register with expression_path unbound, bind it, dispatch → 403 permission_denied (control: dispatch before binding → 501 unsupported_operation, No runnable body)")
	r.Declare("no_body_handler_written_into_tree_501", "ENTITY-CORE-PROTOCOL §6.1 No runnable body, §6.8 item 1 (the grant-scope condition): a system/handler with no expression_path and an empty grant scope, written into the tree directly (no body bound to it, no grant), dispatched → 501 unsupported_operation, never 404 handler_not_found or 403 permission_denied (control: the same path before the write → 404 handler_not_found)")
	r.Declare("expression_of_a_kind_not_evaluated_501", "ENTITY-CORE-PROTOCOL §6.1 No runnable body: register a handler whose expression_path holds an entity that is not an expression (primitive/any), dispatch → 501 unsupported_operation, never 400 invalid_expression — the caller sent no expression (control: re-registered over literal(5) → 5)")
	r.Declare("dispatch_with_deliver_to", "V7 §6.6, PROPOSAL-DISPATCH-CONTRACT-SCOPE A.2")
	r.Declare("empty_handler_grant_dispatches", "V7 §6.1/§6.8 CAP-1 (0.8.1) — a pure handler registered with an empty scope dispatches (200) and evaluates, the deleted \"and non-empty\" clause")
	r.Declare("caller_behalf_ceiling_is_the_serve_bound", "ENTITY-CORE-PROTOCOL §6.8 row 1 (the ceiling is the serve bound), §6.3 serve_bound and check_caller_path, §6.1 (an entity-native handler's act on the caller's behalf), as core post-0.8.4 -C rows 65 and 70 amend them (folded at 0.8.4.20): an entity-native handler with grant G (system/tree get on g/*) reads, through compute/apply under lookup/scope(\"caller_capability\"), for a caller whose capability covers both. With max_scope M (system/tree get on m/*): m/x admitted, g/x refused in evaluation (200 + compute/error{permission_denied}). With no max_scope: m/x refused, g/x admitted. Red when the ceiling is the grant whatever max_scope says, or when a declared max_scope is type-tested and refused")
	r.Declare("no_scope_handler_admits_nothing","V7 §6.2 No default grant [MUST] / §6.8 serve bound, as amended by core post-0.8.3.25 B-2/B-6 (ruled 2026-10-13) — a handler registered declaring no scope (no internal_scope, requested_scope or max_scope) and directed at a path its caller can read is refused in evaluation (200 + compute/error{permission_denied}): its absence of scope admits nothing")

	peerID := string(client.RemotePeerID())
	root := "app/validate/entity-native"

	// 1. dispatch_basic: literal-returning handler.
	r.Run("dispatch_basic", func() CheckOutcome {
		slot := root + "/basic"
		exprPath := slot + "/expr"

		litEnt, _ := types.ComputeLiteralData{Value: uint64(42)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		val, err := callEntityNative(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if !numEq(val, 42) {
			return FailCheck(fmt.Sprintf("expected 42, got %v", val))
		}
		return PassCheck("dispatch returns expression value")
	})

	// 2. scope_params: expression reads field("x", lookup/scope("params")).
	r.Run("scope_params", func() CheckOutcome {
		slot := root + "/params"
		exprPath := slot + "/expr"

		paramsLookup, _ := types.ComputeLookupScopeData{Name: "params"}.ToEntity()
		paramsLookupH := putCE(ctx, client, slot+"/p-lookup", paramsLookup)
		fieldExpr, _ := types.ComputeFieldData{Name: "x", Entity: paramsLookupH}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, fieldExpr); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		paramsEnt, _ := buildAnyParams(map[string]interface{}{"x": uint64(7)})
		val, err := callEntityNative(ctx, client, peerID, slot, "compute", &paramsEnt)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if !numEq(val, 7) {
			return FailCheck(fmt.Sprintf("expected 7, got %v", val))
		}
		return PassCheck("expression reads params via lookup/scope")
	})

	// 3. scope_operation: expression returns lookup/scope("operation").
	r.Run("scope_operation", func() CheckOutcome {
		slot := root + "/op"
		exprPath := slot + "/expr"

		opLookup, _ := types.ComputeLookupScopeData{Name: "operation"}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, opLookup); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		val, err := callEntityNative(ctx, client, peerID, slot, "ping", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		s, ok := val.(string)
		if !ok || s != "ping" {
			return FailCheck(fmt.Sprintf(`expected "ping", got %v (%T)`, val, val))
		}
		return PassCheck("expression reads operation via lookup/scope")
	})

	// 4. result_unwrapped: response payload is the value, not compute/result wrapper.
	r.Run("result_unwrapped", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		slot := root + "/basic"
		respEnt, err := callEntityNativeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if respEnt.Type == types.TypeComputeResult {
			return FailCheck("response is compute/result-wrapped — proposal §4 (E3) requires raw result")
		}
		return PassCheck("response is unwrapped (type: " + respEnt.Type + ")")
	})

	// 5. missing_grant_fail_closed (§7.1): the dispatcher MUST refuse to invoke
	// an entity-native handler when its grant entity is absent. This test
	// intentionally bypasses system/handler:register — register's atomic install
	// always creates a grant, so we direct-tree-put just the handler entity to
	// reach the runtime state §7.1 protects against (e.g., revocation, partial
	// snapshot restore, storage corruption).
	r.Run("missing_grant_fail_closed", func() CheckOutcome {
		slot := root + "/nogrant"
		exprPath := slot + "/expr"

		litEnt, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := putHandlerEntityDirect(ctx, client, peerID, slot, exprPath); err != nil {
			return FailCheck("put handler entity: " + err.Error())
		}

		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if respData.Status != 403 {
			return FailCheck(fmt.Sprintf("expected 403 with no handler grant, got status %d", respData.Status))
		}
		return PassCheck("dispatch fails closed (403) when handler grant is missing")
	})

	// 6. lookup_tree_within_scope: expression reads a path covered by the handler grant.
	r.Run("lookup_tree_within_scope", func() CheckOutcome {
		slot := root + "/lts"
		exprPath := slot + "/expr"
		dataPath := slot + "/data/value"

		valEnt, _ := types.ComputeLiteralData{Value: uint64(99)}.ToEntity()
		if _, err := client.TreePut(ctx, dataPath, valEnt); err != nil {
			return FailCheck("put data: " + err.Error())
		}
		qual := fmt.Sprintf("/%s/%s", peerID, dataPath)
		lookupTree, _ := types.ComputeLookupTreeData{Path: qual}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, lookupTree); err != nil {
			return FailCheck("put expression: " + err.Error())
		}

		// Grant covers the entire slot subtree (handler reads its own data).
		scope := []types.GrantEntry{{
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{fmt.Sprintf("/%s/%s/*", peerID, slot)}},
		}}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, scope); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		val, err := callEntityNative(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if !numEq(val, 99) {
			return FailCheck(fmt.Sprintf("expected 99, got %v", val))
		}
		return PassCheck("lookup/tree succeeds within handler grant scope")
	})

	// 7. lookup_tree_outside_scope (§7.2 + §3.2 v3.19c clarification):
	// expression reads a path NOT covered by the handler grant. The denial
	// arises during evaluation → 200 + compute/error{permission_denied}
	// per F10/§3.2 (the determinism-safe line: 4xx is reserved for pre-
	// eval authz failures only).
	r.Run("lookup_tree_outside_scope", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		slot := root + "/lto"
		exprPath := slot + "/expr"
		forbiddenPath := "app/validate/entity-native-forbidden/value"

		valEnt, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		if _, err := client.TreePut(ctx, forbiddenPath, valEnt); err != nil {
			return FailCheck("put forbidden data: " + err.Error())
		}
		qual := fmt.Sprintf("/%s/%s", peerID, forbiddenPath)
		lookupTree, _ := types.ComputeLookupTreeData{Path: qual}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, lookupTree); err != nil {
			return FailCheck("put expression: " + err.Error())
		}

		// Grant restricted to the handler's own subtree only.
		scope := []types.GrantEntry{{
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{fmt.Sprintf("/%s/%s/*", peerID, slot)}},
		}}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, scope); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if err := assertInEvalPermissionDenied(respData); err != nil {
			return FailCheck(err.Error())
		}
		return PassCheck("out-of-scope tree read surfaced as 200 + compute/error{permission_denied} (in-eval denial per §3.2 / F10)")
	})

	// 8. dual_check_handler_grant_blocks (§3.2 + v3.19c clarification):
	// expression tries to escape its scope via compute/apply with the
	// caller's broader capability. The dual-check fires during evaluation
	// → 200 + compute/error{permission_denied}.
	r.Run("dual_check_handler_grant_blocks", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		slot := root + "/escape"
		exprPath := slot + "/expr"

		callerCapLookup, _ := types.ComputeLookupScopeData{Name: "caller_capability"}.ToEntity()
		callerCapH := putCE(ctx, client, slot+"/cap-lookup", callerCapLookup)
		// PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING F5: capability override
		// requires resource. The denial here is semantic (handler grant
		// doesn't cover system/tree), not structural — Resource is set so
		// F5 passes and the dual-check actually runs against the target.
		resourceLit, _ := types.ComputeLiteralData{
			Value: types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s/data/x", peerID, slot)}},
		}.ToEntity()
		resourceH := putCE(ctx, client, slot+"/res-lit", resourceLit)
		applyEnt, _ := types.ComputeApplyData{
			Path:       "system/tree",
			Operation:  "get",
			Resource:   resourceH,
			Capability: callerCapH,
		}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, applyEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}

		// Handler grant covers system/clock, and system/tree `get` of exactly
		// its own program's nodes — the target slot/data/x is OUT of scope.
		// A-67 §15.4: the evaluation runs under the handler's grant (§7.2),
		// and a compute node it names resolves only when supplied, created by
		// the evaluation, sealed, or bound at a path that grant may `get`; a
		// handler whose grant cannot read its own program stops at not_found
		// before the dual-check this row drives.
		scope := []types.GrantEntry{{
			Operations: types.CapabilityScope{Include: []string{"now"}},
			Handlers:   types.CapabilityScope{Include: []string{"system/clock"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
		}, {
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources: types.CapabilityScope{Include: []string{
				fmt.Sprintf("/%s/%s", peerID, exprPath),
				fmt.Sprintf("/%s/%s/cap-lookup", peerID, slot),
				fmt.Sprintf("/%s/%s/res-lit", peerID, slot),
			}},
		}}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, scope); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if err := assertInEvalPermissionDenied(respData); err != nil {
			return FailCheck(err.Error())
		}
		return PassCheck("handler-grant escape attempt surfaced as 200 + compute/error{permission_denied} (in-eval dual-check denial per §3.2 / F10)")
	})

	// 8b. handler_grant_must_cover_its_program (COMPUTE §4.1 D6, A-67 Am. 3 §15.4):
	// a handler's authority is its grant, and that includes reading its own
	// program. Registration admits nothing; the registrant declares a grant
	// that covers the nodes it names. A program whose operand nodes sit
	// outside the grant stops at compute/error{not_found}; the same program
	// under a grant that covers them evaluates, so the refusal is the grant's.
	r.Run("handler_grant_must_cover_its_program", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		run := func(sub string, coverOperands bool) (types.ExecuteResponseData, error) {
			slot := root + "/" + sub
			exprPath := slot + "/expr"
			one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
			two, _ := types.ComputeLiteralData{Value: uint64(2)}.ToEntity()
			left := putCE(ctx, client, slot+"/a", one)
			right := putCE(ctx, client, slot+"/b", two)
			add, _ := types.ComputeArithmeticData{Op: "add", Left: left, Right: right}.ToEntity()
			if _, err := client.TreePut(ctx, exprPath, add); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("put expression: %w", err)
			}
			paths := []string{fmt.Sprintf("/%s/%s", peerID, exprPath)}
			if coverOperands {
				paths = append(paths,
					fmt.Sprintf("/%s/%s/a", peerID, slot),
					fmt.Sprintf("/%s/%s/b", peerID, slot))
			}
			scope := []types.GrantEntry{{
				Operations: types.CapabilityScope{Include: []string{"get"}},
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: paths},
			}}
			if err := registerHandler(ctx, client, peerID, slot, exprPath, scope); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("register handler: %w", err)
			}
			return executeRaw(ctx, client, peerID, slot, "compute", nil)
		}
		resultOf := func(resp types.ExecuteResponseData) (entity.Entity, error) {
			var ent entity.Entity
			if resp.Status != 200 {
				return ent, fmt.Errorf("status %d", resp.Status)
			}
			if err := ecf.Decode(resp.Result, &ent); err != nil {
				return ent, fmt.Errorf("decode result: %w", err)
			}
			return ent, nil
		}

		// Control: the grant covers the program, so it evaluates.
		resp, err := run("own-prog-covered", true)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		ent, err := resultOf(resp)
		if err != nil {
			return FailCheck("control (grant covers the program): " + err.Error())
		}
		if ent.Type == types.TypeComputeError {
			e, _ := types.ComputeErrorDataFromEntity(ent)
			return FailCheck(fmt.Sprintf("control (grant covers the program) answered compute/error{%s}; the row cannot tell a grant refusal from a broken program", e.Code))
		}

		// The same program under a grant that names only its root node.
		resp, err = run("own-prog-uncovered", false)
		if err != nil {
			return FailCheck(err.Error())
		}
		ent, err = resultOf(resp)
		if err != nil {
			return FailCheck("expected 200 + compute/error{not_found}: " + err.Error())
		}
		if ent.Type != types.TypeComputeError {
			return FailCheck(fmt.Sprintf("operands outside the handler grant resolved (type=%s): registration admitted the program it names (A-67 §15.4: a handler's authority is its grant)", ent.Type))
		}
		e, err := types.ComputeErrorDataFromEntity(ent)
		if err != nil {
			return FailCheck("decode compute/error: " + err.Error())
		}
		if e.Code != "not_found" {
			return FailCheck(fmt.Sprintf("expected compute/error{not_found}, got %s", e.Code))
		}
		return PassCheck("a handler whose grant does not cover its program's operands stops at compute/error{not_found}; covered, the same program evaluates")
	})

	// 9. dual_check_both_pass: both handler grant and provided cap cover target.
	r.Run("dual_check_both_pass", func() CheckOutcome {
		slot := root + "/dualok"
		exprPath := slot + "/expr"
		dataPath := slot + "/data/v"

		valEnt, _ := types.ComputeLiteralData{Value: uint64(123)}.ToEntity()
		if _, err := client.TreePut(ctx, dataPath, valEnt); err != nil {
			return FailCheck("put data: " + err.Error())
		}

		resourceLit, _ := types.ComputeLiteralData{Value: fmt.Sprintf("/%s/%s", peerID, dataPath)}.ToEntity()
		resourceH := putCE(ctx, client, slot+"/res-lit", resourceLit)
		// PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING F1+F5: thread resource as
		// the apply.Resource field (carries through to the dispatched EXECUTE
		// per F4) so the dual-check sees the target at full resolution.
		applyResourceLit, _ := types.ComputeLiteralData{
			Value: types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s", peerID, dataPath)}},
		}.ToEntity()
		applyResourceH := putCE(ctx, client, slot+"/apply-res-lit", applyResourceLit)
		callerCapLookup, _ := types.ComputeLookupScopeData{Name: "caller_capability"}.ToEntity()
		callerCapH := putCE(ctx, client, slot+"/cap-lookup", callerCapLookup)
		applyEnt, _ := types.ComputeApplyData{
			Path:       "system/tree",
			Operation:  "get",
			Resource:   applyResourceH,
			Args:       map[string]hash.Hash{"resource": resourceH},
			Capability: callerCapH,
		}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, applyEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}

		scope := []types.GrantEntry{{
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
		}}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, scope); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if respData.Status != 200 {
			return FailCheck(fmt.Sprintf("expected 200 dispatch through dual-check, got %d", respData.Status))
		}
		return PassCheck("dual-check passes when both handler grant and provided cap cover target")
	})

	// 10. multiple_operations: same expression branches on lookup/scope("operation").
	r.Run("multiple_operations", func() CheckOutcome {
		slot := root + "/multi"
		exprPath := slot + "/expr"

		// expr: if (operation == "double") then 20 else 30
		opLookup, _ := types.ComputeLookupScopeData{Name: "operation"}.ToEntity()
		opH := putCE(ctx, client, slot+"/op", opLookup)
		doubleLit, _ := types.ComputeLiteralData{Value: "double"}.ToEntity()
		doubleH := putCE(ctx, client, slot+"/lit-double", doubleLit)
		condEnt, _ := types.ComputeCompareData{Op: "eq", Left: opH, Right: doubleH}.ToEntity()
		condH := putCE(ctx, client, slot+"/cond", condEnt)
		thenLit, _ := types.ComputeLiteralData{Value: uint64(20)}.ToEntity()
		thenH := putCE(ctx, client, slot+"/then", thenLit)
		elseLit, _ := types.ComputeLiteralData{Value: uint64(30)}.ToEntity()
		elseH := putCE(ctx, client, slot+"/else", elseLit)
		ifEnt, _ := types.ComputeIfData{Condition: condH, Then: thenH, Else: &elseH}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, ifEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		v1, err := callEntityNative(ctx, client, peerID, slot, "double", nil)
		if err != nil {
			return FailCheck("dispatch double: " + err.Error())
		}
		if !numEq(v1, 20) {
			return FailCheck(fmt.Sprintf(`op "double": expected 20, got %v`, v1))
		}
		v2, err := callEntityNative(ctx, client, peerID, slot, "other", nil)
		if err != nil {
			return FailCheck("dispatch other: " + err.Error())
		}
		if !numEq(v2, 30) {
			return FailCheck(fmt.Sprintf(`op "other": expected 30, got %v`, v2))
		}
		return PassCheck("expression branches on operation scope binding")
	})

	// 11. EN-PIN-1…3 (core PROPOSAL-POST-0.8.4-J DRAFT 1 §6, arch -08-o
	// A-08o-3): dispatch runs only the expression register recorded. These
	// replace hot_swap_expression, which asserted the opposite (rebinding
	// expression_path changed the next dispatch) — the behaviour -J removes.
	enCode := func(rd types.ExecuteResponseData) string {
		var ent entity.Entity
		if ecf.Decode(rd.Result, &ent) != nil {
			return ""
		}
		var ed types.ErrorData
		if ecf.Decode(ent.Data, &ed) != nil {
			return ""
		}
		return ed.Code
	}
	r.Run("en_pin_rebound_body_403", func() CheckOutcome {
		slot := root + "/pin1"
		exprPath := slot + "/expr"
		litA, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litA); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}
		v1, err := callEntityNative(ctx, client, peerID, slot, "compute", nil)
		if err != nil || !numEq(v1, 1) {
			return FailCheck(fmt.Sprintf("control (no rebinding): got %v / %v, want 1", v1, err))
		}
		litB, _ := types.ComputeLiteralData{Value: uint64(99)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litB); err != nil {
			return FailCheck("rebind expression_path: " + err.Error())
		}
		rd, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch after rebinding: " + err.Error())
		}
		if rd.Status != 403 || enCode(rd) != "permission_denied" {
			return FailCheck(fmt.Sprintf("EN-PIN-1: after rebinding expression_path to another expression, dispatch answered %d %q; want 403 permission_denied, nothing evaluated (core -J J1)", rd.Status, enCode(rd)))
		}
		return PassCheck("EN-PIN-1: rebound body → 403 permission_denied; control → 1")
	})
	r.Run("en_pin_reregister_runs_new_body", func() CheckOutcome {
		slot := root + "/pin2"
		exprPath := slot + "/expr"
		litA, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litA); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}
		litB, _ := types.ComputeLiteralData{Value: uint64(99)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litB); err != nil {
			return FailCheck("rebind expression_path: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("re-register: " + err.Error())
		}
		v, err := callEntityNative(ctx, client, peerID, slot, "compute", nil)
		if err != nil || !numEq(v, 99) {
			return FailCheck(fmt.Sprintf("EN-PIN-2: after re-register, dispatch gave %v / %v; want 99 (register is how a body changes)", v, err))
		}
		return PassCheck("EN-PIN-2: re-register → the new body runs (99)")
	})
	r.Run("en_pin_bound_after_register_403", func() CheckOutcome {
		slot := root + "/pin3"
		exprPath := slot + "/expr"
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}
		rd, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch before binding: " + err.Error())
		}
		if rd.Status != 501 || enCode(rd) != "unsupported_operation" {
			return FailCheck(fmt.Sprintf("control: expression_path unbound, dispatch answered %d %q; want 501 unsupported_operation (core §6.1 No runnable body)", rd.Status, enCode(rd)))
		}
		lit, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, lit); err != nil {
			return FailCheck("bind expression_path: " + err.Error())
		}
		rd, err = executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch after binding: " + err.Error())
		}
		if rd.Status != 403 || enCode(rd) != "permission_denied" {
			return FailCheck(fmt.Sprintf("EN-PIN-3: expression_path bound after register, dispatch answered %d %q; want 403 permission_denied (register recorded none)", rd.Status, enCode(rd)))
		}
		return PassCheck("EN-PIN-3: bound after register → 403 permission_denied; control (unbound) → 501 unsupported_operation")
	})

	// dispatch_with_deliver_to: entity-native + async delivery must return 202.
	// PROPOSAL-DISPATCH-CONTRACT-SCOPE A.2 / V7 §6.6 v7.49: handler shape is
	// not a dispatch-contract dimension — entity-native handlers MUST honor
	// deliver_to with the same 202 semantics as compiled handlers. Earlier
	// impls returned 400 async_unsupported; this guards the regression.
	// §6.1 No runnable body, the shape §6.8 item 1 names: a compiled-shaped
	// handler (no expression_path) with an empty grant scope written into the
	// tree directly. No body is bound to it and it holds no grant; its absent
	// grant admits nothing, so it reaches operation-existence and answers 501.
	// A fresh slot per run, so the control's 404 is this path's own state.
	r.Run("no_body_handler_written_into_tree_501", func() CheckOutcome {
		nonce := make([]byte, 8)
		if _, err := rand.Read(nonce); err != nil {
			return FailCheck("nonce: " + err.Error())
		}
		slot := root + "/no-body-" + hex.EncodeToString(nonce)
		rd, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("control dispatch: " + err.Error())
		}
		if rd.Status == 501 {
			// -D Am. 5 §10.1 (arch -10-c §2; py -10-a §5 item 1): a
			// catch-all serves the unwritten slot (§3.3's total-handler
			// exception), so the row's input — a slot nothing resolves until
			// the write — cannot be constructed here. Established by that
			// answer, the catch-all named.
			return SkipCheck(fmt.Sprintf("%s: %s before any handler was written answered 501 %q — a catch-all handler serves it, so this row's input does not arise here", noBodyCatchAllNotApplicableMarker, slot, enCode(rd)))
		}
		if rd.Status != 404 || enCode(rd) != "handler_not_found" {
			return SkipCheck(fmt.Sprintf("control: %s before any handler was written answered %d %q, not 404 handler_not_found — something already resolves there, so the 501 could not be attributed to the written handler", slot, rd.Status, enCode(rd)))
		}
		hd, err := types.HandlerData{Interface: "system/handler/" + slot}.ToEntity()
		if err != nil {
			return FailCheck("build system/handler: " + err.Error())
		}
		if _, err := client.TreePut(ctx, slot, hd); err != nil {
			return FailCheck("write the system/handler into the tree: " + err.Error())
		}
		defer func() { _, _ = client.TreeRemove(ctx, slot) }()
		rd, err = executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if rd.Status != 501 || enCode(rd) != "unsupported_operation" {
			return FailCheck(fmt.Sprintf("a system/handler with no expression_path and an empty grant scope, written into the tree, answered %d %q; want 501 unsupported_operation (core §6.1 No runnable body; §6.8 item 1: its absent grant admits nothing, so not 403 permission_denied; a handler is registered, so not 404)", rd.Status, enCode(rd)))
		}
		return PassCheck("no body, empty grant scope, no grant → 501 unsupported_operation; control (nothing written) → 404 handler_not_found")
	})

	// §6.1 No runnable body, its third shape: the expression register
	// recorded is held and is not an expression this peer evaluates.
	r.Run("expression_of_a_kind_not_evaluated_501", func() CheckOutcome {
		slot := root + "/kind"
		exprPath := slot + "/expr"
		notExpr, err := buildAnyParams(map[string]interface{}{"note": "not an expression"})
		if err != nil {
			return FailCheck("build entity: " + err.Error())
		}
		if _, err := client.TreePut(ctx, exprPath, notExpr); err != nil {
			return FailCheck("put entity: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}
		rd, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if rd.Status != 501 || enCode(rd) != "unsupported_operation" {
			return FailCheck(fmt.Sprintf("a handler whose recorded expression is a primitive/any answered %d %q; want 501 unsupported_operation (core §6.1 No runnable body: an expression of a kind this peer cannot evaluate)", rd.Status, enCode(rd)))
		}
		lit, _ := types.ComputeLiteralData{Value: uint64(5)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, lit); err != nil {
			return FailCheck("control: rebind expression_path: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("control: re-register: " + err.Error())
		}
		if v, err := callEntityNative(ctx, client, peerID, slot, "compute", nil); err != nil || !numEq(v, 5) {
			return FailCheck(fmt.Sprintf("control: re-registered over literal(5), dispatch gave %v / %v; want 5 — the 501 is not attributable to the expression's kind", v, err))
		}
		return PassCheck("an expression of a kind not evaluated → 501 unsupported_operation; control (literal(5) re-registered) → 5")
	})

	r.Run("dispatch_with_deliver_to", func() CheckOutcome {
		slot := root + "/deliver"
		exprPath := slot + "/expr"
		inboxPath := "system/inbox/entity-native-deliver-result"

		litEnt, _ := types.ComputeLiteralData{Value: uint64(99)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandler(ctx, client, peerID, slot, exprPath, wildcardScope(peerID)); err != nil {
			return FailCheck("register handler: " + err.Error())
		}

		deliverURI := "entity://" + peerID + "/" + inboxPath
		tokenEnt, tokenSigEnt, err := client.CreateDeliveryToken(deliverURI, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}

		paramsRaw, _ := ecf.Encode(map[string]interface{}{})
		params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(paramsRaw))
		uri := "entity://" + peerID + "/" + slot
		resource := &types.ResourceTarget{Targets: []string{slot}}
		deliverTo := &types.DeliverySpec{URI: deliverURI, Operation: "receive"}

		env, _, err := client.SendExecuteAsync(ctx, uri, "compute", params, resource,
			deliverTo, tokenEnt, tokenSigEnt)
		if err != nil {
			return FailCheck("send async execute: " + err.Error())
		}
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("decode response: " + err.Error())
		}
		if respData.Status == 400 {
			// Specifically catch the regression — async_unsupported was the
			// pre-v3.14 / pre-A.2 failure mode for entity-native + deliver_to.
			return FailCheck(fmt.Sprintf("entity-native + deliver_to rejected with 400 (regression of A.2 uniformity): %+v", respData))
		}
		if respData.Status != 202 {
			return FailCheck(fmt.Sprintf("expected status 202, got %d", respData.Status))
		}
		return PassCheck("entity-native + deliver_to returns 202 (uniform with compiled handlers)")
	})

	// empty_handler_grant_dispatches (CAP-1, §9 register check (s)): a pure-
	// functional expression handler whose grant at
	// system/capability/grants/{pattern} has grants:[] MUST dispatch — expect
	// 200, NOT 403 permission_denied. §6.1 read "present AND non-empty" until
	// the 0.8.1 fold; that clause contradicted §6.8 (an empty grants array is
	// valid) and would fail-close a pure handler that needs no impure authority.
	// This is the check whose absence let the two sections disagree unnoticed
	// (arch ROUTING-2026-08-17-h §3). It exercises the register→dispatch path
	// end-to-end: register with an explicitly empty internal scope (register
	// signs a valid zero-authority grant, ext/handlers §6.2), then dispatch.
	r.Run("empty_handler_grant_dispatches", func() CheckOutcome {
		slot := root + "/emptygrant"
		exprPath := slot + "/expr"

		// A pure literal — needs zero impure authority, so an empty grant is
		// sufficient for it to evaluate.
		litEnt, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, litEnt); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandlerEmptyScope(ctx, client, peerID, slot, exprPath); err != nil {
			return FailCheck("register empty-scope handler: " + err.Error())
		}

		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if respData.Status == 403 {
			return FailCheck("empty handler grant dispatched 403 — CAP-1 requires a present, §6.8-valid grant with grants:[] to dispatch 200; the deleted §6.1 \"and non-empty\" clause is the regression this check pins")
		}
		if respData.Status != 200 {
			return FailCheck(fmt.Sprintf("expected 200, got %d", respData.Status))
		}
		var resultEnt entity.Entity
		if err := ecf.Decode(respData.Result, &resultEnt); err != nil {
			return FailCheck("decode result: " + err.Error())
		}
		if resultEnt.Type == types.TypeComputeError {
			return FailCheck("empty handler grant returned a compute/error — the pure expression should have evaluated to a value")
		}
		if val, err := callEntityNative(ctx, client, peerID, slot, "compute", nil); err == nil && !numEq(val, 7) {
			return FailCheck(fmt.Sprintf("empty-grant handler dispatched but returned %v, expected 7", val))
		}
		return PassCheck("pure handler with a present, empty (grants:[]) grant dispatched 200 and evaluated — CAP-1 (§6.1 present-and-§6.8-valid; \"non-empty\" deleted)")
	})

	// B-6 (core post-0.8.3.25 B, ruled 2026-10-13): the check that stands for
	// "no default grant". The handler declares no scope at all, and the path
	// it reads is one the CALLER can read (positive control below), so only
	// the handler's own absent scope can refuse it. Neutral between "no
	// grant" and "an empty grant" (B-2): both must admit nothing.
	r.Run("no_scope_handler_admits_nothing", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		slot := root + "/noscope"
		exprPath := slot + "/expr"
		target := slot + "/data/value"
		valEnt, _ := types.ComputeLiteralData{Value: uint64(5)}.ToEntity()
		if _, err := client.TreePut(ctx, target, valEnt); err != nil {
			return FailCheck("put target: " + err.Error())
		}
		if _, _, err := client.TreeGet(ctx, target); err != nil {
			return FailCheck("positive control: the caller cannot read the target itself, so a refusal would prove nothing: " + err.Error())
		}
		lookup, _ := types.ComputeLookupTreeData{Path: fmt.Sprintf("/%s/%s", peerID, target)}.ToEntity()
		if _, err := client.TreePut(ctx, exprPath, lookup); err != nil {
			return FailCheck("put expression: " + err.Error())
		}
		if err := registerHandlerNoScope(ctx, client, peerID, slot, exprPath); err != nil {
			return FailCheck("register a handler declaring no scope: " + err.Error())
		}
		defer func() { _ = unregisterHandler(ctx, client, peerID, slot) }()
		respData, err := executeRaw(ctx, client, peerID, slot, "compute", nil)
		if err != nil {
			return FailCheck("dispatch: " + err.Error())
		}
		if err := assertInEvalPermissionDenied(respData); err != nil {
			return FailCheck("a handler declaring no scope, directed at a path its caller can read: " + err.Error())
		}
		return PassCheck("the caller reads the path; the no-scope handler directed at it is refused in evaluation — absence admits nothing")
	})

	// -C rows 65 and 70: an act an entity-native handler performs on its
	// caller's behalf is ceilinged by the handler's serve bound — its
	// max_scope when declared, its grant when not — never by its grant
	// whatever max_scope says. The caller covers everything, so a refusal is
	// the ceiling's. Four arms, each its own handler: the declared bound
	// admits what the grant does not and refuses what the grant would.
	r.Run("caller_behalf_ceiling_is_the_serve_bound", func() CheckOutcome {
		if out, ok := r.Require("dispatch_basic"); !ok {
			return out
		}
		base := root + "/ceiling"
		inG, inM := base+"/g/x", base+"/m/x"
		for _, p := range []string{inG, inM} {
			v, _ := types.ComputeLiteralData{Value: uint64(65)}.ToEntity()
			if _, err := client.TreePut(ctx, p, v); err != nil {
				return FailCheck("put " + p + ": " + err.Error())
			}
			if _, _, err := client.TreeGet(ctx, p); err != nil {
				return FailCheck("positive control: the caller cannot read " + p + " itself, so a refusal would prove nothing: " + err.Error())
			}
		}
		treeGet := func(resources ...string) types.GrantEntry {
			return types.GrantEntry{
				Operations: types.CapabilityScope{Include: []string{"get"}},
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: resources},
			}
		}
		maxScope := []types.GrantEntry{treeGet(fmt.Sprintf("/%s/%s/m/*", peerID, base))}
		arm := func(name, target string, declared []types.GrantEntry) (types.ExecuteResponseData, error) {
			slot := base + "/" + name
			exprPath := slot + "/expr"
			qual := fmt.Sprintf("/%s/%s", peerID, target)
			resLit, _ := types.ComputeLiteralData{Value: qual}.ToEntity()
			resH := putCE(ctx, client, slot+"/res-lit", resLit)
			applyResLit, _ := types.ComputeLiteralData{Value: types.ResourceTarget{Targets: []string{qual}}}.ToEntity()
			applyResH := putCE(ctx, client, slot+"/apply-res-lit", applyResLit)
			capLookup, _ := types.ComputeLookupScopeData{Name: "caller_capability"}.ToEntity()
			capH := putCE(ctx, client, slot+"/cap-lookup", capLookup)
			applyEnt, _ := types.ComputeApplyData{
				Path:       "system/tree",
				Operation:  "get",
				Resource:   applyResH,
				Args:       map[string]hash.Hash{"resource": resH},
				Capability: capH,
			}.ToEntity()
			if _, err := client.TreePut(ctx, exprPath, applyEnt); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("put expression: %w", err)
			}
			// G: its own program (A-67 §15.4) and g/*.
			grant := []types.GrantEntry{treeGet(fmt.Sprintf("/%s/%s/*", peerID, slot), fmt.Sprintf("/%s/%s/g/*", peerID, base))}
			if err := registerHandlerMaxScope(ctx, client, peerID, slot, exprPath, grant, declared); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("register: %w", err)
			}
			defer func() { _ = unregisterHandler(ctx, client, peerID, slot) }()
			return executeRaw(ctx, client, peerID, slot, "compute", nil)
		}
		admitted := func(resp types.ExecuteResponseData) error {
			if resp.Status != 200 {
				return fmt.Errorf("status %d, want 200", resp.Status)
			}
			var ent entity.Entity
			if err := ecf.Decode(resp.Result, &ent); err != nil {
				return fmt.Errorf("decode result: %w", err)
			}
			if ent.Type == types.TypeComputeError {
				e, _ := types.ComputeErrorDataFromEntity(ent)
				return fmt.Errorf("compute/error{%s}, want the read admitted", e.Code)
			}
			return nil
		}
		for _, a := range []struct {
			name, target string
			declared     []types.GrantEntry
			admit        bool
			what         string
		}{
			{"max-in-m", inM, maxScope, true, "max_scope M declared, target in M and outside G"},
			{"max-in-g", inG, maxScope, false, "max_scope M declared, target in G and outside M"},
			{"none-in-m", inM, nil, false, "no max_scope (the ceiling is G), target in M"},
			{"none-in-g", inG, nil, true, "no max_scope (the ceiling is G), target in G"},
		} {
			resp, err := arm(a.name, a.target, a.declared)
			if err != nil {
				return FailCheck(a.what + ": " + err.Error())
			}
			if a.admit {
				if err := admitted(resp); err != nil {
					return FailCheck(a.what + ": " + err.Error())
				}
			} else if err := assertInEvalPermissionDenied(resp); err != nil {
				return FailCheck(a.what + ": " + err.Error())
			}
		}
		return PassCheck("an act on the caller's behalf is ceilinged by the serve bound: under max_scope M, M's path is read and G's refused; with none, G's is read and M's refused")
	})

	return r.Results()
}

// registerHandlerMaxScope is registerHandler with a declared max_scope (the
// serve bound, §6.8; it confers nothing and never enters the grant). A nil
// maxScope declares none.
func registerHandlerMaxScope(ctx context.Context, client *PeerClient, peerID, pattern, expressionPath string, scope, maxScope []types.GrantEntry) error {
	_ = unregisterHandler(ctx, client, peerID, pattern)
	req := types.RegisterRequestData{
		Manifest: types.HandlerManifestData{
			Pattern: pattern,
			Name:    pattern,
			Operations: map[string]types.HandlerOperationSpec{
				"compute": {InputType: "primitive/any", OutputType: "primitive/any"},
			},
			ExpressionPath: expressionPath,
			InternalScope:  scope,
			MaxScope:       maxScope,
		},
		RequestedScope: scope,
	}
	reqEnt, err := req.ToEntity()
	if err != nil {
		return fmt.Errorf("build register-request entity: %w", err)
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/handler", peerID), "register", reqEnt,
		&types.ResourceTarget{Targets: []string{"system/handler/" + pattern}})
	if err != nil {
		return fmt.Errorf("dispatch system/handler:register: %w", err)
	}
	st, code, _, err := extractStatusAndCode(env)
	if err != nil {
		return fmt.Errorf("decode register response: %w", err)
	}
	if st != 200 {
		return fmt.Errorf("register returned %d/%q", st, code)
	}
	return nil
}

// registerHandlerNoScope registers an entity-native handler that declares no
// scope at all: no internal_scope, no requested_scope, no max_scope (B-6).
func registerHandlerNoScope(ctx context.Context, client *PeerClient, peerID, pattern, expressionPath string) error {
	_ = unregisterHandler(ctx, client, peerID, pattern)
	req := types.RegisterRequestData{Manifest: types.HandlerManifestData{
		Pattern: pattern,
		Name:    pattern,
		Operations: map[string]types.HandlerOperationSpec{
			"compute": {InputType: "primitive/any", OutputType: "primitive/any"},
		},
		ExpressionPath: expressionPath,
	}}
	reqEnt, err := req.ToEntity()
	if err != nil {
		return fmt.Errorf("build register-request entity: %w", err)
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/handler", peerID), "register", reqEnt,
		&types.ResourceTarget{Targets: []string{"system/handler/" + pattern}})
	if err != nil {
		return fmt.Errorf("dispatch system/handler:register: %w", err)
	}
	st, code, _, err := extractStatusAndCode(env)
	if err != nil {
		return fmt.Errorf("decode register response: %w", err)
	}
	if st != 200 {
		return fmt.Errorf("register returned %d/%q", st, code)
	}
	return nil
}

// registerHandlerEmptyScope registers an entity-native handler with an explicitly
// EMPTY internal scope (grants:[]) — the pure-functional, zero-impure-authority
// form. Unlike registerHandler it does NOT assert the resulting grant is
// non-empty: an empty grant is exactly what CAP-1 permits and
// empty_handler_grant_dispatches verifies. Register's atomic install signs a
// valid grant carrying an empty grants array (ext/handlers §6.2: "empty scope
// permitted — produces a signed zero-authority grant for a pure-functional
// handler").
func registerHandlerEmptyScope(ctx context.Context, client *PeerClient, peerID, pattern, expressionPath string) error {
	_ = unregisterHandler(ctx, client, peerID, pattern)

	manifest := types.HandlerManifestData{
		Pattern: pattern,
		Name:    pattern,
		Operations: map[string]types.HandlerOperationSpec{
			"compute": {InputType: "primitive/any", OutputType: "primitive/any"},
		},
		ExpressionPath: expressionPath,
		InternalScope:  []types.GrantEntry{}, // empty — zero impure authority
	}
	req := types.RegisterRequestData{
		Manifest:       manifest,
		RequestedScope: []types.GrantEntry{},
	}
	reqEnt, err := req.ToEntity()
	if err != nil {
		return fmt.Errorf("build register-request entity: %w", err)
	}
	uri := fmt.Sprintf("entity://%s/system/handler", peerID)
	resource := &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}
	env, _, err := client.SendExecute(ctx, uri, "register", reqEnt, resource)
	if err != nil {
		return fmt.Errorf("dispatch system/handler:register: %w", err)
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return fmt.Errorf("decode register response: %w", err)
	}
	if respData.Status != 200 {
		return fmt.Errorf("register returned status %d", respData.Status)
	}
	return nil
}

// --- Registration helpers ---

// registerHandler installs an entity-native handler at pattern via the spec-
// defined system/handler:register operation (V7 §3.12, §6.2). The handlers
// handler atomically writes the manifest, interface entity, and grant.
//
// Idempotent: silently unregisters any prior handler at the same pattern
// first so the validation suite can be rerun against the same peer.
//
// expressionPath is the bare tree path of the compute expression (without the
// peer-id prefix); the dispatch layer canonicalizes when invoking the eval.
// scope is the grant the handler will receive — it must cover whatever impure
// operations the expression performs (tree reads, sub-dispatches).
func registerHandler(ctx context.Context, client *PeerClient, peerID, pattern, expressionPath string, scope []types.GrantEntry) error {
	// Best-effort unregister: ignore "not registered" so first-run works.
	_ = unregisterHandler(ctx, client, peerID, pattern)

	manifest := types.HandlerManifestData{
		Pattern: pattern,
		Name:    pattern, // human-readable name; pattern is fine for tests
		Operations: map[string]types.HandlerOperationSpec{
			// The contract is open — the expression handles whatever operation
			// arrives via lookup/scope("operation"). Declare a small set of
			// validation-friendly operations here; entity-native handlers
			// don't bind operation logic to declarations.
			"compute": {InputType: "primitive/any", OutputType: "primitive/any"},
			"ping":    {InputType: "primitive/any", OutputType: "primitive/any"},
			"double":  {InputType: "primitive/any", OutputType: "primitive/any"},
			"other":   {InputType: "primitive/any", OutputType: "primitive/any"},
		},
		ExpressionPath: expressionPath,
		InternalScope:  scope,
	}
	req := types.RegisterRequestData{
		Manifest:       manifest,
		RequestedScope: scope,
	}
	reqEnt, err := req.ToEntity()
	if err != nil {
		return fmt.Errorf("build register-request entity: %w", err)
	}

	uri := fmt.Sprintf("entity://%s/system/handler", peerID)
	resource := &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}
	env, _, err := client.SendExecute(ctx, uri, "register", reqEnt, resource)
	if err != nil {
		return fmt.Errorf("dispatch system/handler:register: %w", err)
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return fmt.Errorf("decode register response: %w", err)
	}
	if respData.Status != 200 {
		return fmt.Errorf("register returned status %d", respData.Status)
	}
	// Typed-decode the register result and assert minimum invariants:
	// pattern matches what we asked for, and the granted token is structurally
	// populated (non-zero grantee, at least one grant). Catches cross-impl
	// register-result shape regressions that status-only checks would miss.
	var regResult types.RegisterResultData
	inner, err := decodeResultData(respData, &regResult)
	if err != nil {
		return fmt.Errorf("register result: %w", err)
	}
	if inner.Type != types.TypeHandlerRegisterRes {
		return fmt.Errorf("register result type=%q (expected %q)", inner.Type, types.TypeHandlerRegisterRes)
	}
	if regResult.Pattern != pattern {
		return fmt.Errorf("register result pattern=%q (expected %q)", regResult.Pattern, pattern)
	}
	if regResult.Grant.Grantee.IsZero() {
		return fmt.Errorf("register result grant.grantee is zero")
	}
	if len(regResult.Grant.Grants) == 0 {
		return fmt.Errorf("register result grant has no grant entries")
	}
	return nil
}

// unregisterHandler removes a previously-registered handler. Returns nil on
// 200 or 404 (not registered); error otherwise. Used by registerHandler to
// keep the validation suite idempotent across reruns.
func unregisterHandler(ctx context.Context, client *PeerClient, peerID, pattern string) error {
	// V7 §3.2: pattern is in resource; params is empty primitive/any.
	emptyParams, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return err
	}
	uri := fmt.Sprintf("entity://%s/system/handler", peerID)
	resource := &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}
	env, _, err := client.SendExecute(ctx, uri, "unregister", emptyParams, resource)
	if err != nil {
		return err
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return err
	}
	if respData.Status == 200 || respData.Status == 404 {
		return nil
	}
	return fmt.Errorf("unregister returned status %d", respData.Status)
}

// putHandlerEntityDirect bypasses system/handler:register to write only the
// handler entity — no grant. Used solely by missing_grant_fail_closed to set
// up the runtime state §7.1 protects against. Production callers should use
// register; see V7 §6.2.
func putHandlerEntityDirect(ctx context.Context, client *PeerClient, peerID, pattern, expressionPath string) error {
	handlerEnt, err := types.HandlerData{
		Interface:      "system/handler/" + pattern,
		ExpressionPath: expressionPath,
	}.ToEntity()
	if err != nil {
		return fmt.Errorf("build handler entity: %w", err)
	}
	if _, err := client.TreePut(ctx, pattern, handlerEnt); err != nil {
		return fmt.Errorf("put handler at %s: %w", pattern, err)
	}
	return nil
}

// callEntityNative dispatches an EXECUTE to the entity-native handler and
// extracts the unwrapped result value.
func callEntityNative(ctx context.Context, client *PeerClient, peerID, pattern, op string, params *entity.Entity) (interface{}, error) {
	respEnt, err := callEntityNativeRaw(ctx, client, peerID, pattern, op, params)
	if err != nil {
		return nil, err
	}
	if respEnt.Type == types.TypeComputeError {
		var d types.ComputeErrorData
		_ = ecf.Decode(respEnt.Data, &d)
		return nil, fmt.Errorf("compute error: %s — %s", d.Code, d.Message)
	}
	if respEnt.Type == types.TypeComputeResult {
		var d types.ComputeResultData
		if err := ecf.Decode(respEnt.Data, &d); err != nil {
			return nil, fmt.Errorf("decode compute/result: %w", err)
		}
		return d.Value, nil
	}
	if respEnt.Type == "primitive/any" {
		var v interface{}
		if err := ecf.Decode(respEnt.Data, &v); err != nil {
			return nil, fmt.Errorf("decode primitive/any: %w", err)
		}
		return v, nil
	}
	return respEnt, nil
}

// callEntityNativeRaw returns the response result entity without unwrapping.
// Errors only on transport / protocol failures, not handler-level non-200.
func callEntityNativeRaw(ctx context.Context, client *PeerClient, peerID, pattern, op string, params *entity.Entity) (entity.Entity, error) {
	respData, err := executeRaw(ctx, client, peerID, pattern, op, params)
	if err != nil {
		return entity.Entity{}, err
	}
	if respData.Status != 200 {
		return entity.Entity{}, fmt.Errorf("dispatch status %d", respData.Status)
	}
	var resultEnt entity.Entity
	if err := ecf.Decode(respData.Result, &resultEnt); err != nil {
		return entity.Entity{}, fmt.Errorf("decode result: %w", err)
	}
	return resultEnt, nil
}

// executeRaw sends an EXECUTE to the entity-native handler and returns the
// raw ExecuteResponseData. Used by tests that need to assert specific status
// codes (e.g., 403 for fail-closed checks). When params is nil, sends a
// well-formed empty-map placeholder so the dispatch layer's params-validity
// check does not short-circuit before reaching the entity-native handler.
func executeRaw(ctx context.Context, client *PeerClient, peerID, pattern, op string, params *entity.Entity) (types.ExecuteResponseData, error) {
	uri := fmt.Sprintf("entity://%s/%s", peerID, pattern)
	var paramsEnt entity.Entity
	if params != nil {
		paramsEnt = *params
	} else {
		empty, err := buildAnyParams(map[string]interface{}{})
		if err != nil {
			return types.ExecuteResponseData{}, fmt.Errorf("build empty params: %w", err)
		}
		paramsEnt = empty
	}
	env, _, err := client.SendExecute(ctx, uri, op, paramsEnt, nil)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	return types.ExecuteResponseDataFromEntity(env.Root)
}

// buildAnyParams wraps a key/value map as a primitive/any entity for use as
// EXECUTE params.
func buildAnyParams(m map[string]interface{}) (entity.Entity, error) {
	raw, err := ecf.Encode(m)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity("primitive/any", cbor.RawMessage(raw))
}

// wildcardScope returns a permissive grant scope used for tests where the
// grant should not be the limiting factor.
func wildcardScope(peerID string) []types.GrantEntry {
	return []types.GrantEntry{{
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
	}}
}

// assertInEvalPermissionDenied checks that a dispatched compute response
// surfaces an in-eval permission_denied as the F10 / §3.2 value-form:
// status 200, body compute/error{code: "permission_denied"}. Returns nil
// on conformance or a descriptive error otherwise.
//
// Per EXTENSION-COMPUTE v3.19c §3.2 (merged from arch b2be616): a
// permission_denied that arises from evaluating an impure operation is a
// propagated compute/error value at status 200, the same as any other
// propagated error (§1.5 / F10). 4xx/403 is reserved for authz failures
// before evaluation — the eval/install EXECUTE being unauthorized, or the
// §3.3 install pre-audit rejecting an under-capable subgraph. The
// determinism-safe line: a pre-flight-403-vs-runtime-200 split keyed on
// whether the denied target is statically determinable would make the
// status implementation-dependent.
func assertInEvalPermissionDenied(respData types.ExecuteResponseData) error {
	if respData.Status != 200 {
		return fmt.Errorf("expected 200 + compute/error{permission_denied} (in-eval denial per §3.2 / F10); got status %d", respData.Status)
	}
	var resultEnt entity.Entity
	if err := ecf.Decode(respData.Result, &resultEnt); err != nil {
		return fmt.Errorf("decode result: %w", err)
	}
	if resultEnt.Type != types.TypeComputeError {
		return fmt.Errorf("expected compute/error body at status 200, got type=%s", resultEnt.Type)
	}
	errData, err := types.ComputeErrorDataFromEntity(resultEnt)
	if err != nil {
		return fmt.Errorf("decode compute/error: %w", err)
	}
	if errData.Code != "permission_denied" {
		return fmt.Errorf("expected compute/error{code=permission_denied}, got code=%s", errData.Code)
	}
	return nil
}
