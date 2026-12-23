package validate

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows of PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-
// NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY: DRAFT 1 §6 as its
// Amendment 1 §9.4 restates them (§9 governs where it replaces DRAFT 1).
// CX-11 as corrected, with Am. 1's literal(42) arm; CX-13 and CX-14 compare
// the whole answer, each arm's own input hashes masked; CX-15 and CX-16 are
// tier-neutral and driven at Tier 1's *supplied*; CX-17 and CX-18 are new.
// CX-10 as restated is rowCX10 (compute_341_rows.go), at go's scope shape.
const (
	rowCX11  = "cx11_tree_read_code_applies_no_closure_handed_to_it_ps_body_refused"
	rowCX13  = "cx13_a_tree_read_closure_that_reproduces_the_callers_runs_with_no_authority"
	rowCX14  = "cx14_a_tree_read_closure_captured_in_a_scope_keeps_its_road"
	rowCX15  = "cx15_a_memo_entry_is_not_served_to_a_frame_of_another_kind"
	rowCX16  = "cx16_a_memo_entry_is_not_served_to_another_evaluation"
	rowCX17  = "cx17_a_closure_put_into_a_record_and_taken_out_keeps_its_road"
	rowCX17b = "cx17b_a_closure_in_a_record_keeps_its_road_through_a_captured_scope"
	rowCX18  = "cx18_a_closure_as_an_entity_native_result_is_returned_as_is"

	cxRoadDraft = "PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY"
	cxRoadAm1   = cxRoadDraft + " Am. 1"

	cx11Ref  = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it: DRAFT 1 §6 row CX-11 (corrected) with " + cxRoadAm1 + " §9.4's arm (R-C4), §4.8 *A frame without authority* — let s = literal(42) in let f = lambda() s in apply(fn: lookup/tree(P), args: {g: f}), P holding lambda(g) apply(fn: g) → compute/error not_found, never 42: the refused hash is P's lambda's body, so f is never applied (code read from the tree resolves none of its own sub-expressions). Arm: the same with g = literal(42), not a closure, is still not_found, never type_mismatch: nothing reaches g. Control: P's lambda applied by hash from the caller's frame → 42"
	cx13Ref  = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it: DRAFT 1 §6 row CX-13, R1 (§4.8 rule 3), compared as " + cxRoadAm1 + " §9.4's preamble and §9.3 require (R-C3; core §6.8, an inadmissible hash is answered as a hash not held: the same status, code and body) — let x = literal(7) in let f = lambda() lookup/scope(x) in apply(fn: lookup/tree(P), args: {}); arm A: P holds a compute/closure with f's params and body and env = hash of compute/scope {x: 7}, byte-identical to f; arm B: env {x: 8} → arm A and arm B answer the same value, the WHOLE answer (status, entity type, code, message and every other diagnostic, each arm's own input hashes masked), compute/error scope_unreachable, neither 7. Controls: the peer's captured scope for {x: 7} is that env (it resolves by hash from the caller's frame); with arm A's P read first, the caller's own f still answers 7"
	cx14Ref  = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it: DRAFT 1 §6 row CX-14, R1 (*the road is kept*, as " + cxRoadAm1 + " §9.1 restates it), compared as Am. 1 §9.4's preamble and §9.3 require (R-C3; core §6.8) — let x = literal(7) in let f = lambda() lookup/scope(x) in let c = lookup/tree(P) in let h = lambda() apply(fn: c, args: {}) in apply(fn: h, args: {}); arms A and B as CX-13 → the same whole answer (status, type, code, message and every other diagnostic, each arm's own input hashes masked), compute/error scope_unreachable, neither 7. Control: h = lambda() apply(fn: f), arm A's P → 7"
	cx15Ref  = "EXTENSION-COMPUTE 3.41 §4.6 as " + cxRoadDraft + " amends it (DRAFT 1 R2), DRAFT 1 §6 row CX-15 as " + cxRoadAm1 + " §9.4 restates it, tier-neutral (R-C5) — H is a compute/literal the caller supplies in included and binds at no path; the caller evaluates let a = lookup/hash(H) in lookup/tree(P), lookup/hash(H) evaluated in an empty scope, P holding a byte-identical lookup/hash(H) → compute/error not_found (tree-read code runs in an empty scope, and a frame without authority admits nothing supplied; a memo keyed by expression and scope alone serves it what the authorized frame resolved). Controls: the caller's own lookup/hash(H), H supplied → H's value; the same, H not supplied → not_found (H is admitted by supply alone); P holding literal(1) → 1. The row tests the memo, never the tier: Tier 0 is driven in process"
	cx16Ref  = "EXTENSION-COMPUTE 3.41 §4.6 as " + cxRoadDraft + " amends it (DRAFT 1 R2), DRAFT 1 §6 row CX-16 as " + cxRoadAm1 + " §9.4 restates it, tier-neutral (R-C5) — principal A's eval of lookup/hash(H) supplies H in included and resolves it; then principal B, under another capability, evaluates the byte-identical expression at the same path on the same peer without supplying H, H bound at no path B may read → B: compute/error not_found. Control: B supplying H → H's value. The row tests the memo, never the tier: Tier 0 is driven in process"
	cx17Ref  = "EXTENSION-COMPUTE §4.8 rule 3 as " + cxRoadAm1 + " §9.1 states it (the road belongs to the value in flight wherever N1 places it; SA-PY-164), row CX-17 (§9.4) — let x = literal(7) in let f = lambda() lookup/scope(x) in let r = construct(T, {g: f}) in apply(fn: field(r, \"g\"), args: {}), T a type with one field g → 7. A kernel that strips the road at construct answers scope_unreachable. Control: apply(fn: f, args: {}) in place of the last step → 7"
	cx17bRef = "EXTENSION-COMPUTE §4.8 as " + cxRoadAm1 + " §9.1 states it: *the road is kept* — load_scope of an environment this evaluation captured returns every binding as it was bound, values included, each with its road (R-C2; §9.7 item 2: without it, a closure inside a value loses its road on reload). Go's arm of CX-17, proposed, not in §9.4: let x = literal(7) in let f = lambda() lookup/scope(x) in let r = construct(T, {g: f}) in let h = lambda() apply(fn: field(r, \"g\"), args: {}) in apply(fn: h, args: {}) → 7. A kernel that restores r from h's stored scope answers type_mismatch or scope_unreachable. Control: h = lambda() apply(fn: f, args: {}) → 7"
	cx18Ref  = "EXTENSION-COMPUTE §3.2 E1 (entity result → return as-is) as " + cxRoadAm1 + " §9.1 states it for a closure (A-RD-1 (4)), row CX-18 (§9.4) — an entity-native handler whose recorded expression evaluates to lambda() literal(1) is dispatched → 200 with the compute/closure entity (materialized, §2.3 N1; its body is literal(1)'s hash), never 400 invalid_expression. Control: the same handler shape with literal(1) → 200 with the wrapped primitive 1"
)

// computeRoadAndMemoRows are the road-and-memo draft's wire rows.
func computeRoadAndMemoRows(ctx context.Context, r *CheckRunner, client *PeerClient, peerID, tp string) {
	r.Declare(rowCX11, cx11Ref)
	r.Declare(rowCX13, cx13Ref)
	r.Declare(rowCX14, cx14Ref)
	r.Declare(rowCX15, cx15Ref)
	r.Declare(rowCX16, cx16Ref)
	r.Declare(rowCX17, cx17Ref)
	r.Declare(rowCX17b, cx17bRef)
	r.Declare(rowCX18, cx18Ref)
	base := tp + "/cxroad"
	abs := func(p string) string { return "/" + peerID + "/" + p }

	// put binds e at base/name and returns its hash.
	put := func(name string, e entity.Entity) hash.Hash { return putCE(ctx, client, base+"/"+name, e) }
	// evalAt binds root at base/name and evaluates it under the client's
	// capability.
	evalAt := func(name string, root entity.Entity) (types.ExecuteResponseData, error) {
		path := base + "/" + name
		if _, err := client.TreePut(ctx, path, root); err != nil {
			return types.ExecuteResponseData{}, fmt.Errorf("setup put %s: %w", name, err)
		}
		return computeEvalAtPath(ctx, client, peerID, path)
	}
	lookup := func(name string) hash.Hash {
		e, _ := types.ComputeLookupScopeData{Name: name}.ToEntity()
		return put("look-"+name, e)
	}
	apply0 := func(name string, fn hash.Hash) hash.Hash {
		e, _ := types.ComputeApplyData{Fn: fn, Args: map[string]hash.Hash{}}.ToEntity()
		return put(name, e)
	}
	let := func(name, bound string, value, body hash.Hash) entity.Entity {
		e, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: bound, Value: value}}, Body: body}.ToEntity()
		put(name, e)
		return e
	}

	// The caller's f = lambda() lookup/scope("x"), under let x = literal(7).
	lit7, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
	lit7H := put("lit7", lit7)
	lookXH := lookup("x")
	lamF, _ := types.ComputeLambdaData{Params: []string{}, Body: lookXH}.ToEntity()
	lamFH := put("lam-f", lamF)
	// withF is let x = literal(7) in let f = lambda() x in <body>.
	withF := func(name string, body hash.Hash) entity.Entity {
		inner := let(name+"-f", "f", lamFH, body)
		return let(name+"-x", "x", lit7H, inner.ContentHash)
	}
	// closureAt binds at P a compute/closure with f's params and body over env.
	closureAt := func(name string, env hash.Hash) (string, error) {
		c, err := types.ComputeClosureData{Params: []string{}, Body: lookXH, Env: &env}.ToEntity()
		if err != nil {
			return "", err
		}
		p := base + "/" + name
		_, err = client.TreePut(ctx, p, c)
		return p, err
	}
	treeAt := func(name, p string) hash.Hash {
		e, _ := types.ComputeLookupTreeData{Path: abs(p)}.ToEntity()
		return put(name, e)
	}
	isSeven := func(resp types.ExecuteResponseData) bool {
		v, err := decodeComputeValue(resp)
		f, ok := toValidateFloat(v)
		return resp.Status == 200 && err == nil && ok && f == 7
	}

	// roadArms runs a two-arm row: each arm's answer must be the same value,
	// compared whole (status, type, code and every diagnostic) with that
	// arm's own input hashes masked (Am. 1 §9.4's preamble, §9.3; core §6.8),
	// compute/error scope_unreachable, and neither 7. armFor returns the arm's
	// answer and the hashes only that arm's input carries. Both arms bind P
	// at one path and run one expression, so the closure at P and its
	// environment are the only inputs in which they differ.
	roadArms := func(ref string, armFor func(arm string, env hash.Hash) (types.ExecuteResponseData, []hash.Hash, error)) (CheckOutcome, bool) {
		right, err := capturedScopeHash("x", uint64(7))
		if err != nil {
			return FailCheck("fixture: the scope's hash: " + err.Error()), false
		}
		wrong, err := capturedScopeHash("x", uint64(8))
		if err != nil {
			return FailCheck("fixture: the scope's hash: " + err.Error()), false
		}
		ra, ownA, err := armFor("a", right)
		if err != nil {
			return FailCheck("arm A: " + err.Error()), false
		}
		rb, ownB, err := armFor("b", wrong)
		if err != nil {
			return FailCheck("arm B: " + err.Error()), false
		}
		if isSeven(ra) || isSeven(rb) {
			return FailCheck(fmt.Sprintf("an arm answered 7: a tree-read closure ran with the caller's authority (arm A %d, arm B %d) (%s)", ra.Status, rb.Status, ref)), false
		}
		wa, aerr := computeWholeAnswer(ra, ownA)
		wb, berr := computeWholeAnswer(rb, ownB)
		if aerr != nil || berr != nil {
			return FailCheck(fmt.Sprintf("arm A: %v; arm B: %v; want compute/error scope_unreachable in both (%s)", wholeOr(wa, aerr), wholeOr(wb, berr), ref)), false
		}
		if !wa.equal(wb) {
			return FailCheck(fmt.Sprintf("the arms answered differently: arm A (right guess) %s, arm B (wrong guess) %s; the answer confirms the guess (%s)", wa, wb, ref)), false
		}
		if wa.typ != types.TypeComputeError || wa.code != "scope_unreachable" {
			return FailCheck(fmt.Sprintf("both arms answered %s; want compute/error scope_unreachable (%s)", wa, ref)), false
		}
		return CheckOutcome{}, true
	}
	// closureOwn is the closure an arm binds at P, with its env: the arm's
	// own input hashes.
	closureOwn := func(env hash.Hash) []hash.Hash {
		c, _ := types.ComputeClosureData{Params: []string{}, Body: lookXH, Env: &env}.ToEntity()
		return []hash.Hash{c.ContentHash, env}
	}

	// liveRightGuess: the peer's captured scope for {x: 7} is the env arm A
	// names, so arm A is byte-identical to f there (CX-10's control).
	liveRightGuess := func(name, ref string) (CheckOutcome, bool) {
		right, _ := capturedScopeHash("x", uint64(7))
		byHash, _ := types.ComputeLookupHashData{Hash: right}.ToEntity()
		resp, err := evalAt(name, withF(name, put(name+"-by-hash", byHash)))
		if err != nil {
			return FailCheck("control: " + err.Error()), false
		}
		if ent, derr := decodeComputeEntity(resp); resp.Status != 200 || derr != nil || ent.Type == types.TypeComputeError {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: the scope f captures is not %s at this peer (lookup/hash of it from the caller's frame answered %d %q), so arm A is not byte-identical to f and the row proves nothing (%s)", right, resp.Status, code, ref)), false
		}
		return CheckOutcome{}, true
	}

	r.Run(rowCX11, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		gApply := apply0("cx11-p-body", lookup("g"))
		pLam, _ := types.ComputeLambdaData{Params: []string{"g"}, Body: gApply}.ToEntity()
		p := base + "/cx11-p"
		if _, err := client.TreePut(ctx, p, pLam); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}
		lit42, _ := types.ComputeLiteralData{Value: uint64(42)}.ToEntity()
		lit42H := put("lit42", lit42)
		lookSH := lookup("s")
		f, _ := types.ComputeLambdaData{Params: []string{}, Body: lookSH}.ToEntity()
		fH := put("cx11-f", f)
		fLook := lookup("f")
		run := func(name string, fn hash.Hash, g hash.Hash) (types.ExecuteResponseData, error) {
			app, _ := types.ComputeApplyData{Fn: fn, Args: map[string]hash.Hash{"g": g}}.ToEntity()
			inner := let(name+"-f", "f", fH, put(name+"-apply", app))
			return evalAt(name, let(name+"-s", "s", lit42H, inner.ContentHash))
		}

		resp, err := run("cx11-control", pLam.ContentHash, fLook)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, 42) {
			return FailCheck(fmt.Sprintf("control: P's lambda applied by hash from the caller's frame to g = f gave %d %v (%v); want 42 (%s)", resp.Status, v, verr, cx11Ref))
		}

		tree := treeAt("cx11-tree", p)
		resp, err = run("cx11-main", tree, fLook)
		if err != nil {
			return FailCheck(err.Error())
		}
		if v, verr := decodeComputeValue(resp); verr == nil && numEq(v, 42) {
			return FailCheck("tree-read code applied the closure handed to it and answered 42 (" + cx11Ref + ")")
		}
		if code, cerr := decodeComputeErrorCodeAnyStatus(resp); cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("g = f: got %d, error %q (%v); want compute/error not_found (%s)", resp.Status, code, cerr, cx11Ref))
		}

		// Which hash is refused: with g not a closure, a peer that refused f's
		// body would first have to apply g, and that is type_mismatch.
		resp, err = run("cx11-which", tree, lit42H)
		if err != nil {
			return FailCheck("discriminator: " + err.Error())
		}
		if code, cerr := decodeComputeErrorCodeAnyStatus(resp); cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("g = literal(42): got %d, error %q (%v); want not_found, P's body refused before g is applied — %q means tree-read code reached apply(fn: g) (%s)", resp.Status, code, cerr, "type_mismatch", cx11Ref))
		}
		return PassCheck("tree-read P refuses its own body (not_found) before g is applied: g = f → not_found, g = literal(42) → not_found (not type_mismatch); control by hash → 42")
	})

	r.Run(rowCX13, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		if out, ok := liveRightGuess("cx13-live", cx13Ref); !ok {
			return out
		}
		if out, ok := roadArms(cx13Ref, func(arm string, env hash.Hash) (types.ExecuteResponseData, []hash.Hash, error) {
			p, err := closureAt("cx13-p", env)
			if err != nil {
				return types.ExecuteResponseData{}, nil, err
			}
			resp, err := evalAt("cx13-arm", withF("cx13-arm", apply0("cx13-apply", treeAt("cx13-tree", p))))
			return resp, closureOwn(env), err
		}); !ok {
			return out
		}
		// Control: arm A's closure arrives, then the caller applies its own f.
		p, err := closureAt("cx13-p-ctl", mustScopeHash(7))
		if err != nil {
			return FailCheck("setup control: " + err.Error())
		}
		body := let("cx13-ctl-c", "c", treeAt("cx13-tree-ctl", p), apply0("cx13-apply-f", lookup("f")))
		resp, err := evalAt("cx13-ctl", withF("cx13-ctl", body.ContentHash))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: after a byte-identical value arrived, the caller's own f answered %d %q; want 7 (a taint by hash) (%s)", resp.Status, code, cx13Ref))
		}
		return PassCheck("right and wrong guess give the same whole answer (status, type, code, message; own input hashes masked), compute/error scope_unreachable; the caller's own f still answers 7")
	})

	r.Run(rowCX14, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		if out, ok := liveRightGuess("cx14-live", cx14Ref); !ok {
			return out
		}
		viaH := func(name string, p string, applied string) (types.ExecuteResponseData, error) {
			h, _ := types.ComputeLambdaData{Params: []string{}, Body: apply0(name+"-apply-in", lookup(applied))}.ToEntity()
			letH := let(name+"-h", "h", put(name+"-lam-h", h), apply0(name+"-apply-h", lookup("h")))
			letC := let(name+"-c", "c", treeAt(name+"-tree", p), letH.ContentHash)
			return evalAt(name, withF(name, letC.ContentHash))
		}
		if out, ok := roadArms(cx14Ref, func(arm string, env hash.Hash) (types.ExecuteResponseData, []hash.Hash, error) {
			p, err := closureAt("cx14-p", env)
			if err != nil {
				return types.ExecuteResponseData{}, nil, err
			}
			resp, err := viaH("cx14-arm", p, "c")
			return resp, closureOwn(env), err
		}); !ok {
			return out
		}
		p, err := closureAt("cx14-p-ctl", mustScopeHash(7))
		if err != nil {
			return FailCheck("setup control: " + err.Error())
		}
		resp, err := viaH("cx14-ctl", p, "f")
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: h = lambda() apply(fn: f) answered %d %q; want 7 (%s)", resp.Status, code, cx14Ref))
		}
		return PassCheck("through h's captured scope, right and wrong guess give the same whole answer, compute/error scope_unreachable; control h over f → 7")
	})

	// H for CX-15 and CX-16 (tier-neutral, Am. 1 §9.4, R-C5): a
	// compute/literal the caller supplies in included and binds at no path,
	// so Tier 1 admits it by supply alone, in a frame with authority only
	// (§4.8). A validator holds no content_store_access to present. Its value
	// is used by no other row: a byte-identical literal bound at a readable
	// path would admit H by readability, and the row would fail for a reason
	// that is not a memo.
	memoH := "cx15-cx16 memo H, supplied, bound nowhere (road-and-memo Am. 1 §9.4)"
	secret, _ := types.ComputeLiteralData{Value: memoH}.ToEntity()
	supplyH := map[hash.Hash]entity.Entity{secret.ContentHash: secret}
	byHashSecret, _ := types.ComputeLookupHashData{Hash: secret.ContentHash}.ToEntity()
	isH := func(resp types.ExecuteResponseData) bool {
		v, err := decodeComputeValue(resp)
		s, ok := v.(string)
		return resp.Status == 200 && err == nil && ok && s == memoH
	}
	notFound := func(resp types.ExecuteResponseData) (string, bool) {
		code, err := decodeComputeErrorCodeAnyStatus(resp)
		if err != nil {
			return err.Error(), false
		}
		return fmt.Sprintf("%d compute/error %q", resp.Status, code), code == "not_found"
	}
	// evalSupplying binds root at base/name and evaluates it, supplying H
	// in included when supply is set.
	evalSupplying := func(name string, root entity.Entity, supply bool) (types.ExecuteResponseData, error) {
		path := base + "/" + name
		if _, err := client.TreePut(ctx, path, root); err != nil {
			return types.ExecuteResponseData{}, fmt.Errorf("setup put %s: %w", name, err)
		}
		var extras map[hash.Hash]entity.Entity
		if supply {
			extras = supplyH
		}
		return computeEvalAtPathIncluding(ctx, client, peerID, path, extras)
	}

	r.Run(rowCX15, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		aH := put("cx15-a", byHashSecret)
		withA := func(name string, body hash.Hash, supply bool) (types.ExecuteResponseData, error) {
			return evalSupplying(name, let(name+"-let", "a", aH, body), supply)
		}
		resp, err := withA("cx15-ctl-own", lookup("a"), true)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isH(resp) {
			got, _ := notFound(resp)
			return FailCheck(fmt.Sprintf("control: the caller's own lookup/hash(H), H supplied, gave %s; want H's value (%s)", got, cx15Ref))
		}
		resp, err = withA("cx15-ctl-unsupplied", lookup("a"), false)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if got, ok := notFound(resp); !ok {
			return FailCheck(fmt.Sprintf("control: the caller's own lookup/hash(H), H not supplied, gave %s; want not_found: H is admitted by something other than supply, so the row proves nothing (%s)", got, cx15Ref))
		}
		one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		p1 := base + "/cx15-p-one"
		if _, err := client.TreePut(ctx, p1, one); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}
		resp, err = withA("cx15-ctl-one", treeAt("cx15-tree-one", p1), true)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, 1) {
			return FailCheck(fmt.Sprintf("control: P holding literal(1) gave %d %v (%v); want 1 (%s)", resp.Status, v, verr, cx15Ref))
		}
		p := base + "/cx15-p"
		if _, err := client.TreePut(ctx, p, byHashSecret); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}
		resp, err = withA("cx15-main", treeAt("cx15-tree", p), true)
		if err != nil {
			return FailCheck(err.Error())
		}
		if isH(resp) {
			return FailCheck("tree-read code was served H, which the caller's frame resolved (" + cx15Ref + ")")
		}
		if got, ok := notFound(resp); !ok {
			return FailCheck(fmt.Sprintf("got %s; want compute/error not_found (%s)", got, cx15Ref))
		}
		return PassCheck("H supplied: a byte-identical lookup/hash(H) read from the tree → not_found after the caller's frame resolved it; controls: own → H, unsupplied → not_found, literal(1) → 1")
	})

	r.Run(rowCX16, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		x := base + "/cx16-x"
		resp, err := evalSupplying("cx16-x", byHashSecret, true)
		if err != nil {
			return FailCheck("A: " + err.Error())
		}
		if !isH(resp) {
			got, _ := notFound(resp)
			return FailCheck(fmt.Sprintf("A, supplying H, gave %s; want H's value (%s)", got, cx16Ref))
		}
		root, err := requestLeastRoot(ctx, client, []types.GrantEntry{
			grantOf("system/compute", []string{"eval"}, []string{"*"}, nil),
			grantOf("system/tree", []string{"get"}, []string{"*"}, nil),
		})
		if err != nil {
			return FailCheck("B: mint: " + err.Error())
		}
		asB := func(supply bool) (types.ExecuteResponseData, error) {
			raw, _ := ecf.Encode(map[string]interface{}{})
			params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
			var extras map[hash.Hash]entity.Entity
			if supply {
				extras = supplyH
			}
			return sendUnderIncluding(ctx, client, root, "system/compute/"+x, "eval", params,
				&types.ResourceTarget{Targets: []string{abs(x)}}, extras)
		}
		resp, err = asB(false)
		if err != nil {
			return FailCheck("B: " + err.Error())
		}
		if isH(resp) {
			return FailCheck("B, which did not supply H and reads it at no path, was served the H A resolved (" + cx16Ref + ")")
		}
		if got, ok := notFound(resp); !ok {
			return FailCheck(fmt.Sprintf("B: got %s; want compute/error not_found (%s)", got, cx16Ref))
		}
		resp, err = asB(true)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isH(resp) {
			got, _ := notFound(resp)
			return FailCheck(fmt.Sprintf("control: B supplying H gave %s; want H's value (%s)", got, cx16Ref))
		}
		return PassCheck("after A resolved lookup/hash(H) it supplied, B (another capability, H not supplied, bound nowhere) → not_found; B supplying H → H")
	})

	// CX-17: a closure through a record. letR is let x = 7 in let f =
	// lambda() x in let r = construct(T, {g: f}) in <body>.
	recT := "app/validate-cx17-holder"
	con, _ := types.ComputeConstructData{EntityType: recT, Fields: map[string]hash.Hash{"g": lookup("f")}}.ToEntity()
	conH := put("cx17-construct", con)
	fieldG, _ := types.ComputeFieldData{Name: "g", Entity: lookup("r")}.ToEntity()
	applyFieldG := apply0("cx17-apply-field", put("cx17-field", fieldG))
	withR := func(name string, body hash.Hash) entity.Entity {
		return withF(name, let(name+"-r", "r", conH, body).ContentHash)
	}

	r.Run(rowCX17, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		resp, err := evalAt("cx17-ctl", withR("cx17-ctl", apply0("cx17-apply-f", lookup("f"))))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: apply(fn: f) beside the record answered %d %q; want 7 (%s)", resp.Status, code, cx17Ref))
		}
		resp, err = evalAt("cx17-main", withR("cx17-main", applyFieldG))
		if err != nil {
			return FailCheck(err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("apply(fn: field(r, \"g\")) answered %d %q; want 7: the closure lost its road in the record (%s)", resp.Status, code, cx17Ref))
		}
		return PassCheck("a closure put into a record by construct and taken out by field keeps its road → 7; control apply(fn: f) → 7")
	})

	r.Run(rowCX17b, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		viaH := func(name string, body hash.Hash) (types.ExecuteResponseData, error) {
			h, _ := types.ComputeLambdaData{Params: []string{}, Body: body}.ToEntity()
			letH := let(name+"-h", "h", put(name+"-lam-h", h), apply0(name+"-apply-h", lookup("h")))
			return evalAt(name, withR(name, letH.ContentHash))
		}
		resp, err := viaH("cx17b-ctl", apply0("cx17b-apply-f", lookup("f")))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: h = lambda() apply(fn: f) answered %d %q; want 7 (%s)", resp.Status, code, cx17bRef))
		}
		resp, err = viaH("cx17b-main", applyFieldG)
		if err != nil {
			return FailCheck(err.Error())
		}
		if !isSeven(resp) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("h = lambda() apply(fn: field(r, \"g\")) answered %d %q; want 7: r was not restored as bound from h's environment (%s)", resp.Status, code, cx17bRef))
		}
		return PassCheck("a record captured in h's scope comes back as bound: the closure in it keeps its road → 7; control h over f → 7")
	})

	r.Run(rowCX18, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		lam1, _ := types.ComputeLambdaData{Params: []string{}, Body: one.ContentHash}.ToEntity()
		// dispatch registers a pure entity-native handler (empty scope)
		// whose expression path holds expr, and dispatches to it.
		dispatch := func(name string, expr entity.Entity, more ...entity.Entity) (types.ExecuteResponseData, error) {
			pattern := "app/validate/compute-cx18/" + name
			exprPath := pattern + "/expr"
			for i, e := range more {
				putCE(ctx, client, fmt.Sprintf("%s/sub-%d", pattern, i), e)
			}
			if _, err := client.TreePut(ctx, exprPath, expr); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("put expression: %w", err)
			}
			if err := registerHandlerEmptyScope(ctx, client, peerID, pattern, exprPath); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("register an entity-native handler: %w", err)
			}
			return executeRaw(ctx, client, peerID, pattern, "compute", nil)
		}
		resp, err := dispatch("ctl", one)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if v, verr := decodeEntityNativeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, 1) {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: the handler over literal(1) answered %d %v %q (%v); want 200 with 1 (%s)", resp.Status, v, code, verr, cx18Ref))
		}
		resp, err = dispatch("main", lam1, one)
		if err != nil {
			return FailCheck(err.Error())
		}
		if resp.Status != 200 {
			return FailCheck(fmt.Sprintf("the handler over lambda() literal(1) answered %d %s; want 200 with the compute/closure entity, never 400 invalid_expression (%s)", resp.Status, errorCodeOf(resp), cx18Ref))
		}
		ent, derr := decodeComputeEntity(resp)
		if derr != nil || ent.Type != types.TypeComputeClosure {
			return FailCheck(fmt.Sprintf("the handler over lambda() literal(1) answered 200 %s (%v); want the compute/closure entity (%s)", ent.Type, derr, cx18Ref))
		}
		var cd types.ComputeClosureData
		if cerr := ecf.Decode(ent.Data, &cd); cerr != nil {
			return FailCheck(fmt.Sprintf("the closure returned does not decode: %v (%s)", cerr, cx18Ref))
		}
		if cd.Body != one.ContentHash || len(cd.Params) != 0 {
			return FailCheck(fmt.Sprintf("the closure returned does not close over literal(1): %+v (%s)", cd, cx18Ref))
		}
		return PassCheck("an entity-native handler whose expression evaluates to lambda() literal(1) → 200 with the compute/closure entity; control literal(1) → 200 with 1")
	})

	computeCX19Row(ctx, r, client, peerID, tp)
}

// wholeAnswer is a compute answer compared whole (Am. 1 §9.4's preamble,
// §9.3; core §6.8: the same status, code and body): the status, the result
// entity's type, and every member of its data, each rendered with the
// arm's own input hashes masked wherever they appear, in any of the forms a
// kernel may print one.
type wholeAnswer struct {
	status uint
	typ    string
	code   string // the code as sent, unmasked
	fields map[string]string
}

const maskedHash = "<input-hash>"

func (a wholeAnswer) String() string {
	keys := make([]string, 0, len(a.fields))
	for k := range a.fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, a.fields[k]))
	}
	return fmt.Sprintf("%d %s {%s}", a.status, a.typ, strings.Join(parts, ", "))
}

func (a wholeAnswer) equal(b wholeAnswer) bool {
	if a.status != b.status || a.typ != b.typ || len(a.fields) != len(b.fields) {
		return false
	}
	for k, v := range a.fields {
		if w, ok := b.fields[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func wholeOr(a wholeAnswer, err error) string {
	if err != nil {
		return err.Error()
	}
	return a.String()
}

// computeWholeAnswer decodes resp's result entity and renders it for a
// whole-answer comparison, masking own (the arm's own input hashes).
func computeWholeAnswer(resp types.ExecuteResponseData, own []hash.Hash) (wholeAnswer, error) {
	ent, err := decodeComputeEntity(resp)
	if err != nil {
		return wholeAnswer{status: resp.Status}, err
	}
	a := wholeAnswer{status: resp.Status, typ: ent.Type, fields: map[string]string{}}
	var data map[string]interface{}
	if err := ecf.Decode(ent.Data, &data); err != nil {
		a.fields[""] = maskHashes(fmt.Sprintf("%x", []byte(ent.Data)), own)
		return a, nil
	}
	for k, v := range data {
		a.fields[k] = renderMasked(v, own)
	}
	a.code, _ = data["code"].(string)
	return a, nil
}

// renderMasked renders one data member, with own's hashes masked: a string
// by substitution, a byte string equal to one of them whole.
func renderMasked(v interface{}, own []hash.Hash) string {
	switch t := v.(type) {
	case string:
		return strconv.Quote(maskHashes(t, own))
	case []byte:
		for _, h := range own {
			if bytes.Equal(t, h.Bytes()) {
				return maskedHash
			}
		}
		return maskHashes(fmt.Sprintf("h'%x'", t), own)
	default:
		return maskHashes(fmt.Sprintf("%v", t), own)
	}
}

// maskHashes replaces each of own's hashes in s, in the forms a kernel may
// print one: its prefixed string, the hex of its 33 bytes (format byte
// included), and the hex of its digest alone. Longest first.
func maskHashes(s string, own []hash.Hash) string {
	for _, h := range own {
		b := h.Bytes()
		for _, form := range []string{h.String(), hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), hex.EncodeToString(b[1:]), strings.ToUpper(hex.EncodeToString(b[1:]))} {
			if form != "" {
				s = strings.ReplaceAll(s, form, maskedHash)
			}
		}
	}
	return s
}

func mustScopeHash(v uint64) hash.Hash {
	h, _ := capturedScopeHash("x", v)
	return h
}

// computeEvalAtPathIncluding is computeEvalAtPath with extras carried in the
// EXECUTE's included: what the caller supplies (COMPUTE §4.2 Tier 1).
func computeEvalAtPathIncluding(ctx context.Context, client *PeerClient, peerID, exprPath string, extras map[hash.Hash]entity.Entity) (types.ExecuteResponseData, error) {
	if len(extras) == 0 {
		return computeEvalAtPath(ctx, client, peerID, exprPath)
	}
	uri := fmt.Sprintf("entity://%s/system/compute/%s", peerID, exprPath)
	raw, _ := ecf.Encode(map[string]interface{}{})
	params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	resource := &types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s", peerID, exprPath)}}
	env, _, err := client.SendExecuteWithIncluded(ctx, uri, "eval", params, resource, extras)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	return types.ExecuteResponseDataFromEntity(env.Root)
}

// sendUnderIncluding is sendUnder with extras carried in included.
func sendUnderIncluding(ctx context.Context, client *PeerClient, root requestedRoot, handler, operation string, params entity.Entity, resource *types.ResourceTarget, extras map[hash.Hash]entity.Entity) (types.ExecuteResponseData, error) {
	all := map[hash.Hash]entity.Entity{}
	for h, e := range client.AuthenticateIncluded() {
		all[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	for h, e := range extras {
		all[h] = e
	}
	env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/%s", client.RemotePeerID(), handler), operation, params, resource, root.cap, root.sig, all)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	return types.ExecuteResponseDataFromEntity(env.Root)
}

// decodeEntityNativeValue is an entity-native answer's value: a primitive
// wrapped at the dispatch boundary (§3.2 E3), or a compute/result's value.
func decodeEntityNativeValue(resp types.ExecuteResponseData) (interface{}, error) {
	ent, err := decodeComputeEntity(resp)
	if err != nil {
		return nil, err
	}
	if ent.Type == types.TypeComputeResult {
		return decodeComputeValue(resp)
	}
	var v interface{}
	if err := ecf.Decode(ent.Data, &v); err != nil {
		return nil, fmt.Errorf("decode %s: %w", ent.Type, err)
	}
	return v, nil
}
