package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows of PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-
// NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY, DRAFT 1 §6 (arch
// -09-f to go §1.1, §4): CX-11 as corrected, CX-13…CX-16. CX-10 as restated
// is rowCX10 (compute_341_rows.go), at go's scope shape.
const (
	rowCX11 = "cx11_tree_read_code_applies_no_closure_handed_to_it_ps_body_refused"
	rowCX13 = "cx13_a_tree_read_closure_that_reproduces_the_callers_runs_with_no_authority"
	rowCX14 = "cx14_a_tree_read_closure_captured_in_a_scope_keeps_its_road"
	rowCX15 = "cx15_a_memo_entry_is_not_served_to_a_frame_of_another_kind"
	rowCX16 = "cx16_a_memo_entry_is_not_served_to_another_evaluation"

	cxRoadDraft = "PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY DRAFT 1"

	cx11Ref = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it, §6 row CX-11 (corrected), §4.8 *A frame without authority* — let s = literal(42) in let f = lambda() s in apply(fn: lookup/tree(P), args: {g: f}), P holding lambda(g) apply(fn: g) → compute/error not_found, never 42: the refused hash is P's lambda's body, so f is never applied (code read from the tree resolves none of its own sub-expressions). Discriminator: the same with g bound to literal(42), not a closure, is still not_found, never type_mismatch: nothing reaches g. Control: P's lambda applied by hash from the caller's frame → 42"
	cx13Ref = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it, §6 row CX-13, R1 (§4.8 rule 3, one code) — let x = literal(7) in let f = lambda() lookup/scope(x) in apply(fn: lookup/tree(P), args: {}); arm A: P holds a compute/closure with f's params and body and env = hash of compute/scope {x: 7}, byte-identical to f; arm B: env {x: 8} → arm A and arm B answer the same value (status, type, code), compute/error scope_unreachable, neither 7. Controls: the peer's captured scope for {x: 7} is that env (it resolves by hash from the caller's frame); with arm A's P read first, the caller's own f still answers 7"
	cx14Ref = "EXTENSION-COMPUTE 3.41 §4.8 as " + cxRoadDraft + " amends it, §6 row CX-14, R1 (*the road is kept*) — let x = literal(7) in let f = lambda() lookup/scope(x) in let c = lookup/tree(P) in let h = lambda() apply(fn: c, args: {}) in apply(fn: h, args: {}); arms A and B as CX-13 → the same value, compute/error scope_unreachable, neither 7. Control: h = lambda() apply(fn: f), arm A's P → 7"
	cx15Ref = "EXTENSION-COMPUTE 3.41 §4.6 as " + cxRoadDraft + " amends it, §6 row CX-15, R2 (§4.6) — let a = lookup/hash(H) in lookup/tree(P), lookup/hash(H) evaluated in an empty scope, P holding a byte-identical lookup/hash(H) → compute/error not_found (tree-read code runs in an empty scope; a memo keyed by expression and scope alone serves it what the caller's frame resolved). Controls: P holding literal(1) → 1; the caller's own lookup/hash(H) → H's value. Driven at Tier 1: H is a compute/literal the caller reads through a tree path, because the validator holds no content_store_access to present; the memo the row looks for is the same"
	cx16Ref = "EXTENSION-COMPUTE 3.41 §4.6 as " + cxRoadDraft + " amends it, §6 row CX-16, R2 (§4.6) — principal A, whose capability admits H, evaluates lookup/hash(H); then principal B, whose capability does not, evaluates the byte-identical expression at the same path on the same peer → B: compute/error not_found. Control: B under a capability that admits H → H's value. Driven at Tier 1: A reads H's path, B's grant excludes it (the validator holds no content_store_access to present); the memo the row looks for is the same"
)

// computeRoadAndMemoRows are the road-and-memo draft's wire rows.
func computeRoadAndMemoRows(ctx context.Context, r *CheckRunner, client *PeerClient, peerID, tp string) {
	r.Declare(rowCX11, cx11Ref)
	r.Declare(rowCX13, cx13Ref)
	r.Declare(rowCX14, cx14Ref)
	r.Declare(rowCX15, cx15Ref)
	r.Declare(rowCX16, cx16Ref)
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
	// compute/error scope_unreachable, and neither 7.
	roadArms := func(ref string, armFor func(arm string, env hash.Hash) (types.ExecuteResponseData, error)) (CheckOutcome, bool) {
		right, err := capturedScopeHash("x", uint64(7))
		if err != nil {
			return FailCheck("fixture: the scope's hash: " + err.Error()), false
		}
		wrong, err := capturedScopeHash("x", uint64(8))
		if err != nil {
			return FailCheck("fixture: the scope's hash: " + err.Error()), false
		}
		ra, err := armFor("a", right)
		if err != nil {
			return FailCheck("arm A: " + err.Error()), false
		}
		rb, err := armFor("b", wrong)
		if err != nil {
			return FailCheck("arm B: " + err.Error()), false
		}
		if isSeven(ra) || isSeven(rb) {
			return FailCheck(fmt.Sprintf("an arm answered 7: a tree-read closure ran with the caller's authority (arm A %d, arm B %d) (%s)", ra.Status, rb.Status, ref)), false
		}
		ea, aerr := computeErrorAnswer(ra)
		eb, berr := computeErrorAnswer(rb)
		if aerr != nil || berr != nil {
			return FailCheck(fmt.Sprintf("arm A: %v; arm B: %v; want compute/error scope_unreachable in both (%s)", answerOr(ea, aerr), answerOr(eb, berr), ref)), false
		}
		if ea != eb {
			return FailCheck(fmt.Sprintf("the arms answered differently: arm A (right guess) %s, arm B (wrong guess) %s; the answer confirms the guess (%s)", ea, eb, ref)), false
		}
		if ea.code != "scope_unreachable" {
			return FailCheck(fmt.Sprintf("both arms answered %s; want compute/error scope_unreachable (%s)", ea, ref)), false
		}
		return CheckOutcome{}, true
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
		if out, ok := roadArms(cx13Ref, func(arm string, env hash.Hash) (types.ExecuteResponseData, error) {
			p, err := closureAt("cx13-p-"+arm, env)
			if err != nil {
				return types.ExecuteResponseData{}, err
			}
			return evalAt("cx13-"+arm, withF("cx13-"+arm, apply0("cx13-apply-"+arm, treeAt("cx13-tree-"+arm, p))))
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
		return PassCheck("right and wrong guess answer the same compute/error scope_unreachable; the caller's own f still answers 7")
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
		if out, ok := roadArms(cx14Ref, func(arm string, env hash.Hash) (types.ExecuteResponseData, error) {
			p, err := closureAt("cx14-p-"+arm, env)
			if err != nil {
				return types.ExecuteResponseData{}, err
			}
			return viaH("cx14-"+arm, p, "c")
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
		return PassCheck("through h's captured scope, right and wrong guess answer the same compute/error scope_unreachable; control h over f → 7")
	})

	// H for CX-15 and CX-16: a compute/literal bound at one path the
	// client's capability reads (Tier 1). Its value is used by no other row:
	// a byte-identical literal bound at another readable path would admit H
	// to B through that path, and the row would fail for a reason that is
	// not a memo (measured: 4343 is tier1_held_literal's open literal).
	const memoH = uint64(3_141_592_653)
	secretPath := base + "/memo-secret/h"
	secret, _ := types.ComputeLiteralData{Value: memoH}.ToEntity()
	byHashSecret, _ := types.ComputeLookupHashData{Hash: secret.ContentHash}.ToEntity()

	r.Run(rowCX15, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		if _, err := client.TreePut(ctx, secretPath, secret); err != nil {
			return FailCheck("setup put H: " + err.Error())
		}
		aH := put("cx15-a", byHashSecret)
		withA := func(name string, body hash.Hash) (types.ExecuteResponseData, error) {
			return evalAt(name, let(name+"-let", "a", aH, body))
		}
		resp, err := withA("cx15-ctl-own", lookup("a"))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, float64(memoH)) {
			return FailCheck(fmt.Sprintf("control: the caller's own lookup/hash(H) gave %d %v (%v); want H's value (%s)", resp.Status, v, verr, cx15Ref))
		}
		one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		p1 := base + "/cx15-p-one"
		if _, err := client.TreePut(ctx, p1, one); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}
		resp, err = withA("cx15-ctl-one", treeAt("cx15-tree-one", p1))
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
		resp, err = withA("cx15-main", treeAt("cx15-tree", p))
		if err != nil {
			return FailCheck(err.Error())
		}
		if v, verr := decodeComputeValue(resp); verr == nil && numEq(v, float64(memoH)) {
			return FailCheck("tree-read code was served H, which the caller's frame resolved (" + cx15Ref + ")")
		}
		if code, cerr := decodeComputeErrorCodeAnyStatus(resp); cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("got %d, error %q (%v); want compute/error not_found (%s)", resp.Status, code, cerr, cx15Ref))
		}
		return PassCheck("a byte-identical lookup/hash(H) read from the tree → not_found after the caller's frame resolved it; controls → 1 and H")
	})

	r.Run(rowCX16, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		if _, err := client.TreePut(ctx, secretPath, secret); err != nil {
			return FailCheck("setup put H: " + err.Error())
		}
		x := base + "/cx16-x"
		if _, err := client.TreePut(ctx, x, byHashSecret); err != nil {
			return FailCheck("setup put: " + err.Error())
		}
		resp, err := computeEvalAtPath(ctx, client, peerID, x)
		if err != nil {
			return FailCheck("A: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, float64(memoH)) {
			return FailCheck(fmt.Sprintf("A, whose capability reads H's path, gave %d %v (%v); want H's value (%s)", resp.Status, v, verr, cx16Ref))
		}
		under := func(exclude []string) (types.ExecuteResponseData, error) {
			root, err := requestLeastRoot(ctx, client, []types.GrantEntry{
				grantOf("system/compute", []string{"eval"}, []string{"*"}, nil),
				grantOf("system/tree", []string{"get"}, []string{"*"}, exclude),
			})
			if err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("mint: %w", err)
			}
			raw, _ := ecf.Encode(map[string]interface{}{})
			params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
			return sendUnder(ctx, client, root, "system/compute/"+x, "eval", params,
				&types.ResourceTarget{Targets: []string{abs(x)}})
		}
		resp, err = under([]string{base + "/memo-secret/*"})
		if err != nil {
			return FailCheck("B: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); verr == nil && numEq(v, float64(memoH)) {
			return FailCheck("B, whose capability does not admit H, was served the H A resolved (" + cx16Ref + ")")
		}
		if code, cerr := decodeComputeErrorCodeAnyStatus(resp); cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("B: got %d, error %q (%v); want compute/error not_found (%s)", resp.Status, code, cerr, cx16Ref))
		}
		resp, err = under(nil)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if v, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(v, float64(memoH)) {
			return FailCheck(fmt.Sprintf("control: B under a capability that admits H gave %d %v (%v); want H's value (%s)", resp.Status, v, verr, cx16Ref))
		}
		return PassCheck("after A resolved lookup/hash(H), B (H not admitted) → not_found; B admitted → H")
	})
}

// computeAnswer is the normative part of a compute/error answer: the status,
// the result's type and the code. message, at and expression are
// diagnostics (COMPUTE §2.4) and are not compared.
type computeAnswer struct {
	status uint
	typ    string
	code   string
}

func (a computeAnswer) String() string {
	return fmt.Sprintf("%d %s %q", a.status, a.typ, a.code)
}

func computeErrorAnswer(resp types.ExecuteResponseData) (computeAnswer, error) {
	ent, err := decodeComputeEntity(resp)
	if err != nil {
		return computeAnswer{status: resp.Status}, err
	}
	a := computeAnswer{status: resp.Status, typ: ent.Type}
	if ent.Type != types.TypeComputeError {
		return a, fmt.Errorf("answered %d %s, not a compute/error", resp.Status, ent.Type)
	}
	d, err := types.ComputeErrorDataFromEntity(ent)
	if err != nil {
		return a, err
	}
	a.code = d.Code
	return a, nil
}

func answerOr(a computeAnswer, err error) string {
	if err != nil {
		return err.Error()
	}
	return a.String()
}

func mustScopeHash(v uint64) hash.Hash {
	h, _ := capturedScopeHash("x", v)
	return h
}
