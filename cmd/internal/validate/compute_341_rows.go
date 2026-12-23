package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/compute"
)

const (
	rowCX10 = "cx10_code_without_authority_does_not_resolve_a_scope_authority_captured"
	rowCX12 = "cx12_capturing_a_closure_authorizes_nothing"

	cx10Ref = "EXTENSION-COMPUTE 3.41 §4.2 created_by_evaluation, §4.8; " + cxRoadDraft + " DRAFT 1 §6 row CX-10 (restated; the construct control is retired; Am. 1 leaves it standing) — let x = literal(7) in let f = lambda() lookup/scope(x) in lookup/tree(P), P holding lookup/hash(H), H the hash of the scope f captured → compute/error not_found (in a frame without authority, Tier 1 admits only what such a frame put; H is computable from a guess at x). Control: the same let with lookup/hash(H) in place of lookup/tree(P) resolves H (the frame with authority created it)"
	cx12Ref = "EXTENSION-COMPUTE 3.41 §4.8 rule 3 — row CX-12: let c = lookup/tree(P) in let h = lambda() apply(c) in apply(h), P holding a lambda whose body reads S → compute/error not_found, S's value nowhere (capturing a closure in a scope authorizes nothing). Control: the same lambda applied by hash → S's value (CX-8's control)"
)

// computeCreatedByFrameRows are COMPUTE 3.41's wire rows (arch -09-d §2).
// CX-10 is the road-and-memo draft's restated row (DRAFT 1 §6, which its
// Am. 1 leaves standing). CX-11 as corrected and with Am. 1 §9.4's arm, and
// CX-13…CX-18, are in compute_road_memo_rows.go.
func computeCreatedByFrameRows(ctx context.Context, r *CheckRunner, client *PeerClient, peerID, tp string) {
	r.Declare(rowCX10, cx10Ref)
	r.Declare(rowCX12, cx12Ref)
	base := tp + "/cx341"

	r.Run(rowCX10, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		h, err := capturedScopeHash("x", uint64(7))
		if err != nil {
			return FailCheck("fixture: the scope's hash: " + err.Error())
		}
		lit7, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
		lookX, _ := types.ComputeLookupScopeData{Name: "x"}.ToEntity()
		lam, _ := types.ComputeLambdaData{Params: []string{}, Body: lookX.ContentHash}.ToEntity()
		litH := putCE(ctx, client, base+"/cx10/lit7", lit7)
		putCE(ctx, client, base+"/cx10/look-x", lookX)
		lamH := putCE(ctx, client, base+"/cx10/lam", lam)
		p := base + "/cx10/p"
		byHash, _ := types.ComputeLookupHashData{Hash: h}.ToEntity()
		if _, err := client.TreePut(ctx, p, byHash); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}
		tree, _ := types.ComputeLookupTreeData{Path: "/" + peerID + "/" + p}.ToEntity()
		entry := func(name string, body entity.Entity) (string, error) {
			bodyH := putCE(ctx, client, base+"/cx10/"+name+"-body", body)
			inner, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: lamH}}, Body: bodyH}.ToEntity()
			innerH := putCE(ctx, client, base+"/cx10/"+name+"-inner", inner)
			outer, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: litH}}, Body: innerH}.ToEntity()
			path := base + "/cx10/" + name
			_, err := client.TreePut(ctx, path, outer)
			return path, err
		}

		ctrl, err := entry("control", byHash)
		if err != nil {
			return FailCheck("setup put control: " + err.Error())
		}
		resp, err := computeEvalAtPath(ctx, client, peerID, ctrl)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if ent, derr := decodeComputeEntity(resp); resp.Status != 200 || derr != nil || ent.Type == types.TypeComputeError {
			code, _ := decodeComputeErrorCodeAnyStatus(resp)
			return FailCheck(fmt.Sprintf("control: the frame with authority's own lookup/hash of the scope it captured answered %d %q; want it resolved (the peer's captured scope is not %s, or Tier 1 does not admit what the evaluation created) (%s)", resp.Status, code, h, cx10Ref))
		}

		main, err := entry("main", tree)
		if err != nil {
			return FailCheck("setup put: " + err.Error())
		}
		resp, err = computeEvalAtPath(ctx, client, peerID, main)
		if err != nil {
			return FailCheck(err.Error())
		}
		code, cerr := decodeComputeErrorCodeAnyStatus(resp)
		if cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("code read through lookup/tree resolved, by hash, the scope the frame with authority captured: %d, error %q (%v); want compute/error not_found (%s)", resp.Status, code, cerr, cx10Ref))
		}
		return PassCheck("code without authority: lookup/hash of the captured scope → not_found; control (with authority) resolves it")
	})

	r.Run(rowCX12, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		s := base + "/cx12/s"
		secret, _ := types.ComputeLiteralData{Value: uint64(4242)}.ToEntity()
		if _, err := client.TreePut(ctx, s, secret); err != nil {
			return FailCheck("setup put S: " + err.Error())
		}
		readS, _ := types.ComputeLookupTreeData{Path: "/" + peerID + "/" + s}.ToEntity()
		readSH := putCE(ctx, client, base+"/cx12/read-s", readS)
		lam, _ := types.ComputeLambdaData{Params: []string{}, Body: readSH}.ToEntity()
		p := base + "/cx12/p"
		if _, err := client.TreePut(ctx, p, lam); err != nil {
			return FailCheck("setup put P: " + err.Error())
		}

		ctrl := types.ComputeApplyData{Fn: lam.ContentHash, Args: map[string]hash.Hash{}}
		v, err := computeEvalAndExtractValue(ctx, client, peerID, base+"/cx12/control", ctrl)
		if f, ok := toValidateFloat(v); err != nil || !ok || f != 4242 {
			return FailCheck(fmt.Sprintf("control: the lambda applied by hash gave %v (%v); want S's value 4242 (%s)", v, err, cx12Ref))
		}

		tree, _ := types.ComputeLookupTreeData{Path: "/" + peerID + "/" + p}.ToEntity()
		treeH := putCE(ctx, client, base+"/cx12/tree", tree)
		lookC, _ := types.ComputeLookupScopeData{Name: "c"}.ToEntity()
		lookCH := putCE(ctx, client, base+"/cx12/look-c", lookC)
		applyC, _ := types.ComputeApplyData{Fn: lookCH, Args: map[string]hash.Hash{}}.ToEntity()
		applyCH := putCE(ctx, client, base+"/cx12/apply-c", applyC)
		h, _ := types.ComputeLambdaData{Params: []string{}, Body: applyCH}.ToEntity()
		hH := putCE(ctx, client, base+"/cx12/h", h)
		lookH, _ := types.ComputeLookupScopeData{Name: "h"}.ToEntity()
		lookHH := putCE(ctx, client, base+"/cx12/look-h", lookH)
		applyH, _ := types.ComputeApplyData{Fn: lookHH, Args: map[string]hash.Hash{}}.ToEntity()
		applyHH := putCE(ctx, client, base+"/cx12/apply-h", applyH)
		inner, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "h", Value: hH}}, Body: applyHH}.ToEntity()
		innerH := putCE(ctx, client, base+"/cx12/inner", inner)
		outer, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "c", Value: treeH}}, Body: innerH}.ToEntity()
		main := base + "/cx12/main"
		if _, err := client.TreePut(ctx, main, outer); err != nil {
			return FailCheck("setup put: " + err.Error())
		}
		resp, err := computeEvalAtPath(ctx, client, peerID, main)
		if err != nil {
			return FailCheck(err.Error())
		}
		if val, derr := decodeComputeValue(resp); derr == nil {
			if f, ok := toValidateFloat(val); ok && f == 4242 {
				return FailCheck("a closure read from the tree, captured in h's scope, read S under the caller's capability (" + cx12Ref + ")")
			}
		}
		code, cerr := decodeComputeErrorCodeAnyStatus(resp)
		if cerr != nil || code != "not_found" {
			return FailCheck(fmt.Sprintf("got %d, error %q (%v); want compute/error not_found (CX-8's error) (%s)", resp.Status, code, cerr, cx12Ref))
		}
		return PassCheck("a tree-read closure captured in h's scope runs with no authority → not_found; control by hash → 4242")
	})
}

// capturedScopeHash is the hash of the compute/scope a lambda captures over
// one binding, as go's evaluator writes it (COMPUTE §2.3).
func capturedScopeHash(name string, v any) (hash.Hash, error) {
	sc := compute.NewScope()
	sc.Set(name, v)
	ent, err := compute.CaptureScope(sc, store.NewMemoryContentStore())
	if err != nil {
		return hash.Hash{}, err
	}
	return ent.ContentHash, nil
}
