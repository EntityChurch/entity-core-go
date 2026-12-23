package compute

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core §6.1 *No runnable body*, its third shape: an entity-native handler
// whose expression — the one register recorded, bound at its expression_path
// and held — is of a kind this peer cannot evaluate answers 501
// unsupported_operation. The caller sent no expression, so it is not eval's
// 400 invalid_expression (EXTENSION-COMPUTE §2.1), which this answered until
// 2026-12-09. The control is the same handler with a compute expression
// bound and recorded: it evaluates (200), so the 501 is the expression's kind
// and nothing else.
//
// Mutation: restore `400, ErrInvalidExpression` at EvaluateAtPath's
// IsComputeExpression check → the first arm reads 400 invalid_expression.
func TestEvaluateAtPath_AnExpressionOfAKindThisPeerCannotEvaluateIs501(t *testing.T) {
	run := func(t *testing.T, expr entity.Entity) *handler.Response {
		t.Helper()
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		exprPath := "/peer1/app/handler/expr"
		exprHash := mustPut(t, cs, expr)
		li.Set(exprPath, exprHash)
		// What register writes: the system/handler recording the expression (core -J).
		hd := mustE(types.HandlerData{Interface: "system/handler/app/handler", ExpressionPath: exprPath, Expression: &exprHash}.ToEntity())
		li.Set("/peer1/app/handler", mustPut(t, cs, hd))
		hctx := &handler.HandlerContext{
			LocalPeerID:      "peer1",
			Store:            cs,
			LocationIndex:    li,
			HandlerPattern:   "app/handler",
			HandlerGrant:     makeCapEntity(t, []string{"get"}, []string{"system/tree"}, []string{"/peer1/app/handler/*"}),
			CallerCapability: makeCapEntity(t, []string{"*"}, []string{"*"}, []string{"*"}),
		}
		resp, err := NewHandler(nil).EvaluateAtPath(context.Background(), exprPath,
			&handler.Request{Path: "app/handler", Operation: "process", Context: hctx})
		if err != nil {
			t.Fatalf("EvaluateAtPath: %v", err)
		}
		return resp
	}

	raw, err := ecf.Encode(map[string]string{"note": "not an expression"})
	if err != nil {
		t.Fatal(err)
	}
	notAnExpression := mustE(entity.NewEntity("app/note", cbor.RawMessage(raw)))
	resp := run(t, notAnExpression)
	if resp.Status != 501 {
		t.Fatalf("an app/note recorded and bound at expression_path answered %d, want 501 unsupported_operation (core §6.1 No runnable body)", resp.Status)
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if ed.Code != "unsupported_operation" {
		t.Fatalf("code %q, want unsupported_operation", ed.Code)
	}

	literal := mustE(types.ComputeLiteralData{Value: int64(7)}.ToEntity())
	if resp := run(t, literal); resp.Status != 200 {
		t.Fatalf("control: a compute/literal recorded and bound answered %d, want 200", resp.Status)
	}
}
