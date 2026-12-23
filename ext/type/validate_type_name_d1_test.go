package typeext

import (
	"context"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestValidateWithNoTypeNameAndNoEntityTypeIsInvalidRequest is core -38-D D1:
// type_name absent means the entity's own type, and with both absent there is
// no type to check against — 400 invalid_request, never a 200 naming the
// empty type unresolvable. Mutation: drop the both-absent check → 200.
func TestValidateWithNoTypeNameAndNoEntityTypeIsInvalidRequest(t *testing.T) {
	e := newTestEnv(t)
	raw, err := ecf.Encode(map[string]any{"type": "", "data": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	params, err := types.ValidateRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.typeHandler.Handle(context.Background(), &handler.Request{Operation: "validate", Params: params, Context: e.hctx()})
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 400 || ed.Code != "invalid_request" || !strings.Contains(ed.Message, "type_name") {
		t.Fatalf("validate with no type_name and no entity type answered %d/%q, want 400/invalid_request at the type_name step (%s)", resp.Status, ed.Code, ed.Message)
	}
}
