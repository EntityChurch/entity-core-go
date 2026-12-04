package peer

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestBestEffortRequestID_SurvivesABadTypedField pins the §4.11 correlation
// property on the refusal path: request_id is decoded ALONE, so a bad value in
// another typed field (here an unassigned simple value as the uri — the very
// thing the frame is refused for) cannot lose an id that is present. A typed
// ExecuteData decode fails on this input.
func TestBestEffortRequestID_SurvivesABadTypedField(t *testing.T) {
	data, err := ecf.Encode(map[string]interface{}{"request_id": "rq-9", "uri": cbor.SimpleValue(32)})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{types.TypeExecute, types.TypeExecuteResponse} {
		root := entity.Entity{Type: typ, Data: cbor.RawMessage(data)}
		if typ == types.TypeExecute {
			if _, terr := types.ExecuteDataFromEntity(root); terr == nil {
				t.Fatal("control: the typed decode was expected to fail on this input, so the row no longer discriminates")
			}
		}
		if got := bestEffortRequestID(root); got != "rq-9" {
			t.Fatalf("%s: request_id = %q, want rq-9", typ, got)
		}
	}
}
