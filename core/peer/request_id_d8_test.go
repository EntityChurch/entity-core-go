package peer

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestASenderNeverWritesTheEmptyRequestID is the sender's half of the
// amendment's D-8 (PROPOSAL-POST-0.8.3.28 DRAFT 2): the empty string is what
// a refusal that read no request_id carries, so go never sends it as one.
// Every request a framed connection awaits is registered first, and every
// request an HTTP connection sends goes through roundTrip; both refuse "".
// The minted id is never empty.
//
// Mutation: drop the SendableRequestID check from registerPending → the
// framed row registers "" and passes.
func TestASenderNeverWritesTheEmptyRequestID(t *testing.T) {
	c := &Connection{}
	if _, err := c.registerPending("", entity.Envelope{}); err == nil {
		t.Fatal(`registerPending accepted request_id ""`)
	}
	root, _ := types.ExecuteData{RequestID: "", URI: "entity://x/a", Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
	h := &HTTPConnection{}
	if _, err := h.roundTrip(t.Context(), entity.NewEnvelope(root, nil), false); err == nil {
		t.Fatal(`roundTrip sent an EXECUTE with request_id ""`)
	}
	for range 64 {
		if protocol.NewRequestID() == "" {
			t.Fatal("NewRequestID minted the empty string")
		}
	}
}

// TestADrainRefusalThatReadNoRequestIDCarriesTheEmptyString is D-8's
// responder half at the drain: an EXECUTE whose request_id cannot be read —
// absent, or not text — is answered 503 session_closing with request_id
// present and "" on the wire, never absent. A client cannot make the peer
// under test drain, so this arm has no validator row; the §4.11 and §4.10 (a)
// arms do (session_amend_refusal_reads_no_request_id_empty).
func TestADrainRefusalThatReadNoRequestIDCarriesTheEmptyString(t *testing.T) {
	for name, data := range map[string]map[string]any{
		"absent":   {"uri": "system/tree", "operation": "get", "params": map[string]any{}},
		"not text": {"request_id": uint64(7), "uri": "system/tree", "operation": "get", "params": map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := ecf.Encode(data)
			if err != nil {
				t.Fatal(err)
			}
			root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := (&Connection{}).drainRefusal(entity.NewEnvelope(root, nil))
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := ecf.Decode(resp.Root.Data, &m); err != nil {
				t.Fatal(err)
			}
			rid, present := m["request_id"]
			if m["status"] != uint64(503) || !present || rid != "" {
				t.Fatalf("got status %v, request_id %#v (present %v), want 503 with request_id \"\"", m["status"], rid, present)
			}
		})
	}
}
