package conformance

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TestDispatchOutboundAFailedSendAnswersTheTransportsCode: a sub-dispatch
// whose send failed is answered with that send's code (ENTITY-CORE-PROTOCOL
// §6.12), 503 connection_broken or 503 recv_timeout. Any other failure of the
// sub-dispatch is still 502 reentry_dispatch_failed.
//
// Mutation witness: removing the TransportErrorCode switch in Handle answers
// both transport arms 502 reentry_dispatch_failed, and this reddens.
func TestDispatchOutboundAFailedSendAnswersTheTransportsCode(t *testing.T) {
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		err        error
		wantStatus uint
		wantCode   string
	}{
		{"connection_broken", &handler.TransportError{Code: handler.CodeConnectionBroken, Err: errors.New("closed")}, 503, "connection_broken"},
		{"recv_timeout", &handler.TransportError{Code: handler.CodeRecvTimeout, Err: errors.New("i/o timeout")}, 503, "recv_timeout"},
		{"control: another failure", errors.New("no route"), 502, "reentry_dispatch_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := NewDispatchOutboundHandler().Handle(context.Background(), &handler.Request{
				Operation: "dispatch",
				Params: mustDispatchParams(t, map[string]interface{}{
					"target":    "entity://peer/system/validate/echo",
					"operation": "echo",
					"value":     cbor.RawMessage(valueRaw),
				}),
				Context: &handler.HandlerContext{
					Execute: func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
						return nil, tc.err
					},
				},
			})
			if err != nil {
				t.Fatalf("handle: %v", err)
			}
			ed, derr := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != tc.wantStatus || derr != nil || ed.Code != tc.wantCode {
				t.Fatalf("answered %d %q (%v), want %d %q", resp.Status, ed.Code, derr, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
