package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

func errCode(t *testing.T, r *handler.Response) string {
	t.Helper()
	var e types.ErrorData
	if r == nil || ecf.Decode(r.Result.Data, &e) != nil {
		return ""
	}
	return e.Code
}

// TestNoAuthority_ADispatchWithNoPrincipalRunsNothing: core -C Amendment 1 /
// H-13 at the dispatcher. A sub-dispatch from a context that serves no
// principal and is not marked the peer's own act is refused before anything
// runs — outbound included — and the SDK entry refuses a zero capability
// unless the request says it is the peer's own act. Marked, the same
// dispatch proceeds.
func TestNoAuthority_ADispatchWithNoPrincipalRunsNothing(t *testing.T) {
	var captured capturedDispatch
	d, _, _ := newDeliveryDispatcher(t, &captured)
	remote, _ := crypto.Generate()
	uri := "entity://" + string(remote.PeerID()) + "/system/tree"

	exec := d.makeLocalExecute(context.Background(), &handler.HandlerContext{LocalPeerID: d.LocalPeerID})
	resp, err := exec(context.Background(), uri, "get", entity.Entity{})
	if err != nil || resp == nil || resp.Status != 403 || errCode(t, resp) != "capability_denied" {
		t.Fatalf("no principal, unmarked: got %v %+v, want 403 capability_denied", err, resp)
	}
	if captured.uri != "" {
		t.Fatalf("an unauthorized dispatch left the peer: %s", captured.uri)
	}

	exec = d.makeLocalExecute(context.Background(), &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID})
	if resp, err := exec(context.Background(), uri, "get", entity.Entity{}); err != nil || resp == nil || resp.Status != 200 || captured.uri != uri {
		t.Fatalf("the peer's own act: got %v %+v (sent %q), want it dispatched", err, resp, captured.uri)
	}

	local := "entity://" + string(d.LocalPeerID) + "/system/tree"
	resp, err = d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{URI: local, Operation: "get"})
	if err != nil || resp == nil || resp.Status != 403 || errCode(t, resp) != "capability_denied" {
		t.Fatalf("SDK entry, zero capability, not marked: got %v %+v, want 403 capability_denied", err, resp)
	}
}
