package capability

import (
	"context"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// row64SupplyingDeputy sub-dispatches revoke to the capability handler. With
// supply set it supplies its verified caller's capability for the access
// (§6.8 row 1: an access serving that caller); otherwise it supplies nothing,
// and the sub-dispatch's authority is its own grant (§5.2 state (b)). own
// records whether the deputy itself ran as the peer's own act.
type row64SupplyingDeputy struct {
	params entity.Entity
	supply bool
	own    bool
}

func (h *row64SupplyingDeputy) Name() string { return "row64-supplying-deputy" }
func (h *row64SupplyingDeputy) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	h.own = req.Context.PeerOwnAct()
	if h.supply {
		return req.Context.Execute(ctx, "system/capability", "revoke", h.params, handler.WithCapability(req.Context.CallerCapability))
	}
	return req.Context.Execute(ctx, "system/capability", "revoke", h.params)
}

func row64RevokeParams(t *testing.T, b byte) (entity.Entity, string) {
	t.Helper()
	target := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{0x64, b}}
	p, err := types.CapabilityRevokeRequestData{Token: target, Reason: "row 64"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return p, corecap.RevocationPathFor(target)
}

func row64Dispatch(t *testing.T, d *protocol.Dispatcher, req protocol.LocalExecuteRequest) (uint, string) {
	t.Helper()
	resp, err := d.DispatchLocalExecute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	code := ""
	if resp.Status != 200 {
		if e, derr := types.ErrorDataFromEntity(resp.Result); derr == nil {
			code = e.Code
		}
	}
	return resp.Status, code
}

// TestPost084CAm7Row64b_ACapabilityTheDeputySuppliesIsTheSubDispatchsAuthority
// is core -C Amendment 7 §13.3 row 64 arm (b), in process (§13.2; A-64-1 (2)):
// a handler whose grant does not cover a revocation path, serving a caller
// whose verified capability does, sub-dispatches revoke of that path
// SUPPLYING that caller's capability → 200 and the marker. The capability the
// dispatching handler supplied is the sub-dispatch's authority (§5.2 state
// (b): "the capability the dispatching handler supplied, else its grant").
// Control (§12.2's arm): the same sub-dispatch supplying nothing → 403
// capability_denied, no marker.
//
// Discriminates against a child judged under the dispatching handler's grant
// whatever it supplied (shown by mutating makeLocalExecute's childCallerCap
// to callerCtx.HandlerGrant: arm (b) answers 403).
func TestPost084CAm7Row64b_ACapabilityTheDeputySuppliesIsTheSubDispatchsAuthority(t *testing.T) {
	narrow := []types.GrantEntry{row64Grant("revoke", "app/only/*")}
	for _, tc := range []struct {
		name   string
		supply bool
		status uint
		code   string
	}{
		{"arm (b): supplies its caller's capability", true, 200, ""},
		{"control: supplies nothing", false, 403, "capability_denied"},
	} {
		params, marker := row64RevokeParams(t, 0x0b)
		deputy := &row64SupplyingDeputy{params: params, supply: tc.supply}
		d, li, caller, callerKP, callerID := row64Peer(t, deputy, narrow)
		st, code := row64Dispatch(t, d, protocol.LocalExecuteRequest{
			URI: row64DeputyPattern, Operation: "act", CallerCapability: caller,
			Author: callerKP.PeerID(), AuthorHash: callerID.ContentHash,
		})
		if st != tc.status || code != tc.code {
			t.Errorf("%s: %d %q, want %d %q (-C Am. 7 §13.3 row 64)", tc.name, st, code, tc.status, tc.code)
		}
		if _, bound := li.Get(marker); bound != (tc.status == 200) {
			t.Errorf("%s: marker bound = %v, want %v", tc.name, bound, tc.status == 200)
		}
	}
}

// TestPost084CAm7Row64c_AHandlerThePeerStartedIsCheckedBeneathTheRoot is core
// -C Amendment 7 §13.3 row 64 arm (c), in process (§13.1, ⛔ security;
// A-64-1 (1)): the peer's own act is the dispatch the peer makes, at the root
// only. A handler the peer started itself (a peer-root dispatch: no
// capability, marked the peer's own act) whose grant does not cover a
// revocation path sub-dispatches revoke of that path → 403 capability_denied,
// no marker: the sub-dispatch runs under §5.2 state (b), the dispatching
// handler's grant, never as the peer's own act. The handler itself still ran
// as the peer's own act (§6.8 row 3). Control (row 63): the peer's own revoke
// of the same path, made directly at the root → 200 and the marker.
//
// Red two ways before. (1) The pre-change dispatcher refused the peer-root
// dispatch itself, 403 at the SDK entry's own L1 check (§5.2 state (c) read
// at the root), so the handler never ran and the control answered 403: the
// root was checked, which §6.8 row 3 says it is not. (2) With the root
// admitted, makeLocalExecute carried the peer's own act to every sub-dispatch
// beneath it (childOrigin := callerCtx.Origin and a cleared childCallerCap),
// so the arm answered 200 and wrote: shown by restoring those two lines.
func TestPost084CAm7Row64c_AHandlerThePeerStartedIsCheckedBeneathTheRoot(t *testing.T) {
	params, marker := row64RevokeParams(t, 0x0c)
	deputy := &row64SupplyingDeputy{params: params}
	d, li, _, _, _ := row64Peer(t, deputy, []types.GrantEntry{row64Grant("revoke", "app/only/*")})
	st, code := row64Dispatch(t, d, protocol.LocalExecuteRequest{
		URI: row64DeputyPattern, Operation: "act", PeerOwnAct: true,
	})
	if !deputy.own {
		t.Error("the handler the peer started is not the peer's own act at the root (§6.8 row 3)")
	}
	if st != 403 || code != "capability_denied" {
		t.Errorf("arm (c): a handler the peer started sub-dispatches revoke beyond its grant: %d %q, want 403 capability_denied (-C Am. 7 §13.3 row 64)", st, code)
	}
	if _, bound := li.Get(marker); bound {
		t.Error("arm (c): the refused sub-dispatch wrote the marker")
	}

	st, code = row64Dispatch(t, d, protocol.LocalExecuteRequest{
		URI: "system/capability", Operation: "revoke", Params: params, PeerOwnAct: true,
	})
	if st != 200 {
		t.Errorf("control: the peer's own revoke of the same path, made directly: %d %q, want 200 (row 63)", st, code)
	}
	if _, bound := li.Get(marker); !bound {
		t.Error("control: the peer's own revoke answered 200 and wrote no marker")
	}
}
