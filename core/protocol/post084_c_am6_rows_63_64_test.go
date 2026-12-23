package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084CAm6Rows63And64_TheChildOfASubDispatchIsJudgedUnderItsAuthority
// drives -C Amendment 6 rows 63 and 64 through makeLocalExecute, the road
// every in-process sub-dispatch takes. A parent handler whose grant covers
// the child's operation and not the path the child checks sub-dispatches with
// no explicit capability; the child runs the path check an act runs
// (CheckActPath) and the caller-path check (CheckCallerPath).
//
//   - Row 64: the parent serves a caller whose capability covers the path →
//     both checks refuse: the child is judged under the parent's grant, never
//     the propagated caller capability. The propagated value is still there,
//     for attribution only.
//   - -C Am. 7 §13.1 (row 64 arm (c)): the parent is a handler the peer
//     started, running as the peer's own act → the child is NOT the peer's
//     own act; both checks refuse under the parent's grant. The peer's own
//     act ends at the root.
//   - Row 63, at the root: the peer's own dispatch itself (a context that is
//     no handler, marked the peer's own act) → the handler it reaches is the
//     peer's own act and both checks pass (§6.8 row 3, no check).
//
// Red before row 64: the child's CallerCapability was the propagated caller
// capability, so the first arm passed both checks. Red before -C Am. 7: the
// own act was carried to every sub-dispatch, so the second arm passed both.
func TestPost084CAm6Rows63And64_TheChildOfASubDispatchIsJudgedUnderItsAuthority(t *testing.T) {
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(id); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	const child = "test/row64/child"
	path := "system/capability/revocations/0064"
	var seen *handler.HandlerContext
	var act, served *handler.Response
	reg := handler.NewRegistry()
	reg.Register(child, &fnHandler{name: "row64-child", fn: func(_ context.Context, req *handler.Request) (*handler.Response, error) {
		seen = req.Context
		act = req.Context.CheckActPath("revoke", path)
		served = req.Context.CheckCallerPathIn("system/capability", "revoke", path)
		return &handler.Response{Status: 200}, nil
	}})
	// The child declares a serve bound covering the path, so the caller-path
	// check's ceiling admits it and only the principal decides.
	childEnt, err := types.HandlerData{Interface: "system/handler/" + child, MaxScope: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"system/capability/revocations/*"}},
		Operations: types.CapabilityScope{Include: []string{"revoke"}},
	}}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(childEnt); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(child, childEnt.ContentHash); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, kp, nil)
	tok := func(handlers, resource string) entity.Entity {
		t.Helper()
		e, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlers}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}}, Granter: types.SingleSigGranter(id.ContentHash), Grantee: id.ContentHash, CreatedAt: capability.FreshnessNow() - 1000}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	caller := tok("*", "/*/*")
	parentGrant := tok("*", "app/only/*")
	var runAs func(handler.DispatchOrigin, entity.Entity, string, entity.Entity)
	run := func(origin handler.DispatchOrigin, callerCap entity.Entity) {
		t.Helper()
		runAs(origin, callerCap, "test/row64/parent", parentGrant)
	}
	runAs = func(origin handler.DispatchOrigin, callerCap entity.Entity, pattern string, grant entity.Entity) {
		t.Helper()
		seen, act, served = nil, nil, nil
		parent := &handler.HandlerContext{Origin: origin, Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			LocalIdentityHash: id.ContentHash, HandlerPattern: pattern, HandlerGrant: grant, CallerCapability: callerCap}
		resp, err := d.makeLocalExecute(context.Background(), parent)(context.Background(), child, "revoke", grant813Params(t))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 || seen == nil {
			t.Fatalf("the sub-dispatch answered %d, want the child dispatched", resp.Status)
		}
	}

	run(handler.OriginRequest, caller)
	if act == nil {
		t.Error("row 64: the child's act passed on the propagated caller capability's coverage, want 403 under the parent's grant")
	}
	if served == nil {
		t.Error("row 64: the child's caller-path check passed on the propagated caller capability")
	}
	if seen.CallerCapability.ContentHash != parentGrant.ContentHash {
		t.Errorf("row 64: the child's principal is %s, want the parent's grant", seen.CallerCapability.ContentHash)
	}
	if seen.AttributionCapability().ContentHash != caller.ContentHash {
		t.Error("the propagated initiator (attribution) was lost")
	}

	run(handler.OriginPeer, entity.Entity{})
	if seen.PeerOwnAct() {
		t.Fatal("-C Am. 7 §13.1: a sub-dispatch by a handler the peer started is the peer's own act; it ends at the root")
	}
	if seen.CallerCapability.ContentHash != parentGrant.ContentHash {
		t.Errorf("-C Am. 7 §13.1: the child's principal is %s, want the parent's grant (§5.2 state (b))", seen.CallerCapability.ContentHash)
	}
	if act == nil {
		t.Error("-C Am. 7 §13.1: beneath the peer's own act, the child's act passed outside the parent's grant")
	}
	if served == nil {
		t.Error("-C Am. 7 §13.1: beneath the peer's own act, the child's caller-path check passed outside the parent's grant")
	}

	// The root: the peer's own dispatch, from a context that is no handler.
	runAs(handler.OriginPeer, entity.Entity{}, "", entity.Entity{})
	if !seen.PeerOwnAct() {
		t.Fatal("row 63: the handler the peer's own dispatch reaches is not the peer's own act")
	}
	if act != nil {
		t.Errorf("row 63: the peer's own act failed the path check at the root: %d", act.Status)
	}
	if served != nil {
		t.Errorf("row 63: the peer's own act failed the caller-path check at the root: %d", served.Status)
	}
}
