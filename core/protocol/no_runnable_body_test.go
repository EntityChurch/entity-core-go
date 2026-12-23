package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core §6.1 *No runnable body* and §3.3's 404 row, on both dispatch roads.
//
// A handler that resolves but cannot run here — no language-native body and
// no expression_path; an expression_path that names no entity; an expression
// of a kind this peer cannot evaluate — answers 501 unsupported_operation at
// operation-existence: after check_permission and the handler-grant
// validation (§5.2's order). With neither a body nor a valid grant it is 403
// permission_denied, except under the grant-scope condition (no
// expression_path, an empty grant scope, no grant at all), which is 501. It is
// never 404; 404 handler_not_found is a path no handler covers, on the wire
// road and on a local sub-dispatch alike.
//
// Each arm runs through handleExecute (a signed EXECUTE on an established
// session, its local root recorded) and through makeLocalExecute
// (DispatchLocalExecute, the in-process entry) and must answer the same.
//
// Mutations, each turning an arm red (2026-12-09):
//   - local.go's resolution miss back to 404 not_found → "unregistered", local road.
//   - grantAbsenceDeclared back to compiled-only (DeclaresNoScope(res.compiled))
//     → "no body, grant-scope condition" reads 403 permission_denied on both roads.
//   - grantAbsenceDeclared admitting every no-body handler → "no body, stored
//     internal_scope, no grant" reads 501 where 403 permission_denied is owed.
//   - handlerStep's unbound-expression_path check removed → "expression_path
//     names no entity" runs the evaluator (the stub fails the arm).
//   - the no-body 501 moved ahead of scope (as a refusal at resolution) →
//     "no body, caller not covered" reads 501 where 403 capability_denied is owed.

type noBodyFixture struct {
	d        *Dispatcher
	localKP  crypto.Keypair
	callerKP crypto.Keypair
	callerID entity.Entity
	evalRan  map[string]bool
}

func newNoBodyFixture(t *testing.T) *noBodyFixture {
	t.Helper()
	f := &noBodyFixture{evalRan: map[string]bool{}}
	f.localKP, _ = crypto.Generate()
	f.callerKP, _ = crypto.Generate()
	f.callerID, _ = f.callerKP.IdentityEntity()
	f.d = newF12Dispatcher(t, f.localKP)
	localID, _ := f.localKP.IdentityEntity()
	if _, err := f.d.Store.Put(localID); err != nil {
		t.Fatal(err)
	}
	// An evaluator that records what it was asked to run and runs it.
	f.d.EvaluateExpression = func(_ context.Context, exprPath string, req *handler.Request) (*handler.Response, error) {
		f.evalRan[req.Context.HandlerPattern] = true
		return &handler.Response{Status: 200, Result: req.Params}, nil
	}
	return f
}

// bindHandler binds a system/handler entity at pattern, with no grant.
func (f *noBodyFixture) bindHandler(t *testing.T, pattern string, hd types.HandlerData) {
	t.Helper()
	hd.Interface = "system/handler/" + pattern
	ent, err := hd.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Store.Put(ent); err != nil {
		t.Fatal(err)
	}
	if err := f.d.LocationIndex.Set(pattern, ent.ContentHash); err != nil {
		t.Fatal(err)
	}
}

// wire sends a signed EXECUTE `get` at pattern under a local root covering
// capPattern, through the wire entry.
func (f *noBodyFixture) wire(t *testing.T, pattern, capPattern string) (uint, string) {
	t.Helper()
	local := string(f.localKP.PeerID())
	caps := capFromLocal(t, f.localKP, f.callerID, capPattern)
	if err := capability.RecordIssuance(f.d.Store, f.d.LocationIndex.Set, caps[0]); err != nil {
		t.Fatal(err)
	}
	exp := capability.FreshnessNow() + 5_000
	ed := types.ExecuteData{
		RequestID: "nb-" + pattern, URI: entity.PathToURI("/" + local + "/" + pattern), Operation: "get",
		Author: f.callerID.ContentHash, Capability: caps[0].ContentHash,
		Resource: &types.ResourceTarget{Targets: []string{"/" + local + "/" + pattern + "/x"}},
		Audience: local, ExpiresAt: &exp,
	}
	env := signExecuteAs(t, f.callerKP, f.callerID, ed)
	for _, e := range caps {
		env.Included[e.ContentHash] = e
	}
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = f.callerID.ContentHash
	cs.RemotePeerID = f.callerKP.PeerID()
	respEnv, err := f.d.DispatchEnvelope(context.Background(), env, cs)
	if err != nil {
		t.Fatal(err)
	}
	return statusAndCodeOf(t, respEnv)
}

// local dispatches the same request in-process (makeLocalExecute).
func (f *noBodyFixture) local(t *testing.T, pattern, capPattern string) (uint, string) {
	t.Helper()
	local := string(f.localKP.PeerID())
	caps := capFromLocal(t, f.localKP, f.callerID, capPattern)
	resp, err := f.d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI:              pattern,
		Operation:        "get",
		Params:           grant813Params(t),
		CallerCapability: caps[0],
		Resource:         &types.ResourceTarget{Targets: []string{"/" + local + "/" + pattern + "/x"}},
		Author:           f.callerKP.PeerID(),
		AuthorHash:       f.callerID.ContentHash,
	})
	if err != nil {
		t.Fatalf("local dispatch: %v", err)
	}
	if resp.Status == 200 {
		return 200, ""
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode error data: %v", err)
	}
	return resp.Status, ed.Code
}

func TestNoRunnableBodyAndHandlerNotFound_BothRoads(t *testing.T) {
	scope := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	arms := []struct {
		name       string
		pattern    string
		capPattern string // the handler pattern the caller's capability covers
		setup      func(t *testing.T, f *noBodyFixture, pattern string)
		status     uint
		code       string
		evalRuns   bool
	}{
		{
			name: "unregistered path", pattern: "app/unreg", capPattern: "app/unreg",
			setup:  func(*testing.T, *noBodyFixture, string) {},
			status: 404, code: "handler_not_found",
		},
		{
			name: "no body, no expression_path, grant present", pattern: "app/nb-granted", capPattern: "app/nb-granted",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{})
				seedUnsignedGrant(t, f.d.Store, f.d.LocationIndex, p)
			},
			status: 501, code: "unsupported_operation",
		},
		{
			// §6.1, §6.8 item 1: the grant-scope condition — no expression_path,
			// internal_scope absent, no grant at all.
			name: "no body, grant-scope condition", pattern: "app/nb-nogrant", capPattern: "app/nb-nogrant",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{})
			},
			status: 501, code: "unsupported_operation",
		},
		{
			// A handler with a grant scope whose grant is absent is a broken
			// install: 403 permission_denied, body or no body.
			name: "no body, stored internal_scope, no grant", pattern: "app/nb-scoped", capPattern: "app/nb-scoped",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{InternalScope: scope})
			},
			status: 403, code: "permission_denied",
		},
		{
			name: "compiled handler with a grant scope, no grant", pattern: "app/compiled-scoped", capPattern: "app/compiled-scoped",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.d.Registry.Register(p, &grant813ScopedHandler{})
				f.bindHandler(t, p, types.HandlerData{})
			},
			status: 403, code: "permission_denied",
		},
		{
			// Permission precedes operation-existence: a caller whose
			// capability does not cover the handler learns nothing of its body.
			name: "no body, caller not covered", pattern: "app/nb-denied", capPattern: "app/elsewhere",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{})
			},
			status: 403, code: "capability_denied",
		},
		{
			name: "expression_path names no entity", pattern: "app/en-unbound", capPattern: "app/en-unbound",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{ExpressionPath: p + "/expr"})
				seedUnsignedGrant(t, f.d.Store, f.d.LocationIndex, p)
			},
			status: 501, code: "unsupported_operation",
		},
		{
			// Control for the arm above: the same handler with its
			// expression_path bound reaches the evaluator.
			name: "control: expression_path bound", pattern: "app/en-bound", capPattern: "app/en-bound",
			setup: func(t *testing.T, f *noBodyFixture, p string) {
				f.bindHandler(t, p, types.HandlerData{ExpressionPath: p + "/expr"})
				seedUnsignedGrant(t, f.d.Store, f.d.LocationIndex, p)
				lit, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(f.callerID.ContentHash)}.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.d.Store.Put(lit); err != nil {
					t.Fatal(err)
				}
				if err := f.d.LocationIndex.Set(p+"/expr", lit.ContentHash); err != nil {
					t.Fatal(err)
				}
			},
			status: 200, evalRuns: true,
		},
	}
	roads := []struct {
		name string
		send func(f *noBodyFixture, t *testing.T, pattern, capPattern string) (uint, string)
	}{
		{"wire", (*noBodyFixture).wire},
		{"local", (*noBodyFixture).local},
	}
	for _, road := range roads {
		for _, a := range arms {
			t.Run(road.name+"/"+a.name, func(t *testing.T) {
				f := newNoBodyFixture(t)
				a.setup(t, f, a.pattern)
				st, code := road.send(f, t, a.pattern, a.capPattern)
				if st != a.status || code != a.code {
					t.Fatalf("got (%d, %q), want (%d, %q)", st, code, a.status, a.code)
				}
				if f.evalRuns(a.pattern) != a.evalRuns {
					t.Fatalf("evaluator ran = %t, want %t", f.evalRuns(a.pattern), a.evalRuns)
				}
			})
		}
	}
}

func (f *noBodyFixture) evalRuns(pattern string) bool { return f.evalRan[pattern] }
