package capability

import (
	"context"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// row64Deputy is a handler that, serving its caller, sub-dispatches one
// operation to the capability handler with no explicit capability: the
// sub-dispatch's authority is its own grant (§5.2 state (b)).
type row64Deputy struct {
	op     string
	params entity.Entity
}

func (h *row64Deputy) Name() string { return "row64-deputy" }
func (h *row64Deputy) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	return req.Context.Execute(ctx, "system/capability", h.op, h.params)
}

const row64DeputyPattern = "test/row64/deputy"

// row64Peer is a dispatcher holding the capability handler and a deputy. The
// deputy's grant is grants, or absent when grants is nil (a compiled handler
// with no scope: dispatched with no authority of its own, §6.8 item 1). It
// returns the dispatcher, its index, and a caller capability that covers
// everything — so whatever refuses below is not the caller.
func row64Peer(t *testing.T, deputy handler.Handler, grants []types.GrantEntry) (*protocol.Dispatcher, store.LocationIndex, entity.Entity, crypto.Keypair, entity.Entity) {
	t.Helper()
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerKP, _ := crypto.Generate()
	callerID, _ := callerKP.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(localID); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	capH := NewHandler()
	capH.SetupAuthority(localKP, localID)
	reg := handler.NewRegistry()
	reg.Register("system/capability", capH)
	reg.Register(row64DeputyPattern, deputy)
	if err := protocol.SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	if grants != nil {
		g, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(localID.ContentHash),
			Grantee: localID.ContentHash, CreatedAt: corecap.FreshnessNow() - 1000}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(g); err != nil {
			t.Fatal(err)
		}
		if err := li.Set("system/capability/grants/"+row64DeputyPattern, g.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	caller, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter: types.SingleSigGranter(localID.ContentHash), Grantee: callerID.ContentHash,
		CreatedAt: corecap.FreshnessNow() - 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return protocol.NewDispatcher(reg, cs, li, localKP, nil), li, caller, callerKP, callerID
}

// row64Call runs the deputy for the wide caller, through the SDK entry.
func row64Call(t *testing.T, deputy *row64Deputy, grants []types.GrantEntry) (uint, string, store.LocationIndex) {
	t.Helper()
	d, li, caller, callerKP, callerID := row64Peer(t, deputy, grants)
	resp, err := d.DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI: row64DeputyPattern, Operation: "act", Params: deputy.params,
		CallerCapability: caller, Author: callerKP.PeerID(), AuthorHash: callerID.ContentHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	code := ""
	if resp.Status != 200 {
		if e, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			code = e.Code
		}
	}
	return resp.Status, code, li
}

func row64Grant(op, resource string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{resource}},
		Operations: types.CapabilityScope{Include: []string{op}},
	}
}

// TestPost084CAm6Row64_ASubDispatchedRevokeOrConfigureRunsUnderTheDeputysGrant
// is core -C Amendment 6 row 64 (§12.2, security), in process: §6.8 calls it
// wire-invisible, and B-479's widening (-D Am. 4) is withdrawn. A handler whose grant
// does not cover the path a revoke or configure writes, serving a caller whose
// capability does, sub-dispatches the operation → 403 capability_denied, and
// nothing is written. Control: the handler's grant covers the path → 200 and
// the write. §5.2 state (b): the sub-dispatch's authority is the dispatching
// handler's grant, never the propagated caller capability (§6.8).
//
// The caller covers everything, the sub-dispatch's dispatch-level check
// passes in both arms (the deputy's grant covers the operation on the
// capability handler, and neither request names a resource), and the arms
// differ only in the resource the deputy's grant covers: the refusal is the
// capability handler's path check, judged under the deputy's grant.
//
// Red before: HandlerContext.ActAuthority returned the propagated caller
// capability ahead of SubDispatchGrant, and the child's CallerCapability was
// the caller's, so the narrow arms answered 200 and wrote.
func TestPost084CAm6Row64_ASubDispatchedRevokeOrConfigureRunsUnderTheDeputysGrant(t *testing.T) {
	target := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{0x64}}
	revokeParams, err := types.CapabilityRevokeRequestData{Token: target, Reason: "row 64"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	// The withdrawal form: no grants, so the entry is within any authority
	// and only the path check can refuse it.
	configureParams, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: []types.GrantEntry{}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op, covers string
		params     entity.Entity
		written    string
	}{
		{"revoke", "system/capability/revocations/*", revokeParams, corecap.RevocationPathFor(target)},
		{"configure", PolicyPathPrefix + "/*", configureParams, PolicyPathPrefix + "/default"},
	} {
		deputy := &row64Deputy{op: tc.op, params: tc.params}
		st, code, li := row64Call(t, deputy, []types.GrantEntry{row64Grant(tc.op, "app/only/*")})
		if st != 403 || code != "capability_denied" {
			t.Errorf("%s sub-dispatched by a deputy whose grant does not cover %s, for a caller whose capability does: %d %q, want 403 capability_denied (row 64)", tc.op, tc.written, st, code)
		}
		if _, bound := li.Get(tc.written); bound {
			t.Errorf("%s: the refused sub-dispatch wrote %s", tc.op, tc.written)
		}
		st, code, li = row64Call(t, deputy, []types.GrantEntry{row64Grant(tc.op, tc.covers)})
		if st != 200 {
			t.Errorf("control: %s sub-dispatched by a deputy whose grant covers %s: %d %q, want 200", tc.op, tc.written, st, code)
		}
		if _, bound := li.Get(tc.written); !bound {
			t.Errorf("control: %s answered 200 and wrote nothing at %s", tc.op, tc.written)
		}
	}
}

// TestPost084CAm6Row64_EveryCheckNotOnlyTheActAuthority is row 64's "every
// check the serving handler runs": `request` subset-checks the ask against
// "the caller's presented capability" (§6.2 step 3) by reading the context's
// principal directly, not through ActAuthority. At a sub-dispatch that is the
// deputy's grant. A deputy whose grant covers `request` and app/a/* asks for
// app/b/*, which the caller's capability covers → 403
// scope_exceeds_authority; control: it asks for app/a/x → 200.
//
// Red before (and still red with ActAuthority alone moved): the child's
// principal was the propagated caller capability, so app/b/* was minted.
func TestPost084CAm6Row64_EveryCheckNotOnlyTheActAuthority(t *testing.T) {
	ask := func(resource string) entity.Entity {
		t.Helper()
		e, err := types.CapabilityRequestData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	grant := []types.GrantEntry{
		row64Grant("request", "app/a/*"),
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/a/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
	}
	if st, code, _ := row64Call(t, &row64Deputy{op: "request", params: ask("app/b/*")}, grant); st != 403 || code != "scope_exceeds_authority" {
		t.Errorf("request beyond the deputy's grant, within the caller's: %d %q, want 403 scope_exceeds_authority (row 64)", st, code)
	}
	if st, code, _ := row64Call(t, &row64Deputy{op: "request", params: ask("app/a/x")}, grant); st != 200 {
		t.Errorf("control: request within the deputy's grant: %d %q, want 200", st, code)
	}
}

// TestPost084CAm6Row63_ThePeersOwnRevokePassesThePathCheck is core -C
// Amendment 6 row 63 at go, in process: the peer's own `revoke` of a token it
// issued is not a null capability (§6.2: own acts are "an explicit state of
// the dispatch, never a null capability"; §6.8 row 3, "no check") → 200, and
// the marker revokes the token. Control: a sub-dispatch whose parent holds no
// handler grant and presents nothing (§5.2 state (c)) → 403
// capability_denied, and no marker. go admitted the first before row 64 and
// must still (the own act carries no SubDispatchGrant to bound it); the
// control answered the undefined code missing_handler_grant until 2026-12-09.
func TestPost084CAm6Row63_ThePeersOwnRevokePassesThePathCheck(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	issued, err := types.CapabilityTokenData{
		Grants:  []types.GrantEntry{row64Grant("request", "app/*")},
		Granter: types.SingleSigGranter(identity.ContentHash), Grantee: identity.ContentHash,
		CreatedAt: corecap.FreshnessNow() - 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := corecap.RecordIssuance(cs, li.Set, issued); err != nil {
		t.Fatal(err)
	}
	if revoked, err := corecap.Revocation(issued, corecap.RevocationContext{ContentStore: cs, LocationIndex: li}); err != nil || revoked {
		t.Fatalf("the issued token reads revoked before any revoke: %v %v", revoked, err)
	}
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	params, err := types.CapabilityRevokeRequestData{Token: issued.ContentHash, Reason: "row 63"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	own := &handler.HandlerContext{Origin: handler.OriginPeer, Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
		LocalIdentityHash: identity.ContentHash, HandlerPattern: "system/capability", AuthorHash: identity.ContentHash, Author: kp.PeerID()}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "revoke", Params: params, Context: own})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		e, _ := types.ErrorDataFromEntity(resp.Result)
		t.Fatalf("the peer's own revoke of a token it issued: %d %q, want 200 (row 63)", resp.Status, e.Code)
	}
	if _, bound := li.Get(corecap.RevocationPathFor(issued.ContentHash)); !bound {
		t.Fatal("the peer's own revoke answered 200 and bound no marker")
	}
	revoked, err := corecap.Revocation(issued, corecap.RevocationContext{ContentStore: cs, LocationIndex: li})
	if err != nil || !revoked {
		t.Fatalf("the marker does not revoke the token: revoked %v, err %v", revoked, err)
	}

	// Control, §5.2 state (c): a deputy with no grant, serving a caller who
	// could revoke, sub-dispatches revoke and presents nothing.
	target := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{0x63}}
	cParams, err := types.CapabilityRevokeRequestData{Token: target}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	st, code, cli := row64Call(t, &row64Deputy{op: "revoke", params: cParams}, nil)
	if st != 403 || code != "capability_denied" {
		t.Errorf("control: a sub-dispatch whose parent holds no grant and presents nothing: %d %q, want 403 capability_denied (§5.2 (c))", st, code)
	}
	if _, bound := cli.Get(corecap.RevocationPathFor(target)); bound {
		t.Error("control: the refused sub-dispatch wrote a marker")
	}
}
