package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

type countingHandler struct{ runs int }

func (h *countingHandler) Handle(_ context.Context, req *handler.Request) (*handler.Response, error) {
	h.runs++
	return &handler.Response{Status: 200, Result: req.Params}, nil
}
func (h *countingHandler) Name() string { return "counting" }

// carriedStatusCode is what carried admission's dispatch answers for env
// (EXTENSION-INBOX §3.2a step 5), with the code decoded as
// dispatchStatusCode does for a wire request.
func carriedStatusCode(t *testing.T, d *Dispatcher, env entity.Envelope) (uint, string) {
	t.Helper()
	respEnv, err := d.handleExecute(context.Background(), env, nil, true)
	if err != nil {
		t.Fatalf("carried dispatch: %v", err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Status == 200 {
		return rd.Status, ""
	}
	var errEnt entity.Entity
	if err := ecf.Decode(rd.Result, &errEnt); err != nil {
		t.Fatalf("decode error result: %v", err)
	}
	var errData types.ErrorData
	if err := ecf.Decode(errEnt.Data, &errData); err != nil {
		t.Fatalf("decode error data: %v", err)
	}
	return rd.Status, errData.Code
}

// TestUnprotectedRoadsJudgeTheRequestsOwnDeadlineAndOnce drives the two roads
// a request reaches its audience on without its author's own secure session —
// a POST, which is on no session, and carried admission from an inbox — and
// the three steps core §4.2a and §4.2b owe every unprotected request: a
// deadline is required (400 invalid_request), judged (403 request_expired),
// and a once request is recorded across roads (409 duplicate_request_id).
// Until 2026-11-16 a connection with no session binding skipped the first
// (G-16b-1), and carried admission's nil connState skipped all three
// (G-16b-2), so a once request delivered directly and then deposited ran
// twice.
//
// Mutations: restore RequestStructureRefusal's SessionBinding == nil
// exemption → the POST row is served 200; drop `|| carried` from any one of
// the structure, deadline and once gates in handleExecute → its carried row
// fails (no deadline served, expired served, a once lifetime past
// once_max_ms served, the deposit runs a second time).
func TestUnprotectedRoadsJudgeTheRequestsOwnDeadlineAndOnce(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	h := &countingHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	d.Once = onceOver(NewOnceRecord(60_000, DefaultOncePerAuthor, DefaultOnceTotal, 0))
	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	caps := capFromLocal(t, localKP, callerID, "app/ord")
	now := capability.FreshnessNow()
	ahead := now + 5_000
	past := now - 2*capability.MaxSkewMs
	yes := true

	build := func(rid string, exp *uint64, once *bool) entity.Envelope {
		ed := types.ExecuteData{
			RequestID: rid, URI: entity.PathToURI("/" + local + "/app/ord"), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash,
			Audience: local, ExpiresAt: exp, Once: once,
		}
		env := signExecuteAs(t, callerKP, callerID, ed)
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		return env
	}
	// A POST's connection: the handshake completed, no session binding.
	post := func() *ConnectionState {
		cs := NewConnectionState()
		cs.Completed = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		return cs
	}
	session := func() *ConnectionState {
		cs := post()
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		return cs
	}

	t.Run("POST, no expires_at", func(t *testing.T) {
		before := h.runs
		if st, code := dispatchStatusCode(t, d, build("post-1", nil, nil), post()); st != 400 || code != "invalid_request" {
			t.Fatalf("got (%d, %q), want 400 invalid_request: a POST is on no session (core §4.2a)", st, code)
		}
		if h.runs != before {
			t.Fatal("the handler ran for a refused POST")
		}
	})
	t.Run("POST, expires_at ahead", func(t *testing.T) {
		if st, code := dispatchStatusCode(t, d, build("post-2", &ahead, nil), post()); st != 200 {
			t.Fatalf("got (%d, %q), want 200", st, code)
		}
	})
	// The one exempt state: the library's pre-session path, marked where it is
	// made, owed deletion. Nothing else with no session binding is exempt.
	t.Run("library pre-session, no expires_at", func(t *testing.T) {
		cs := post()
		cs.PreSession = true
		if st, code := dispatchStatusCode(t, d, build("pre-1", nil, nil), cs); st != 200 {
			t.Fatalf("got (%d, %q), want 200", st, code)
		}
	})
	t.Run("own secure session, no expires_at", func(t *testing.T) {
		if st, code := dispatchStatusCode(t, d, build("sess-1", nil, nil), session()); st != 200 {
			t.Fatalf("got (%d, %q), want 200: the channel protects it", st, code)
		}
	})
	t.Run("carried, no expires_at", func(t *testing.T) {
		before := h.runs
		if st, code := carriedStatusCode(t, d, build("car-1", nil, nil)); st != 400 || code != "invalid_request" {
			t.Fatalf("got (%d, %q), want 400 invalid_request", st, code)
		}
		if h.runs != before {
			t.Fatal("the handler ran for a refused carried request")
		}
	})
	t.Run("carried, its own expires_at passed", func(t *testing.T) {
		before := h.runs
		env := build("car-2", &past, nil)
		if st, code := carriedStatusCode(t, d, env); st != 403 || code != "request_expired" {
			t.Fatalf("got (%d, %q), want 403 request_expired", st, code)
		}
		if st, err := d.AdmitCarried(context.Background(), env); err != nil || st != 403 {
			t.Fatalf("AdmitCarried: (%d, %v), want 403", st, err)
		}
		if h.runs != before {
			t.Fatal("the handler ran for an expired carried request")
		}
	})
	// The once structural row only it decides: the structure step already
	// refuses a carried request with no expires_at at all.
	t.Run("carried, once past once_max_ms", func(t *testing.T) {
		beyond := now + 120_000 // the fixture declares once_max_ms 60_000
		if st, code := carriedStatusCode(t, d, build("car-3", &beyond, &yes)); st != 400 || code != "invalid_request" {
			t.Fatalf("got (%d, %q), want 400 invalid_request (§4.2b)", st, code)
		}
	})
	t.Run("once, direct then deposited", func(t *testing.T) {
		env := build("once-1", &ahead, &yes)
		before := h.runs
		if st, code := dispatchStatusCode(t, d, env, session()); st != 200 {
			t.Fatalf("direct: got (%d, %q), want 200", st, code)
		}
		st, err := d.AdmitCarried(context.Background(), env)
		if err != nil || st != 409 {
			t.Fatalf("deposited: AdmitCarried (%d, %v), want 409 duplicate_request_id", st, err)
		}
		if h.runs != before+1 {
			t.Fatalf("the handler ran %d times, want once", h.runs-before)
		}
	})
	t.Run("once, deposited then direct", func(t *testing.T) {
		env := build("once-2", &ahead, &yes)
		before := h.runs
		if st, err := d.AdmitCarried(context.Background(), env); err != nil || st != 200 {
			t.Fatalf("deposited: AdmitCarried (%d, %v), want 200", st, err)
		}
		if st, code := dispatchStatusCode(t, d, env, session()); st != 409 || code != "duplicate_request_id" {
			t.Fatalf("direct: got (%d, %q), want 409 duplicate_request_id", st, code)
		}
		if h.runs != before+1 {
			t.Fatalf("the handler ran %d times, want once", h.runs-before)
		}
	})
}

// TestCarriedRefusalIsDeliveredToDeliverTo is EXTENSION-INBOX 5.13 §3.2a step
// 5: a step of verify_request that refuses a carried EXECUTE is delivered once,
// by its deliver_to, as a system/inbox/delivery carrying the refusal's status
// and its system/protocol/error (G-16d-2). go dropped it until 2026-11-16.
//
// Mutation: make AdmitCarried return without deliverRefusal → no delivery is
// made, and the "expired" row fails.
func TestCarriedRefusalIsDeliveredToDeliverTo(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	ownerKP, _ := crypto.Generate()
	h := &countingHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	localID, _ := localKP.IdentityEntity()
	ownerID, _ := ownerKP.IdentityEntity()
	local := string(localKP.PeerID())
	caps := capFromLocal(t, localKP, callerID, "app/ord")
	inboxURI := "entity://" + string(ownerKP.PeerID()) + "/system/inbox/results"

	// The deliver_token: the inbox's owner names this peer, which delivers.
	tok, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{inboxURI}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}},
		Granter: types.SingleSigGranter(ownerID.ContentHash), Grantee: localID.ContentHash, CreatedAt: 1,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	var delivered []types.InboxDeliveryData
	d.RemoteExecute = func(ctx context.Context, uri, op string, params entity.Entity, resource *types.ResourceTarget, async ...*AsyncDelivery) (*handler.Response, error) {
		if dd, err := types.InboxDeliveryDataFromEntity(params); err == nil {
			delivered = append(delivered, dd)
		}
		return &handler.Response{Status: 200}, nil
	}

	past := capability.FreshnessNow() - 2*capability.MaxSkewMs
	ed := types.ExecuteData{
		RequestID: "refused-1", URI: entity.PathToURI("/" + local + "/app/ord"), Operation: "get",
		Author: callerID.ContentHash, Capability: caps[0].ContentHash, Audience: local, ExpiresAt: &past,
		DeliverTo: &types.DeliverySpec{URI: inboxURI, Operation: "receive"}, DeliverToken: tok.ContentHash,
	}
	env := signExecuteAs(t, callerKP, callerID, ed)
	for _, e := range caps {
		env.Included[e.ContentHash] = e
	}
	env.Included[tok.ContentHash] = tok

	st, _ := d.AdmitCarried(context.Background(), env)
	if st != 403 {
		t.Fatalf("AdmitCarried answered %d, want 403", st)
	}
	if h.runs != 0 {
		t.Fatal("the handler ran for an expired carried request")
	}
	if len(delivered) != 1 {
		t.Fatalf("%d deliveries, want exactly one", len(delivered))
	}
	if delivered[0].Status != 403 || delivered[0].OriginalRequestID != "refused-1" {
		t.Fatalf("delivered status %d for %q, want 403 for refused-1", delivered[0].Status, delivered[0].OriginalRequestID)
	}
	var errEnt entity.Entity
	var errData types.ErrorData
	if err := ecf.Decode(delivered[0].Result, &errEnt); err != nil {
		t.Fatal(err)
	}
	if err := ecf.Decode(errEnt.Data, &errData); err != nil || errData.Code != "request_expired" {
		t.Fatalf("delivered error code %q (%v), want request_expired", errData.Code, err)
	}
}
