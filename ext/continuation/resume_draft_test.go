package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// The resume draft (PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-JUDGED-
// BEFORE-IT-CONSUMES-KEEPS-ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN, DRAFT 1),
// R1–R5 and §3.7's path_required, in process. The wire rows are
// cmd/internal/validate/continuation_resume_draft_rows.go.

const draftSuspendedPath = "system/continuation/suspended/draft"

// resumeRig is one suspended entry and a target that records each dispatch.
type resumeRig struct {
	hctx       *handler.HandlerContext
	dispatched []handler.ExecuteOpts
	params     []entity.Entity
}

func newResumeRig(t *testing.T, suspendedParams cbor.RawMessage) *resumeRig {
	t.Helper()
	rig := &resumeRig{hctx: newTestContext()}
	rig.hctx.Execute = func(_ context.Context, _, _ string, p entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		rig.dispatched = append(rig.dispatched, handler.ApplyOpts(opts))
		rig.params = append(rig.params, p)
		res, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0x07})
		return &handler.Response{Status: 200, Result: res}, nil
	}
	storeSuspended(t, rig.hctx, draftSuspendedPath, types.ContinuationSuspendedData{
		Target: "system/tree", Operation: "put", Params: suspendedParams,
		Reason: "ttl_exhausted", ChainID: "chain-suspended", OriginalAuthor: hash.Hash{Algorithm: hash.AlgorithmSHA256},
		SuspendedAt: 1709500000000,
	})
	return rig
}

// resume sends a resume whose request data is the encoding of data (nil:
// an empty request), at targets.
func (rig *resumeRig) resume(t *testing.T, data interface{}, targets ...string) *handler.Response {
	t.Helper()
	raw := []byte{0xa0}
	if data != nil {
		var err error
		if raw, err = ecf.Encode(data); err != nil {
			t.Fatal(err)
		}
	}
	params, err := entity.NewEntity(types.TypeContinuationResumeRequest, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	rig.hctx.Resource = nil
	if targets != nil {
		rig.hctx.Resource = &types.ResourceTarget{Targets: targets}
	}
	resp, err := NewHandler().Handle(context.Background(), &handler.Request{
		Path: draftSuspendedPath, Operation: "resume", Params: params, Context: rig.hctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (rig *resumeRig) stillBound() bool { return rig.hctx.LocationIndex.Has(draftSuspendedPath) }

// TestResumeIsJudgedBeforeTheEntryIsRead_R1 — RESUME-BOUNDS-1 in process: a
// malformed member is 400 invalid_params, the entry stays bound and nothing
// is dispatched; at a path holding no entry the answer is still
// invalid_params, never 404. Control: a well-formed partial bounds dispatches
// and consumes.
func TestResumeIsJudgedBeforeTheEntryIsRead_R1(t *testing.T) {
	for _, arm := range []struct {
		name string
		data interface{}
	}{
		{"bounds is not a map", map[string]interface{}{"bounds": 5}},
		{"bounds.ttl is not a uint", map[string]interface{}{"bounds": map[string]interface{}{"ttl": "x"}}},
		{"deliver_to is not a delivery-spec", map[string]interface{}{"deliver_to": 5}},
		{"deliver_to has no uri", map[string]interface{}{"deliver_to": map[string]interface{}{"operation": "receive"}}},
		{"resolution is not a map", map[string]interface{}{"resolution": 5}},
		{"the request is not a map", 5},
	} {
		rig := newResumeRig(t, cbor.RawMessage{0xa0})
		resp := rig.resume(t, arm.data, draftSuspendedPath)
		if resp.Status != 400 || errorCode(resp) != "invalid_params" {
			t.Errorf("%s: %d %q, want 400 invalid_params", arm.name, resp.Status, errorCode(resp))
		}
		if !rig.stillBound() || len(rig.dispatched) != 0 {
			t.Errorf("%s: a refused resume consumed the entry (bound %v) or dispatched (%d)", arm.name, rig.stillBound(), len(rig.dispatched))
		}
		// ③: the same request at a path holding no entry is judged first.
		if resp := rig.resume(t, arm.data, "system/continuation/suspended/none"); resp.Status != 400 || errorCode(resp) != "invalid_params" {
			t.Errorf("%s at a path holding no entry: %d %q, want 400 invalid_params, not 404", arm.name, resp.Status, errorCode(resp))
		}
	}
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	if resp := rig.resume(t, map[string]interface{}{"bounds": map[string]interface{}{"budget": 7}}, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("control: %d %q, want 200", resp.Status, errorCode(resp))
	}
	if rig.stillBound() || len(rig.dispatched) != 1 {
		t.Fatalf("control: entry bound %v, %d dispatches; want consumed and one", rig.stillBound(), len(rig.dispatched))
	}
}

// TestResumeAndAbandonAnswerPathRequired: §3.7 and §3.8 answer an empty
// effective set 400 path_required, two targets ambiguous_resource, a pattern
// malformed_resource. go answered an absent resource 400 invalid_params
// (arch ROUTING-2026-12-09-f §4).
func TestResumeAndAbandonAnswerPathRequired(t *testing.T) {
	for _, op := range []string{"resume", "abandon"} {
		for _, arm := range []struct {
			targets []string
			code    string
		}{
			{nil, "path_required"},
			{[]string{draftSuspendedPath, "system/continuation/suspended/other"}, "ambiguous_resource"},
			{[]string{"system/continuation/suspended/*"}, "malformed_resource"},
		} {
			rig := newResumeRig(t, cbor.RawMessage{0xa0})
			if arm.targets != nil {
				rig.hctx.Resource = &types.ResourceTarget{Targets: arm.targets}
			}
			params, _ := entity.NewEntity(types.TypeContinuationResumeRequest, cbor.RawMessage{0xa0})
			resp, err := NewHandler().Handle(context.Background(), &handler.Request{Path: draftSuspendedPath, Operation: op, Params: params, Context: rig.hctx})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 400 || errorCode(resp) != arm.code {
				t.Errorf("%s with targets %v: %d %q, want 400 %s", op, arm.targets, resp.Status, errorCode(resp), arm.code)
			}
			if !rig.stillBound() {
				t.Errorf("%s with targets %v consumed the entry", op, arm.targets)
			}
		}
	}
}

// TestResumeBoundsAreTheRequestsAndTheChainTheSuspendedOnes_R2 —
// RESUME-BOUNDS-2 in process: each member the request carries is kept (a
// present zero included), each absent member takes the peer default (ttl:
// the chain seed), chain_id is the suspended entry's whatever the request
// carries, and chain_depth is rooted at 0.
func TestResumeBoundsAreTheRequestsAndTheChainTheSuspendedOnes_R2(t *testing.T) {
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	if resp := rig.resume(t, map[string]interface{}{"bounds": map[string]interface{}{"budget": 7, "chain_id": "other"}}, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("resume: %d %q", resp.Status, errorCode(resp))
	}
	got := rig.dispatched[0]
	if got.Bounds == nil || got.Bounds.Budget == nil || *got.Bounds.Budget != 7 {
		t.Fatalf("budget: %+v, want 7 — the request's member", got.Bounds)
	}
	if got.Bounds.TTL == nil || *got.Bounds.TTL != types.DefaultChainTTL {
		t.Fatalf("ttl: %v, want the peer default %d — an absent member takes the default", got.Bounds.TTL, types.DefaultChainTTL)
	}
	if got.Bounds.ChainID != "chain-suspended" {
		t.Fatalf("chain_id %q, want the suspended entry's %q, not the request's", got.Bounds.ChainID, "chain-suspended")
	}
	if got.ChainDepth == nil || *got.ChainDepth != 0 {
		t.Fatalf("chain_depth override %v, want 0", got.ChainDepth)
	}

	// Control: the request's members are read — budget 9 reaches the target;
	// a present ttl 0 is a value, not an absent member.
	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	if resp := rig.resume(t, map[string]interface{}{"bounds": map[string]interface{}{"budget": 9, "ttl": 0}}, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("control: %d %q", resp.Status, errorCode(resp))
	}
	got = rig.dispatched[0]
	if *got.Bounds.Budget != 9 || got.Bounds.TTL == nil || *got.Bounds.TTL != 0 || got.Bounds.ChainID != "chain-suspended" {
		t.Fatalf("control: bounds %+v ttl %v, want budget 9, ttl 0, chain_id chain-suspended", got.Bounds, got.Bounds.TTL)
	}

	// No bounds at all: every member is the default, the chain still the
	// suspended one's.
	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	if resp := rig.resume(t, nil, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("no bounds: %d %q", resp.Status, errorCode(resp))
	}
	if b := rig.dispatched[0].Bounds; b == nil || b.TTL == nil || *b.TTL != types.DefaultChainTTL || b.Budget != nil || b.ChainID != "chain-suspended" {
		t.Fatalf("no bounds: %+v, want ttl default, budget absent, chain_id chain-suspended", b)
	}
}

// TestResumeResolutionMergesAsMergeMode_R3 — RESUME-MERGE-1 in process:
// shallow_merge(suspended params or {}, resolution), resolution keys winning;
// a non-map on either side is 400 invalid_params (never invalid_resolution),
// before the delete.
func TestResumeResolutionMergesAsMergeMode_R3(t *testing.T) {
	ab, _ := ecf.Encode(map[string]interface{}{"a": 1, "b": 1})
	x, _ := ecf.Encode("x")
	for _, arm := range []struct {
		name       string
		suspended  cbor.RawMessage
		resolution interface{}
	}{
		{"resolution 5 over a map", ab, 5},
		{"a map over suspended params \"x\"", x, map[string]interface{}{"b": 2}},
	} {
		rig := newResumeRig(t, arm.suspended)
		resp := rig.resume(t, map[string]interface{}{"resolution": arm.resolution}, draftSuspendedPath)
		if resp.Status != 400 || errorCode(resp) != "invalid_params" {
			t.Errorf("%s: %d %q, want 400 invalid_params", arm.name, resp.Status, errorCode(resp))
		}
		if !rig.stillBound() || len(rig.dispatched) != 0 {
			t.Errorf("%s: a refused resume consumed the entry or dispatched", arm.name)
		}
	}

	for _, arm := range []struct {
		name      string
		suspended cbor.RawMessage
		want      map[string]int
	}{
		{"over {a:1,b:1}", ab, map[string]int{"a": 1, "b": 2, "c": 3}},
		{"over absent params", nil, map[string]int{"b": 2, "c": 3}},
	} {
		rig := newResumeRig(t, arm.suspended)
		if resp := rig.resume(t, map[string]interface{}{"resolution": map[string]interface{}{"b": 2, "c": 3}}, draftSuspendedPath); resp.Status != 200 {
			t.Fatalf("%s: %d %q", arm.name, resp.Status, errorCode(resp))
		}
		var got map[string]int
		if err := ecf.Decode(rig.params[0].Data, &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(arm.want) {
			t.Fatalf("%s: merged %v, want %v", arm.name, got, arm.want)
		}
		for k, v := range arm.want {
			if got[k] != v {
				t.Fatalf("%s: merged %v, want %v", arm.name, got, arm.want)
			}
		}
	}

	// A null resolution is no resolution: the suspended params dispatch as stored.
	rig := newResumeRig(t, x)
	if resp := rig.resume(t, map[string]interface{}{"resolution": nil}, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("null resolution: %d %q, want 200", resp.Status, errorCode(resp))
	}
}

// TestResumeMintsItsDeliverTokenBeforeTheDelete_R4 — RESUME-DELIVER-1 in
// process: a deliver_to's token is minted before the entry is consumed and
// presented on the dispatch; a mint the dispatcher refuses leaves the entry
// bound; a deliver_to beyond the resumer's capability is 403
// scope_exceeds_authority before the mint; no mint wired refuses.
func TestResumeMintsItsDeliverTokenBeforeTheDelete_R4(t *testing.T) {
	kp, _ := crypto.Generate()
	local, _ := kp.IdentityEntity()
	// The inbox is the host's own (CONTINUATION Am. 1 §9.1): §3.6a mints only
	// for an inbox in the host peer's namespace.
	inboxURI := "/" + string(kp.PeerID()) + "/system/inbox/r4"
	deliverTo := map[string]interface{}{"uri": inboxURI, "operation": "receive"}
	minted, _ := entity.NewEntity(types.TypeCapToken, cbor.RawMessage{0xa0})

	setup := func(t *testing.T, resource string) *resumeRig {
		rig := newResumeRig(t, cbor.RawMessage{0xa0})
		if _, err := rig.hctx.Store.Put(local); err != nil {
			t.Fatal(err)
		}
		rig.hctx.Origin = handler.OriginRequest
		rig.hctx.LocalPeerID, rig.hctx.LocalIdentityHash, rig.hctx.AuthorHash = kp.PeerID(), local.ContentHash, local.ContentHash
		rig.hctx.CallerCapability = b466Cap(t, local, local, resource)
		rig.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
		return rig
	}

	// ① within the resumer: minted while the entry is bound, presented on the dispatch.
	rig := setup(t, "/*/*")
	var boundAtMint bool
	var mintOpts handler.ExecuteOpts
	rig.hctx.MintDeliverToken = func(uri string, opts ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
		boundAtMint = rig.stillBound()
		mintOpts = handler.ApplyOpts(opts)
		return handler.DeliverToken{Capability: minted}, nil
	}
	if resp := rig.resume(t, map[string]interface{}{"deliver_to": deliverTo}, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("①: %d %q, want 200", resp.Status, errorCode(resp))
	}
	if !boundAtMint {
		t.Fatal("①: the deliver_token was minted after the suspended entry was consumed")
	}
	if mintOpts.Capability.ContentHash != rig.hctx.CallerCapability.ContentHash || mintOpts.DeliverTo == nil {
		t.Fatal("①: the mint's window is not the resumer's presented capability, or it names no deliver_to")
	}
	got := rig.dispatched[0]
	if got.DeliverToken == nil || got.DeliverToken.Capability.ContentHash != minted.ContentHash || got.DeliverTo == nil || got.DeliverTo.URI != inboxURI {
		t.Fatal("①: the dispatch does not present the minted deliver_token with its deliver_to")
	}

	// A mint the dispatcher refuses is the resume's refusal, and consumes nothing.
	rig = setup(t, "/*/*")
	rig.hctx.MintDeliverToken = func(string, ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
		resp, _ := handler.NewErrorResponse(403, "capability_expired", "window ended")
		return handler.DeliverToken{}, resp
	}
	if resp := rig.resume(t, map[string]interface{}{"deliver_to": deliverTo}, draftSuspendedPath); resp.Status != 403 || errorCode(resp) != "capability_expired" {
		t.Fatalf("mint refused: %d %q, want the mint's 403 capability_expired", resp.Status, errorCode(resp))
	}
	if !rig.stillBound() || len(rig.dispatched) != 0 {
		t.Fatal("mint refused: the entry was consumed or the target dispatched")
	}

	// ② beyond the resumer: 403 scope_exceeds_authority, nothing minted or consumed.
	rig = setup(t, "/peer/app/*")
	mintCalled := false
	rig.hctx.MintDeliverToken = func(string, ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
		mintCalled = true
		return handler.DeliverToken{Capability: minted}, nil
	}
	if resp := rig.resume(t, map[string]interface{}{"deliver_to": deliverTo}, draftSuspendedPath); resp.Status != 403 || errorCode(resp) != "scope_exceeds_authority" {
		t.Fatalf("②: %d %q, want 403 scope_exceeds_authority", resp.Status, errorCode(resp))
	}
	if mintCalled || !rig.stillBound() {
		t.Fatal("②: a deliver_to beyond the resumer was minted for, or consumed the entry")
	}

	// No mint wired: refused before the delete.
	rig = setup(t, "/*/*")
	if resp := rig.resume(t, map[string]interface{}{"deliver_to": deliverTo}, draftSuspendedPath); resp.Status != 400 || errorCode(resp) != "missing_deliver_token" {
		t.Fatalf("no mint wired: %d %q, want 400 missing_deliver_token", resp.Status, errorCode(resp))
	}
	if !rig.stillBound() {
		t.Fatal("no mint wired: the entry was consumed")
	}
}

// TestResumeAndAbandonAnswer_R5: resume answers the dispatch's own response;
// abandon answers {abandoned: true, path}, untyped.
func TestResumeAndAbandonAnswer_R5(t *testing.T) {
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	resp := rig.resume(t, nil, draftSuspendedPath)
	if resp.Status != 200 || resp.Result.Type != "primitive/any" || len(resp.Result.Data) != 1 || resp.Result.Data[0] != 0x07 {
		t.Fatalf("resume answered %d %s %x, want the dispatch's own 200 primitive/any 07", resp.Status, resp.Result.Type, resp.Result.Data)
	}

	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	rig.hctx.Resource = &types.ResourceTarget{Targets: []string{draftSuspendedPath}}
	params, _ := entity.NewEntity(types.TypeContinuationAbandonRequest, cbor.RawMessage{0xa0})
	resp, err := NewHandler().Handle(context.Background(), &handler.Request{Path: draftSuspendedPath, Operation: "abandon", Params: params, Context: rig.hctx})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Abandoned bool   `cbor:"abandoned"`
		Path      string `cbor:"path"`
	}
	if err := ecf.Decode(resp.Result.Data, &got); err != nil || resp.Status != 200 || resp.Result.Type != "primitive/any" || !got.Abandoned || got.Path != draftSuspendedPath {
		t.Fatalf("abandon answered %d %s %+v (%v), want 200 primitive/any {abandoned: true, path: %s}", resp.Status, resp.Result.Type, got, err, draftSuspendedPath)
	}
}
