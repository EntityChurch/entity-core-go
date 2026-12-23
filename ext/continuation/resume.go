package continuation

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// --- resume operation (spec §3.7) ---

// handleResume implements the resume operation, as EXTENSION-CONTINUATION
// §3.7 and the resume draft (PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-
// JUDGED-BEFORE-IT-CONSUMES-KEEPS-ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN,
// DRAFT 1 and its Am. 1 §9) state it: the suspended path, then the request
// judged (a deliver_to on another peer's inbox included, Am. 1 §9.1), then
// the entry read and judged against §2.4's type (Am. 1 §9.2); the EXECUTE
// rebuilt with the request's bounds member by member on the suspended chain
// (R2), the resolution merged as §2.1's Merge mode (R3), and a deliver_to's
// token minted (R4). Every refusal is above the delete, so a refused resume
// leaves the entry for a corrected one (R1, Am. 1 §9.4). It answers the
// dispatch's response (R5).
func (h *Handler) handleResume(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Step 1: the suspended path, from the EFFECTIVE set (§5.2): none →
	// 400 path_required, more than one → ambiguous_resource, a pattern →
	// malformed_resource. It was invalid_params for an absent resource.
	path, resp := hctx.ResourceSubject("resume")
	if resp != nil {
		return resp, nil
	}

	// Step 2 (R1): judge the request before any suspended state is read.
	resumeReq, resp := judgeResumeRequest(req.Params)
	if resp != nil {
		return resp, nil
	}
	// CONTINUATION Am. 1 §9.1, §9.5: a deliver_to on an inbox this host does
	// not own has no token this host can mint (§3.6a's premise, now a
	// check). A property of the request, so judged here: before the entry is
	// read (a path holding no entry answers it too, never 404) and before
	// the resumer's authority is.
	if resp := deliverToIsTheHosts(hctx, resumeReq.DeliverTo); resp != nil {
		return resp, nil
	}

	// Step 3: read the suspended entity.
	contentHash, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "no entity at path: "+path)
	}
	suspendedEntity, ok := hctx.Store.Get(contentHash)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "entity not in store")
	}
	if suspendedEntity.Type != types.TypeContinuationSuspended {
		return handler.NewErrorResponse(400, "not_suspended",
			fmt.Sprintf("entity at path is %s, not %s", suspendedEntity.Type, types.TypeContinuationSuspended))
	}
	// CONTINUATION Am. 1 §9.2: an entry whose data does not satisfy §2.4's
	// type is not a suspended continuation, whatever its type name says. A
	// missing chain_id is the case that matters: it is identity (core §3.11),
	// so a fresh one would invent a chain the work never had and let a
	// tree:put writer move work out of its chain.
	suspended, resp := judgeSuspendedEntry(suspendedEntity)
	if resp != nil {
		return resp, nil
	}

	// Step 4 (R2): bounds are the request's member by member, each absent
	// member the peer's default, and the chain is the suspended one's.
	bounds := h.resumeBounds(resumeReq.Bounds, suspended.ChainID)

	// Step 5 (R3): merge the resolution as §2.1's Merge mode.
	params := suspended.Params
	var err error
	if resolutionPresent(resumeReq.Resolution) {
		params, err = shallowMergeResolution(suspended.Params, resumeReq.Resolution)
		if err != nil {
			return handler.NewErrorResponse(400, "invalid_params", err.Error())
		}
	}

	if hctx.Execute == nil {
		return handler.NewErrorResponse(500, "internal_error", "execute function not available")
	}
	paramsEntity, err := entity.NewEntity("primitive/any", params)
	if err != nil {
		return nil, fmt.Errorf("create params entity: %w", err)
	}

	var opts []handler.ExecuteOption
	if suspended.Resource != nil {
		opts = append(opts, handler.WithResource(suspended.Resource))
	}
	opts = append(opts, handler.WithBounds(bounds))
	// Resume is an operator-authorized fresh dispatch — often caused by a
	// chain_depth_exceeded suspension. It MUST root chain_depth at 0, or a
	// resumed chain re-suspends immediately (PROPOSAL-CONTINUATION-BOUNDS-
	// PROPAGATION §7). Fresh operator intent = fresh root, as a fresh external
	// trigger is. The chain id is not reset (R2).
	opts = append(opts, handler.WithChainDepth(0))

	// Core post-0.8.3.25 rev 14 S-15: resume is an operator-authorized fresh
	// dispatch (§3.7), so it runs under the resumer's presented capability —
	// as its level-1 gate and as the dispatched request's caller. Until rev 14
	// it ran under this handler's own grant, which was the whole-store
	// default: any holder of `resume` on a suspended path dispatched its
	// target with the peer's authority. The continuation handler declares no
	// reach of its own. A resume with no presented capability (the peer's own,
	// in-process) is checked against the handler's own grant, which is empty.
	//
	// The resumer's capability is read from hctx.CallerCapability, the
	// capability the resume request presented, and nowhere else: it is what
	// the dispatch presents, what bounds the deliver_to below, and the
	// window its token is minted in (R4).
	resumer := hctx.CallerCapability
	if !hctx.CallerCapability.ContentHash.IsZero() {
		opts = append(opts, handler.WithCapability(resumer), handler.WithCallerCapability(resumer))
	}

	// Step 6 (R4): a deliver_to carries a deliver_token, minted as §3.6 step
	// 4 mints (§3.6a), at the resumer's request and so bounded by the
	// resumer's capability (§6.2 Mints at a caller's request, rules 1-4: core
	// -N Am. 1 §10.5, §10.7 put rule 4 on a result delivery token minted at a
	// caller's request): a delegation caveat of the resumer's chain that forbids it is 403
	// capability_denied (rule 4, ahead of rule 1), beyond the resumer's scope
	// is 403 scope_exceeds_authority. Every refusal the mint can give is
	// decided before the delete, so a refused resume consumes nothing
	// (CONTINUATION Am. 1 §9.4). The peer's own act is the dispatch's
	// explicit state, never the author (B-466).
	if resumeReq.DeliverTo != nil {
		if resp := boundDeliverTo(hctx, resumeReq.DeliverTo, resumer, hctx.PeerOwnAct()); resp != nil {
			return resp, nil
		}
		if hctx.MintDeliverToken == nil {
			return handler.NewErrorResponse(400, "missing_deliver_token",
				"resume deliver_to: this peer wires no deliver_token mint, so the delivery cannot be authorized (CONTINUATION §3.6a)")
		}
		opts = append(opts, handler.WithDeliverTo(resumeReq.DeliverTo))
		token, refused := hctx.MintDeliverToken(suspended.Target, opts...)
		if refused != nil {
			return refused, nil
		}
		opts = append(opts, handler.WithDeliverToken(token))
	}

	// Step 7: every refusal is above this line. Delete the suspended entity.
	// A failed unbind refuses the resume before it dispatches: the suspended
	// entity is still bound, and a second resume must not run it twice.
	if _, _, _, err := hctx.TreeRemove(path, "resume"); err != nil {
		return nil, err
	}
	hctx.Store.Remove(contentHash)

	// R5: resume answers the response of the dispatch it makes.
	return hctx.Execute(ctx, suspended.Target, suspended.Operation, paramsEntity, opts...)
}

// judgeResumeRequest judges params against system/continuation/resume-request
// (§2.6) through every type it names — bounds as system/bounds, deliver_to as
// system/delivery-spec — and a present resolution as a map (R3). Each fault is
// 400 invalid_params: core §5.2's member types stops at params.data, which is
// this handler's to judge.
func judgeResumeRequest(params entity.Entity) (types.ContinuationResumeRequestData, *handler.Response) {
	refuse := func(msg string) (types.ContinuationResumeRequestData, *handler.Response) {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", msg)
		return types.ContinuationResumeRequestData{}, resp
	}
	var rr types.ContinuationResumeRequestData
	if len(params.Data) == 0 {
		return rr, nil
	}
	if !isCBORMap(params.Data) {
		return refuse("resume request is not a map (system/continuation/resume-request)")
	}
	if err := ecf.Decode(params.Data, &rr); err != nil {
		return refuse("resume request does not match system/continuation/resume-request: " + err.Error())
	}
	// A present deliver_to is a system/delivery-spec, whose uri is required.
	if rr.DeliverTo != nil && rr.DeliverTo.URI == "" {
		return refuse("resume request deliver_to has no uri (system/delivery-spec)")
	}
	if resolutionPresent(rr.Resolution) && !isCBORMap(rr.Resolution) {
		return refuse("resolution must be a map (CONTINUATION §2.1 Merge mode)")
	}
	return rr, nil
}

// resumeBounds is R2: each member the request's bounds carries, as carried (a
// present zero is a value); each it does not, the peer's default (core §5.9:
// ttl is this handler's chain seed; go has no budget default, so an absent
// budget stays absent, CONTINUATION Am. 1 §9.6 R-N2); then chain_id is the
// suspended entry's, whatever the request carries (§3.10.5). chain_depth is
// rooted at 0 by the dispatch (WithChainDepth). There is no fallback for an
// entry with no chain_id: judgeSuspendedEntry refused it (Am. 1 §9.2).
func (h *Handler) resumeBounds(requested *types.BoundsData, suspendedChainID string) *types.BoundsData {
	var b types.BoundsData
	if requested != nil {
		b = *requested
	}
	if b.TTL == nil {
		seed := h.chainTTLSeed
		b.TTL = &seed
	}
	b.ChainDepth = nil
	b.ChainID = suspendedChainID
	return &b
}

// suspendedRequired are the members §2.4's system/continuation/suspended
// requires, each with the type it names.
var suspendedRequired = []struct {
	name  string
	check func(cbor.RawMessage) error
}{
	{"target", decodesAs[string]},
	{"operation", decodesAs[string]},
	{"reason", decodesAs[string]},
	{"chain_id", decodesAs[string]},
	{"original_author", decodesAs[hash.Hash]},
	{"suspended_at", decodesAs[uint64]},
}

func decodesAs[T any](raw cbor.RawMessage) error {
	var v T
	return ecf.Decode(raw, &v)
}

// judgeSuspendedEntry is CONTINUATION Am. 1 §9.2's step-3 type test: the
// entry's data satisfies §2.4's type, every required member present with its
// type, or it is 400 not_suspended. A member whose type is wrong, or data that
// is not a map, is the same answer: such an entry is not a suspended
// continuation. Optional members (resource, params) are judged by the decode.
func judgeSuspendedEntry(ent entity.Entity) (types.ContinuationSuspendedData, *handler.Response) {
	refuse := func(msg string) (types.ContinuationSuspendedData, *handler.Response) {
		resp, _ := handler.NewErrorResponse(400, "not_suspended",
			msg+" (CONTINUATION §2.4; the resume draft's Am. 1 §9.2)")
		return types.ContinuationSuspendedData{}, resp
	}
	var members map[string]cbor.RawMessage
	if err := ecf.Decode(ent.Data, &members); err != nil {
		return refuse("the entry's data is not a map: " + err.Error())
	}
	for _, m := range suspendedRequired {
		raw, ok := members[m.name]
		if !ok {
			return refuse("the entry has no " + m.name + ", which system/continuation/suspended requires")
		}
		if err := m.check(raw); err != nil {
			return refuse("the entry's " + m.name + " does not have its declared type: " + err.Error())
		}
	}
	d, err := types.ContinuationSuspendedDataFromEntity(ent)
	if err != nil {
		return refuse("the entry does not decode as system/continuation/suspended: " + err.Error())
	}
	return d, nil
}

// deliverToIsTheHosts is §3.6a's premise as a check (CONTINUATION Am. 1
// §9.1): the host mints a result deliver_token from its own authority over an
// inbox it owns, so a deliver_to whose uri is not in this peer's namespace has
// no token this host can produce, and is refused 400 missing_deliver_token
// (EXTENSION-INBOX §2.3) wherever a deliver_to is taken for a later mint: an
// install and a resume, before anything is stored or consumed and before
// Bounded by the installer reads the caller's authority. No capability makes
// it mintable. A peer-relative uri is in the local namespace (core §1.4).
func deliverToIsTheHosts(hctx *handler.HandlerContext, deliverTo *types.DeliverySpec) *handler.Response {
	if deliverTo == nil {
		return nil
	}
	if capability.ExtractPeer(deliverTo.URI, hctx.LocalPeerID) == hctx.LocalPeerID {
		return nil
	}
	resp, _ := handler.NewErrorResponse(400, "missing_deliver_token",
		"deliver_to "+deliverTo.URI+" is not an inbox this peer owns, so no deliver_token this peer can mint authorizes the delivery; only that inbox's owner can (EXTENSION-CONTINUATION §3.6a, the resume draft's Am. 1 §9.1; EXTENSION-INBOX §2.3)")
	return resp
}

// --- abandon operation (spec §3.8) ---

// handleAbandon implements the abandon operation.
func (h *Handler) handleAbandon(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// The suspended path, from the EFFECTIVE set (§3.8, §5.2): none →
	// 400 path_required, more than one → ambiguous_resource, a pattern →
	// malformed_resource.
	path, resp := hctx.ResourceSubject("abandon")
	if resp != nil {
		return resp, nil
	}

	// Read entity and verify it's a suspended continuation.
	contentHash, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "no entity at path: "+path)
	}
	ent, ok := hctx.Store.Get(contentHash)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "entity not in store")
	}
	if ent.Type != types.TypeContinuationSuspended {
		return handler.NewErrorResponse(400, "not_suspended",
			fmt.Sprintf("entity at path is %s, not %s", ent.Type, types.TypeContinuationSuspended))
	}

	if _, _, _, err := hctx.TreeRemove(path, "abandon"); err != nil {
		return nil, err
	}
	hctx.Store.Remove(contentHash)

	// R5: abandon answers {abandoned: true, path}, untyped (§3.1 declares no
	// output type).
	resultRaw, _ := ecf.Encode(map[string]interface{}{"abandoned": true, "path": path})
	resultEntity, _ := entity.NewEntity("primitive/any", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}
