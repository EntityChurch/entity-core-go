package continuation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// --- install operation (R0/R1 — PROPOSAL-COHERENT-CAPABILITY-AUTHORITY §3) ---

// handleInstall creates a system/continuation (or system/continuation/join)
// entity at the resource-targeted path after running the R1 in-chain
// authorization check (EXTENSION-CONTINUATION §3.1a/§3.2 step 4) on the
// embedded dispatch_capability — the writer must appear as a granter
// anywhere in the cap's authority chain, NOT that the chain roots at the
// writer (a root check is the local sufficient condition only and breaks
// every cross-peer continuation). The continuation entity reaches the
// tree only via this operation; direct tree:put bypasses the validation.
//
// V7 §3.2 path-as-resource: the install path comes from
// EXECUTE.resource.targets[0]. Caller passes a system/continuation or
// system/continuation/join entity directly as params; the handler
// discriminates forward vs join on params.type — one op, two accepted types
// (PROPOSAL-PATH-AS-RESOURCE-HYGIENE).
func (h *Handler) handleInstall(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// The suspended path is drawn from effective_targets (§5.2, 0.8.2.20), never
	// resource.Targets[0]. §3.3's cardinality on the effective set: empty →
	// path_required, >1 → ambiguous_resource, a pattern → malformed_resource.
	installPath, resp := hctx.ResourceSubject("install")
	if resp != nil {
		return resp, nil
	}

	// Discriminate forward vs join on params.type. The continuation entity
	// itself is the params payload — no wrapper.
	var (
		dispatchCap hash.Hash
		// staticTarget is the dispatch target when it is fixed at install
		// (no target_extract), "" when it is resolved only at advance.
		staticTarget string
		// deliverTo is the continuation's deliver_to, bounded below by the
		// installer's capability (§3.6a v1.27).
		deliverTo  *types.DeliverySpec
		contEntity entity.Entity
		// installedJoin is set on the join branch so the §4 completion sweep
		// can start tracking the path — but only AFTER the bind succeeds, so a
		// rejected install never enters the sweep index.
		installedJoin *types.ContinuationJoinData
	)
	switch req.Params.Type {
	case types.TypeContinuation:
		var contData types.ContinuationData
		if err := ecf.Decode(req.Params.Data, &contData); err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"could not decode system/continuation: "+err.Error())
		}
		if contData.Target == "" || contData.Operation == "" {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"forward continuation requires target and operation")
		}
		if contData.DispatchCapability.IsZero() {
			return handler.NewErrorResponse(400, "missing_dispatch_capability",
				"continuation requires dispatch_capability for the deferred dispatch")
		}
		// G1 fail-closed: an unrecognized transform_ops op is rejected at
		// install, never silently skipped at advance (EXTENSION-CONTINUATION
		// §2.2 / §8.1). The op set is closed; unknown ops can't be analyzed
		// for the total/pure/bounded contract, so they must not persist.
		if badOp, ok := firstUnknownTransformOp(contData.ResultTransform); ok {
			return handler.NewErrorResponse(400, "unknown_transform_op",
				"unrecognized transform_ops op: "+badOp)
		}
		// Recognized-op argument-shape validation. EXTENSION-CONTINUATION
		// v1.15 §2.2 pins `400 invalid_transform_args` as the code for
		// the recognized-op-but-bad-args class (currently only
		// `collect_keys` with both `field` and `fields` set).
		if reason, ok := firstInvalidTransformOpArgs(contData.ResultTransform); ok {
			return handler.NewErrorResponse(400, "invalid_transform_args", reason)
		}
		// Merge-mode mutual exclusivity with result_field
		// (PROPOSAL-CONTINUATION-MERGE-ASSEMBLY §3). Both express "what
		// to do with the transformed value"; combining is ambiguous.
		if contData.ResultMerge && contData.ResultField != "" {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"result_merge: true is mutually exclusive with result_field")
		}
		dispatchCap = contData.DispatchCapability
		deliverTo = contData.DeliverTo
		if contData.ResultTransform == nil || contData.ResultTransform.TargetExtract == "" {
			staticTarget = contData.Target
		}
		var err error
		contEntity, err = contData.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "build continuation: "+err.Error())
		}
	case types.TypeContinuationJoin:
		var joinData types.ContinuationJoinData
		if err := ecf.Decode(req.Params.Data, &joinData); err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"could not decode system/continuation/join: "+err.Error())
		}
		if joinData.DispatchCapability.IsZero() {
			return handler.NewErrorResponse(400, "missing_dispatch_capability",
				"continuation requires dispatch_capability for the deferred dispatch")
		}
		// G1 fail-closed, same discipline as unknown_transform_op: an
		// unrecognized on_incomplete is rejected at install rather than
		// silently defaulting to abandon at the deadline. Silently defaulting
		// would turn a typo'd "fire_partial" into a policy the installer did
		// not choose, discovered only when a round is already short.
		if !validOnIncomplete(joinData.OnIncomplete) {
			return handler.NewErrorResponse(400, "invalid_continuation",
				fmt.Sprintf("unrecognized on_incomplete %q: expected %q or %q",
					joinData.OnIncomplete, types.JoinOnIncompleteAbandon, types.JoinOnIncompleteFirePartial))
		}
		// A policy with no deadline can never fire — the round never ends.
		// Reject rather than accept a join whose stated policy is inert.
		if joinData.OnIncomplete != "" && joinData.CompletionDeadlineMs == nil {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"on_incomplete requires completion_deadline_ms — without a deadline no round is ever incomplete")
		}
		// A fresh install starts a fresh round: never inherit a round clock,
		// per-slot statuses, or a round generation from the caller's params. A
		// join installed pre-set to round 500 would silently reject every slot
		// tagged for round 0 (§4.1) until the fan-out caught up.
		joinData.RoundStartedMs = nil
		joinData.ReceivedStatus = nil
		joinData.RoundID = 0
		dispatchCap = joinData.DispatchCapability
		deliverTo = joinData.DeliverTo
		staticTarget = joinData.Target
		installedJoin = &joinData
		var err error
		contEntity, err = joinData.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "build continuation: "+err.Error())
		}
	default:
		return handler.NewErrorResponse(400, "invalid_params",
			"install expects system/continuation or system/continuation/join in params, got "+req.Params.Type)
	}

	// CONTINUATION Am. 1 §9.1 (INSTALL-DELIVER-1): a deliver_to on an inbox
	// this peer does not own has no token this peer can mint at advance, so
	// it is refused 400 missing_deliver_token here, with the request's own
	// bytes: before anything is stored and before Bounded by the installer
	// reads the installer's authority (boundDeliverToByInstaller, below). It
	// was accepted and refused only at each advance, after the install had
	// stored a continuation that could never deliver.
	if resp := deliverToIsTheHosts(hctx, deliverTo); resp != nil {
		return resp, nil
	}

	// Resolve dispatch_capability — it must be CARRIED in this request's
	// included (core §6.5: a capability named only by hash is not presented).
	capEnt, ok := resolveCap(hctx, dispatchCap)
	if !ok {
		return handler.NewErrorResponse(404, "dispatch_capability_not_found",
			"referenced dispatch_capability not carried in the request envelope")
	}

	// R1 in-chain authorization check (EXTENSION-CONTINUATION §3.1a, §3.2
	// step 4): walk the dispatch_capability's authority chain end-to-end and
	// require the writer's identity to appear as a granter ANYWHERE in the
	// chain — not that the chain roots at the writer. CheckCreatorAuthority
	// already implements this (it returns true on the first granter match at
	// any depth). The walker enforces chain reachability before identity
	// matching, so unreachable parents surface as 404 chain_unreachable
	// regardless of whether the writer matches at the leaf. For the local
	// case in-chain ⇔ rooted-at-installer, so local behavior is unchanged;
	// for cross-peer the chain is B-rooted with the installer in-chain as the
	// re-attenuation leaf granter (§4.2 case 3) and this check still passes.
	//
	// The chain and a multi-sig writer's identity are what the request
	// carries, never the store (-41-B G7 DRAFT 6; PROPOSAL-AN-EMBEDDED-
	// CAPABILITY-IS-WHAT-THE-REQUEST-CARRIES E2): with a store arm, a writer
	// naming any parent P learned from 404 against 403 whether this peer
	// holds a chain under P. A second install carries its chain again.
	found, chain, err := capability.CheckCreatorAuthority(capEnt, hctx.AuthorHash, capability.CarriedResolver(hctx.Included), capability.IncludedSignatureResolver(hctx.Included))
	if err != nil {
		if errors.Is(err, ecerrors.ErrChainUnreachable) {
			return handler.NewErrorResponse(404, "chain_unreachable",
				"dispatch_capability authority chain: a link is not carried in the request")
		}
		if errors.Is(err, ecerrors.ErrChainTooDeep) {
			return handler.NewErrorResponse(400, "chain_too_deep",
				"dispatch_capability authority chain exceeds maximum depth")
		}
		return handler.NewErrorResponse(500, "internal_error", "chain walk: "+err.Error())
	}
	if !found {
		// Per proposal §3.2: do NOT persist the chain on rejection — rejected
		// requests must not contribute to local state.
		return handler.NewErrorResponse(403, "embedded_cap_unauthorized",
			"writer identity not in dispatch_capability authority chain")
	}

	// A dispatch_capability is the authority of the principal who armed it
	// (core §6.8, first row: "a standing capability a principal armed").
	// Being a granter somewhere in its chain, above, is not that: a token
	// granted to a third party is readable by anyone and names the armer as
	// an upstream granter whenever the armer delegated to that party. So the
	// leaf is the armer's own, or the armer granted it to this peer, at
	// every target (arch A-25o-2).
	if resp := armersOwnDispatchCapability(hctx, capEnt); resp != nil {
		return resp, nil
	}

	// A continuation whose target is fixed at install and is this peer's own
	// is verified here too, as its every advance will be (§3.6 step 5, §4.2:
	// the dispatch layer's verify_request): the in-chain check above says
	// only that the writer is a granter, not that anything this peer
	// conferred stands behind the chain (G-A4). Refusing now is what §4.2
	// asks of a statically-determinable target; a remote one is B's to
	// verify, and a target resolved at advance is verified at advance. Not
	// "not yet valid" — that heals — and never instead of the advance check,
	// because a chain can expire or be revoked after this.
	if staticTarget != "" && capability.ExtractPeer(staticTarget, hctx.LocalPeerID) == hctx.LocalPeerID {
		if resp := verifyLocalDispatchAuthority(hctx, capEnt, chain); resp != nil {
			return resp, nil
		}
	}

	// §3.6a v1.27 [MUST]: the result deliver_token this peer will mint for
	// deliver_to is attenuated from the installer's presented capability, and a
	// deliver_to beyond it is refused 403 scope_exceeds_authority. The token
	// grants a delivery into this peer's own inbox, and the inbox advances
	// whatever continuation it finds where it receives, so without this an
	// installer chooses any inbox path here and this peer's authority writes
	// it (G-A5). Bounded here, where the installer's capability is presented;
	// the mint itself runs at advance, long after.
	// The peer's own act is the dispatch's explicit state (B-466; -F F17),
	// never the author: a sub-dispatch's author defaults to this peer.
	if deliverTo != nil {
		// CONTINUATION resume draft Am. 2 §10.2 (INSTALL-CAVEAT-1; py
		// SA-PY-178) as Am. 3 §11 rules it: every advance mints the
		// deliver_token as a child of the dispatch_capability (§3.6b; -N Am.
		// 2 reading (e)), so -N rule 4 runs here on that chain, the result
		// deliver_token in the child's place. A chain that denies a child
		// would refuse every advance where the caller never sees it; it is
		// refused now, 403 capability_denied, before anything is kept or
		// stored. The chain is resolved exactly as the advance's mint
		// resolves it (the request's included, then what this peer holds,
		// following a root's minted_under: deliverTokenCarry), every install
		// with a deliver_to is judged, the peer's own included, and it is
		// judged before Bounded by the installer, so a pattern deliver_to
		// under a denying chain is capability_denied. Until 2026-12-10 go
		// read the request's included alone, and after the bound.
		if _, err := hctx.MintCaveats(capEnt, uint64(time.Now().UnixMilli())); err != nil {
			return handler.NewErrorResponse(403, "capability_denied",
				"deliver_to "+deliverTo.URI+": every advance mints its deliver_token as a child of the dispatch_capability, and a delegation caveat of that chain forbids one (core §6.2 Mints at a caller's request, rule 4; EXTENSION-CONTINUATION §3.6b): "+err.Error())
		}
		if resp := boundDeliverToByInstaller(hctx, deliverTo); resp != nil {
			return resp, nil
		}
	}

	// The deferred dispatch verifies this chain long after this request, so
	// install keeps what that verification reads (companion DRAFT 4 item 20,
	// §3.2 step 5 is the model): every link, the system/peer entities they
	// name, and each link's granter signatures through keep. Not on rejection
	// (above): a refused request contributes nothing to local state.
	//
	// The chain is retained under this continuation's generation: its install
	// path and its dispatch_capability (companion DRAFT 9 item 6), before the
	// continuation is bound. Its authority ends when the continuation does —
	// exhaustion, abandon — or when any write unbinds or replaces it. An
	// install over a bound path ends the replaced continuation's generation
	// once this binding commits (a link both chains hold stays held); if this
	// install fails first, its own generation ends and the continuation
	// already bound holds what it held.
	authority, ok := handler.BoundAuthority(contEntity)
	if !ok {
		return handler.NewErrorResponse(500, "internal_error", "continuation names no dispatch_capability")
	}
	retention, err := hctx.BeginBoundRetention(installPath, authority)
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	defer retention.Abandon()
	if err := hctx.KeepChain(chain, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep dispatch_capability chain: "+err.Error())
	}

	// Persist continuation entity and write to tree.
	contHash, err := hctx.Store.Put(contEntity)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "store continuation: "+err.Error())
	}
	if _, err := hctx.TreeSet(installPath, contHash, "install"); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind continuation: "+err.Error())
	}
	if err := retention.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the replaced continuation's chain: "+err.Error())
	}
	if installedJoin != nil {
		h.noteJoinPath(installPath, *installedJoin)
	}

	return handler.NewResponse(200, types.TypeContinuationInstallResult,
		types.ContinuationInstallResultData{Path: installPath})
}

// boundDeliverToByInstaller is §6.2 Mints at a caller's request on the
// deliver_token a continuation's deliver_to will have this peer mint (§3.6a
// Bounded by the installer, which is core -N's rules 1-4: -N Am. 1 §10.7):
// rule 4 first, a delegation caveat of the installer's chain that forbids a
// child is 403 capability_denied; then rule 1, its one grant (the
// dispatcher's DeliverTokenGrant, so the bound is the mint) is within the
// authority the install runs under (handler.ActAuthority: the installer's
// presented capability, else a sub-dispatching handler's own grant), by the
// `request` subset relation (capability.WithinCaller). The peer's own act is
// not bounded, and an act at no authority is refused. Another peer's inbox
// never reaches here: deliverToIsTheHosts refused it (CONTINUATION Am. 1
// §9.1). A deliver_to the dispatcher would not mint for for another reason
// (no handler serves it) is not bounded here: the mint refuses it at advance.
func boundDeliverToByInstaller(hctx *handler.HandlerContext, deliverTo *types.DeliverySpec) *handler.Response {
	authority, own := hctx.ActAuthority()
	return boundDeliverTo(hctx, deliverTo, authority, own)
}

// boundDeliverTo is boundDeliverToByInstaller's rule against a named
// authority: own is the peer's own act, which is not bounded; a zero
// authority otherwise has none and is refused.
func boundDeliverTo(hctx *handler.HandlerContext, deliverTo *types.DeliverySpec, authority entity.Entity, own bool) *handler.Response {
	refuse := func(msg string) *handler.Response {
		resp, _ := handler.NewErrorResponse(403, "scope_exceeds_authority", msg)
		return resp
	}
	// §3.6a scope [MUST]: the token names one path and one operation, so a
	// deliver_to carrying a `*` asks for a pattern no installer can be
	// bounded to; refused at install as well as at the mint (B-9).
	if strings.Contains(deliverTo.URI, "*") || strings.Contains(deliverTo.EffectiveOperation(), "*") {
		return refuse("deliver_to " + deliverTo.URI + " " + deliverTo.EffectiveOperation() + " names a pattern; its deliver_token must name one path and one operation (EXTENSION-CONTINUATION §3.6a)")
	}
	if own {
		return nil
	}
	if authority.ContentHash.IsZero() {
		resp, _ := handler.NewErrorResponse(403, "capability_denied",
			"deliver_to: no authority to bound its deliver_token under — not a caller's request, not a handler's own sub-dispatch, and not the peer's own act (B-466)")
		return resp
	}
	// Rule 4, ahead of rule 1 (core -N N1, Am. 1 §10.5: a mint at a caller's
	// request stands as a child of the caller's presented leaf, whichever
	// handler makes it). The token always carries one grant, so the
	// empty-grants exemption never applies. What the token carries (the
	// depth that remains, the ttl clamp) is the mint's: mintDeliverToken.
	if _, err := hctx.MintCaveats(authority, uint64(time.Now().UnixMilli())); err != nil {
		resp, _ := handler.NewErrorResponse(403, "capability_denied",
			"deliver_to "+deliverTo.URI+": the deliver_token minted for it would stand as a child of the caller's capability, and a delegation caveat of that chain forbids one (core §6.2 Mints at a caller's request, rule 4; EXTENSION-CONTINUATION §3.6a Bounded by the installer): "+err.Error())
		return resp
	}
	if hctx.DeliverTokenGrant == nil {
		return refuse("deliver_to cannot be bounded by the installer's capability here: no deliver_token scope is wired")
	}
	grant, err := hctx.DeliverTokenGrant(deliverTo)
	if err != nil {
		return nil
	}
	frame, err := hctx.AuthorityFrame(authority)
	if err != nil {
		return refuse("the installer's capability does not resolve to a granter: " + err.Error())
	}
	if err := capability.WithinCaller([]types.GrantEntry{grant}, authority, frame, hctx.LocalPeerID); err != nil {
		return refuse("deliver_to " + deliverTo.URI + " " + deliverTo.EffectiveOperation() + " is beyond the installer's capability (EXTENSION-CONTINUATION §3.6a): " + err.Error())
	}
	return nil
}

// armersOwnDispatchCapability admits a dispatch_capability whose leaf is
// granted to the armer, or granted to this peer by the armer, and refuses
// any other 403 capability_denied.
func armersOwnDispatchCapability(hctx *handler.HandlerContext, capEnt entity.Entity) *handler.Response {
	data, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil {
		resp, _ := handler.NewErrorResponse(403, "capability_denied", "dispatch_capability does not decode: "+err.Error())
		return resp
	}
	if data.Grantee == hctx.AuthorHash {
		return nil
	}
	if granter, single := data.Granter.SingleHash(); single && data.Grantee == hctx.LocalIdentityHash && granter == hctx.AuthorHash {
		return nil
	}
	resp, _ := handler.NewErrorResponse(403, "capability_denied",
		"dispatch_capability is granted to neither the armer nor, by the armer, this peer")
	return resp
}

// verifyLocalDispatchAuthority runs verify_request's steps on a
// dispatch_capability this peer will itself verify at every advance: the
// chain (every link's signature, attenuation, a root this peer recognizes),
// expiry, revocation (ENTITY-CORE-PROTOCOL §5.2, §5.1). Its input is what
// this request carries plus what this peer already holds for the chain, the
// same entities the advance will bundle (capability.CollectChainBundle).
func verifyLocalDispatchAuthority(hctx *handler.HandlerContext, capEnt entity.Entity, chain []entity.Entity) *handler.Response {
	in := make(map[hash.Hash]entity.Entity, len(hctx.Included)+len(chain)*3)
	for h, e := range hctx.Included {
		if e.ContentHash == h {
			in[h] = e
		}
	}
	if held, err := capability.CollectChainBundle(capEnt, hctx.Store, hctx.LocationIndex); err == nil {
		for h, e := range held {
			in[h] = e
		}
	}
	for _, link := range chain {
		in[link.ContentHash] = link
		data, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			continue
		}
		ids := []hash.Hash{data.Grantee}
		if g, single := data.Granter.SingleHash(); single {
			ids = append(ids, g)
		} else if mg, ok := data.Granter.Multi(); ok {
			ids = append(ids, mg.Signers...)
		}
		for _, id := range ids {
			if _, ok := in[id]; ok || id.IsZero() {
				continue
			}
			if e, ok := hctx.Store.Get(id); ok {
				in[id] = e
			}
		}
	}
	reply := func(code string, err error) *handler.Response {
		resp, _ := handler.NewErrorResponse(403, code, "dispatch_capability does not verify: "+err.Error())
		return resp
	}
	if err := capability.VerifyChainStructure(capEnt, in, hctx.LocalPeerID); err != nil {
		return reply("capability_denied", err)
	}
	if err := capability.ChainValidity(capEnt, in); err != nil && errors.Is(err, ecerrors.ErrCapabilityExpired) {
		return reply("capability_expired", err)
	}
	if capability.IsRevoked(capEnt, capability.RevocationContext{
		ContentStore:  hctx.Store,
		LocationIndex: hctx.LocationIndex,
		Included:      in,
	}) {
		resp, _ := handler.NewErrorResponse(403, "capability_revoked", "dispatch_capability revoked")
		return resp
	}
	// Root trust's record half (core -K K2): rooted here, so recorded here —
	// its own step after revocation (-K DRAFT 3 §3.3).
	if err := capability.IssuedHere(capEnt, in, hctx.Store, hctx.LocationIndex); err != nil {
		return reply("capability_denied", err)
	}
	return nil
}

// resolveCap admits the dispatch_capability only when it is CARRIED in this
// request: an entry of the envelope's included whose content hash the peer
// computed is the named hash. Never the content store. Core §6.5 ("a
// capability that is not carried and is named only by hash is not
// presented") as restated by -L L5, and A-67 DRAFT 2 §4 row "CONTINUATION
// §1.1, §3.2 step 4" (first pass, DRAFT 3 §12.1): a held capability that is
// not carried answers exactly as a hash not held, 404
// dispatch_capability_not_found, before the chain walk, so neither the
// install (writer in its chain) nor 403 embedded_cap_unauthorized (writer
// not in it) tells the caller what the peer holds.
func resolveCap(hctx *handler.HandlerContext, h hash.Hash) (entity.Entity, bool) {
	ent, ok := hctx.Included[h]
	if !ok || ent.ContentHash != h {
		return entity.Entity{}, false
	}
	return ent, true
}

// continuationEffect names the declared effect that retains a continuation's
// dispatch_capability chain: the continuation at its install path, in
// canonical form, so install and the end event name it the same way.
func continuationEffect(hctx *handler.HandlerContext, path string) string {
	return store.EffectAt("continuation", capability.Canonicalize(path, hctx.LocalPeerID))
}
