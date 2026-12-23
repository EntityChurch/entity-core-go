package identity

import (
	"context"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// configureWriter abstracts the difference between L0 startup writes
// (direct cs.Put + li.Set) and dispatch-time writes (hctx.Store.Put +
// hctx.TreeSet, which propagates MutationContext to sync hooks).
type configureWriter interface {
	put(ent entity.Entity, path, op string) (hash.Hash, error)
	remove(path, op string) (hash.Hash, bool, error)
	// retention begins peer_config's retention generation for authority:
	// configure is the record's validating operation on every road, and
	// leaves the same proof on each (binding-admits Am. 9 §22.1, §22.2).
	retention(authority string) (*handler.BoundRetention, error)
}

type startupWriter struct {
	cs   store.ContentStore
	li   store.LocationIndex
	self crypto.PeerID
}

func (w *startupWriter) retention(authority string) (*handler.BoundRetention, error) {
	return handler.BeginBoundRetentionIn(w.cs, w.li, w.self, identityPeerConfigPath, authority)
}

func (w *hctxWriter) retention(authority string) (*handler.BoundRetention, error) {
	return w.hctx.BeginBoundRetention(identityPeerConfigPath, authority)
}

func (w *startupWriter) put(ent entity.Entity, path, op string) (hash.Hash, error) {
	h, err := w.cs.Put(ent)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("put %s: %w", path, err)
	}
	if err := w.li.Set(path, h); err != nil {
		return hash.Hash{}, fmt.Errorf("bind %s: %w", path, err)
	}
	return h, nil
}

func (w *startupWriter) remove(path, op string) (hash.Hash, bool, error) {
	return w.li.Remove(path)
}

type hctxWriter struct {
	hctx  *handler.HandlerContext
	local hash.Hash // this peer's identity hash
}

func (w *hctxWriter) put(ent entity.Entity, path, op string) (hash.Hash, error) {
	h, err := w.hctx.Store.Put(ent)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("put %s: %w", path, err)
	}
	if _, err := w.hctx.TreeSet(path, h, op); err != nil {
		return hash.Hash{}, fmt.Errorf("bind %s: %w", path, err)
	}
	return h, nil
}

func (w *hctxWriter) remove(path, op string) (hash.Hash, bool, error) {
	h, ok, _, err := w.hctx.TreeRemove(path, op)
	return h, ok, err
}

// Startup is the L0 entry point for the first configure on a fresh peer
// (§6.9, §12.5). Runs configure logic directly against the peer's store
// and location index without dispatch authorization — peer-owner authority,
// since no peer-config or peer→controller cap exists yet.
//
// Conformance is observable via post-state, not wire trace: after Startup
// returns successfully, the tree contains peer-config and one local peer→
// controller cap per live top-level controller cert.
//
// Terminology note (PI-7 Rev 3 disambiguation): "Startup" here is the
// identity-layer authority-bootstrapping period (when no cap chain is yet
// provisioned) — DISTINCT from V7's "bootstrap types" terminology (V7 §2,
// the type-registration table loaded at peer instantiation). The two
// concepts overlap in time (both happen at peer initialization) but
// address different surfaces: V7 bootstrap types are the type-system
// foundation; identity startup is the authority-chain provisioning period.
// V7's "bootstrap types" terminology is slated for future cleanup but is
// out of scope for this round.
// self is the peer whose store this is: the namespace peer_config's proof
// is named in, which every later reader of the record checks (loadPeerConfig).
// It is the peer's ID, not the identity keypair's.
func Startup(
	ctx context.Context,
	cs store.ContentStore,
	li store.LocationIndex,
	self crypto.PeerID,
	att *attestation.Handler,
	q *quorum.Handler,
	kp crypto.Keypair,
	localIdentity entity.Entity,
	req types.IdentityConfigureRequestData,
) (types.IdentityConfigureResultData, error) {
	w := &startupWriter{cs: cs, li: li, self: self}
	return runConfigure(ctx, cs, li, w.self, w, att, q, kp, localIdentity, req, nil)
}

// callerRequest marks a configure at a caller's request (core §6.2 *Mints at
// a caller's request*): phase 3 bounds it by the caller's presented
// capability, and peer_config records the link (IDENTITY repair set §7.6).
// Nil for the peer's own act (Startup, §6.0f).
type callerRequest struct {
	hctx *handler.HandlerContext
	// authority is what the configure runs under (handler.ActAuthority):
	// the caller's capability, or a sub-dispatching handler's own grant.
	authority entity.Entity
}

// handleConfigure is the post-startup dispatch path (§6.1). The
// dispatcher authorizes the call via the caller's local peer→controller
// cap; this method runs the same configure logic that Startup runs but
// writes through hctx so sync hooks observe the changes.
func (h *Handler) handleConfigure(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	att, q, errResp := h.substrate()
	if errResp != nil {
		return errResp, nil
	}
	kp, identityEnt, errResp := h.authority()
	if errResp != nil {
		return errResp, nil
	}

	var params types.IdentityConfigureRequestData
	if err := ecf.Decode(req.Params.Data, &params); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode configure-request: "+err.Error())
	}

	// IDENTITY §6.0a phase 3 bounds a configure at a caller's request; the
	// check runs there, after phases 1 and 2 (arch ROUTING-2026-11-07-b Q1:
	// a beyond-authority configure naming a missing quorum is 404
	// quorum_not_found). Until cut B go checked it before phase 1.
	// Which authority is the dispatch's explicit state (B-466; -F F17), never
	// the author: a sub-dispatch's author defaults to this peer.
	var caller *callerRequest
	if authority, own := hctx.ActAuthority(); !own {
		if authority.ContentHash.IsZero() {
			return handler.NewErrorResponse(403, "capability_denied",
				"configure: no authority to bound peer_config under — not a caller's request, not a handler's own sub-dispatch, and not the peer's own act (B-466)")
		}
		caller = &callerRequest{hctx: hctx, authority: authority}
	}
	w := &hctxWriter{hctx: hctx, local: identityEnt.ContentHash}
	result, err := runConfigure(ctx, hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, w, att, q, kp, identityEnt, params, caller)
	if err != nil {
		return errorFromConfigureErr(err)
	}
	return handler.NewResponse(200, types.TypeIdentityConfigureResult, result)
}

// runConfigure implements §6.1 configure semantics in the 5-phase ordered
// pseudocode of PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-2 (Rev 3). Phases
// execute in order; failure at phase N short-circuits subsequent phases.
//
//	Phase 1: validate_inputs (purely structural)
//	Phase 2: enumerate live, verified controller certs + binding-chain liveness check
//	Phase 4: issue_local_caps
//	Phase 5: register_bindings (persist peer_config)
//
// Phase 3 is removed (companion DRAFT 12 item 36): its check moved into
// phase 2, and 403 controller_invalid is retired. The numbering is kept so
// the phases still match §6.0a's names.
//
// Empty bindings is a valid configure shape — phase 1 passes, phases 2 and
// 4 execute (caps issued for verified live controllers), phase 5 persists
// peer_config with bindings: [].
func runConfigure(
	ctx context.Context,
	cs store.ContentStore,
	li store.LocationIndex, self crypto.PeerID,
	w configureWriter,
	att *attestation.Handler,
	q *quorum.Handler,
	kp crypto.Keypair,
	localIdentity entity.Entity,
	params types.IdentityConfigureRequestData,
	caller *callerRequest,
) (types.IdentityConfigureResultData, error) {
	// Phase 1: validate_inputs (structural — does NOT reference phase 2 output).
	if !quorum.IsQuorumID(cs, li, params.TrustsQuorum) {
		return zeroResult(), &configureErr{code: 404, kind: "quorum_not_found",
			msg: "quorum entity not found: " + params.TrustsQuorum.String()}
	}
	for i, b := range params.Bindings {
		if err := validateBindingStructure(cs, b); err != nil {
			if ce, ok := err.(*configureErr); ok {
				ce.msg = fmt.Sprintf("bindings[%d]: %s", i, ce.msg)
				return zeroResult(), ce
			}
			return zeroResult(), err
		}
	}

	// Phase 2: enumerate live, verified controllers, then post-enumeration
	// binding-liveness check (per Rev 3 phase-ordering fix). A cert that does
	// not verify is not a controller: it is ignored, never fatal, and a
	// binding that chains to it gets 400 binding_controller_not_live
	// (companion DRAFT 12 item 36).
	// No live controller is not an error (companion DRAFT 10 item 28):
	// phases 3 and 4 then do nothing, and configure answers 200 with
	// caps: [] and persists peer_config. A binding still needs its
	// controller live (400 binding_controller_not_live, below).
	live := enumerateLiveControllerCerts(cs, li, self, att.Index(), q, params.TrustsQuorum)
	for i, b := range params.Bindings {
		if err := validateBindingControllerLive(cs, att.Index(), b, live); err != nil {
			if ce, ok := err.(*configureErr); ok {
				ce.msg = fmt.Sprintf("bindings[%d]: %s", i, ce.msg)
				return zeroResult(), ce
			}
			return zeroResult(), err
		}
	}

	// Phase 3 bound (§6.0a, IDENTITY repair set §7.6): at a caller's request
	// controller_grants are within the presented capability (S-15 rule 1),
	// and peer_config is the stored authority — it records minted_under and
	// an expires_at no later than the caller's (rules 2 and 3). The caller's
	// chain is kept under peer_config's retention so every later mint that
	// reads the record can check the link (§6.3's arrival mints included).
	// The controller caps carry neither parent nor minted_under: each is this
	// peer's grant to its controller, expiring no later than the record.
	var expiresAt *uint64
	var mintedUnder *hash.Hash
	if caller != nil {
		hctx := caller.hctx
		// Core -N rule 4: a controller cap is a token this peer mints on
		// the caller's behalf, so the record is judged as a delegation from
		// the authority configure runs under, before scope: a caveat of its
		// chain that forbids a child refuses 403 capability_denied. Empty
		// controller_grants pass nothing on and are never refused (N-e).
		// The caps minted under the record carry the depth that remains
		// (grantController, through the record's minted_under).
		if len(params.ControllerGrants) > 0 {
			if _, cerr := hctx.MintCaveats(caller.authority, nowMillis()); cerr != nil {
				return zeroResult(), &configureErr{code: 403, kind: "capability_denied", msg: "configure: " + cerr.Error()}
			}
		}
		frame, ferr := hctx.AuthorityFrame(caller.authority)
		if ferr != nil {
			return zeroResult(), &configureErr{code: 403, kind: "scope_exceeds_authority",
				msg: "the authority configure runs under does not resolve to a granter (S-15): " + ferr.Error()}
		}
		if err := capability.WithinCaller(params.ControllerGrants, caller.authority, frame, hctx.LocalPeerID); err != nil {
			return zeroResult(), &configureErr{code: 403, kind: "scope_exceeds_authority",
				msg: "controller_grants must be within the authority configure runs under (S-15): " + err.Error()}
		}
		bound, err := capability.BoundFromCaller(caller.authority)
		if errors.Is(err, ecerrors.ErrCapabilityExpired) {
			return zeroResult(), &configureErr{code: 403, kind: "capability_expired", msg: err.Error()}
		}
		if err != nil {
			return zeroResult(), &configureErr{code: 403, kind: "scope_exceeds_authority", msg: err.Error()}
		}
		// Core §6.2 Mints at a caller's request rule 2 (-N Am. 3 §12): a
		// controller cap this configure mints now stands under the caller's
		// chain, and rule 4's clamp does not exempt it. Left with no lifetime
		// — a chain carrying max_delegation_ttl 0 — the mint is refused
		// before configure's first write. The refusal turns on the request
		// alone, never on whether a controller is live yet (ROLE Am. 1 §8.4,
		// R3's rule: nothing the record stores could ever be used). Unlike
		// the depth denial above, empty controller_grants do not escape it:
		// a controller cap is minted per controller whatever its grants, and
		// none can have a lifetime under this chain.
		{
			now := nowMillis()
			carry, _ := hctx.MintCaveats(caller.authority, now)
			if exp := carry.ClampExpiry(now, bound.ExpiresAt); exp != nil && *exp <= now {
				return zeroResult(), &configureErr{code: 403, kind: "capability_expired",
					msg: "configure: the caller's chain leaves every controller capability this record would mint no lifetime (expires_at not later than created_at): a peer never stores a grant that is already empty (§6.2 rule 2)"}
			}
		}
		expiresAt, mintedUnder = bound.ExpiresAt, &bound.MintedUnder
	}

	// The record, built before anything is minted so its retention
	// generation can be begun first. peer_config arms the arrival mints
	// (controller caps under controller_grants, agent recognition under
	// trusts_quorum) only where a generation under PeerConfigAuthority(this
	// record) is held, and only configure begins one (binding-admits Am. 9
	// §22.2, the IDENTITY row). Both roads leave it: the peer's own act is
	// made by the same validating operation and leaves the same proof, and
	// no record arms because minted_under is absent (§20.1). The generation
	// holds the record itself, and at a caller's request the caller's chain
	// too (§7.6 rule 3).
	pc := types.IdentityPeerConfigData{
		TrustsQuorum:     params.TrustsQuorum,
		ControllerGrants: params.ControllerGrants,
		Bindings:         params.Bindings,
		ExpiresAt:        expiresAt,
		MintedUnder:      mintedUnder,
	}
	pcEnt, err := pc.ToEntity()
	if err != nil {
		return zeroResult(), &configureErr{code: 500, kind: "internal_error", msg: err.Error()}
	}
	retention, err := w.retention(capability.PeerConfigAuthority(pcEnt.ContentHash))
	if err != nil {
		return zeroResult(), &configureErr{code: 500, kind: "internal_error", msg: err.Error()}
	}
	defer retention.Abandon()
	if err := store.Retain(store.DurableContent(cs), pcEnt.ContentHash, retention.Effect()); err != nil {
		return zeroResult(), &configureErr{code: 500, kind: "internal_error",
			msg: "failed to begin peer_config's retention (binding-admits §22.2): " + err.Error()}
	}
	if caller != nil {
		if err := caller.hctx.KeepCapability(caller.authority, retention.Effect()); err != nil {
			return zeroResult(), &configureErr{code: 500, kind: "internal_error",
				msg: "failed to persist the caller's capability chain (§7.6 rule 3): " + err.Error()}
		}
	}

	// Phase 4: issue one local peer→controller cap per distinct verified
	// controller key (PI-9 cap path + PI-10 sibling signature). `live` carries
	// one entry per attestation, so a K-of-N quorum produces K entries that
	// share the same Attested key; without dedupe Phase 4 mints K caps all
	// bound at localPeerToControllerCapPath(controllerKey), only the last
	// survives in the location index, and the prior K-1 caps + their
	// signatures orphan in the content store on every restart. Caps are
	// issued BEFORE peer-config so a phase-4 failure leaves no peer-config
	// persisted.
	// Each cap is indexed under the record's link (repair set §7.9 rule 1),
	// and its entry keeps the caller's chain retained past this record.
	var keep func(effect string) error
	if caller != nil {
		keep = func(effect string) error { return caller.hctx.KeepCapability(caller.authority, effect) }
	}
	seen := make(map[hash.Hash]struct{}, len(live.heads))
	caps := make([]hash.Hash, 0, len(live.heads))
	for _, c := range live.heads {
		controllerKey := c.ref.Data.Attested
		if _, dup := seen[controllerKey]; dup {
			continue
		}
		seen[controllerKey] = struct{}{}
		capHash, err := grantController(w, cs, li, localIdentity, controllerKey, params.ControllerGrants,
			controllerCapExpiry(expiresAt, live, controllerKey), mintedUnder, keep,
			func(cap types.CapabilityTokenData) (hash.Hash, error) {
				return issueLocalPeerToControllerCap(w, kp, localIdentity, cap)
			})
		if err != nil {
			return zeroResult(), &configureErr{code: 500, kind: "internal_error", msg: err.Error()}
		}
		caps = append(caps, capHash)
	}

	// Phase 5: register_bindings — persist peer-config last.
	if _, err := w.put(pcEnt, identityPeerConfigPath, "configure-peer-config"); err != nil {
		return zeroResult(), &configureErr{code: 500, kind: "storage_error", msg: err.Error()}
	}
	if err := retention.Bound(); err != nil {
		return zeroResult(), &configureErr{code: 500, kind: "internal_error", msg: err.Error()}
	}

	return types.IdentityConfigureResultData{
		PeerConfigPath:            identityPeerConfigPath,
		LocalPeerToControllerCaps: caps,
	}, nil
}

// enumerateLiveControllerCerts is §6.0a phase 2 under quorumID: the holders
// of controller (repair set §7.12), each a top-level controller cert, a
// recovery of one, or a handoff descending from either, verified, live and
// not ended. A candidate is kept only if identity's admissible holds for it
// and it is live under that admissible (companion DRAFT 12 items 35–36): one
// unsigned controller cert under the trusted quorum is not a controller, and
// denies nothing. A retired or recovered statement is not live (§5.1, §4.5,
// companion DRAFT 16 item 57). Until cut G it read Q's own statements only,
// so a handoff's new key was never a controller here.
func enumerateLiveControllerCerts(
	cs store.ContentStore,
	li store.LocationIndex, self crypto.PeerID,
	ix *attestation.Index,
	q *quorum.Handler,
	quorumID hash.Hash,
) roads {
	return controllerHolders(cs, li, self, ix, q, quorumID)
}

// validateBindingStructure runs PI-2 phase-1 binding checks: non-zero
// hashes, attestations resolve, kind/function shape matches expected.
// Pure structural — does NOT reference phase 2 enumeration output.
//
// Per §6.1: handle_cert MUST be function=controller (3-key default) or
// function=identifier (4-key advanced); agent_cert MUST be function=agent.
func validateBindingStructure(cs store.ContentStore, b types.IdentityBindingData) error {
	if b.HandleCert.IsZero() {
		return &configureErr{code: 400, kind: "binding_missing_handle_cert",
			msg: "binding.handle_cert is required"}
	}
	if b.AgentCert.IsZero() {
		return &configureErr{code: 400, kind: "binding_missing_agent_cert",
			msg: "binding.agent_cert is required"}
	}
	handleRef, err := loadAttestationRef(cs, b.HandleCert)
	if err != nil {
		return &configureErr{code: 404, kind: "binding_cert_not_found",
			msg: "handle_cert: " + err.Error()}
	}
	if handleRef.Data.Kind() != types.KindIdentityCert {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "handle_cert is not an identity-cert"}
	}
	var handleProps types.IdentityCertProperties
	if err := types.DecodeProperties(handleRef.Data.Properties, &handleProps); err != nil {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "handle_cert properties decode: " + err.Error()}
	}
	if handleProps.Function != types.FunctionController && handleProps.Function != types.FunctionIdentifier {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "handle_cert function must be controller or identifier, got " + handleProps.Function}
	}
	agentRef, err := loadAttestationRef(cs, b.AgentCert)
	if err != nil {
		return &configureErr{code: 404, kind: "binding_cert_not_found",
			msg: "agent_cert: " + err.Error()}
	}
	if agentRef.Data.Kind() != types.KindIdentityCert {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "agent_cert is not an identity-cert"}
	}
	var agentProps types.IdentityCertProperties
	if err := types.DecodeProperties(agentRef.Data.Properties, &agentProps); err != nil {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "agent_cert properties decode: " + err.Error()}
	}
	if agentProps.Function != types.FunctionAgent {
		return &configureErr{code: 400, kind: "binding_cert_wrong_kind",
			msg: "agent_cert function must be agent, got " + agentProps.Function}
	}
	return nil
}

// validateBindingControllerLive runs PI-2 phase-2 post-enumeration check:
// the binding's agent_cert must chain (via attesting) to a controller on a
// live road. Prevents bindings to retired controllers. A link counts: a
// handoff leaves the certs its old key signed verifying through the cert it
// rotated (§4.3).
func validateBindingControllerLive(
	cs store.ContentStore,
	ix *attestation.Index,
	b types.IdentityBindingData,
	live roads,
) error {
	agentRef, err := loadAttestationRef(cs, b.AgentCert)
	if err != nil {
		// Phase 1 should have caught this; defensive only.
		return &configureErr{code: 404, kind: "binding_cert_not_found",
			msg: "agent_cert: " + err.Error()}
	}
	liveSet := live.counted
	// Direct attesting may already point at a live controller (3-key default).
	if _, ok := liveSet[agentRef.Data.Attesting]; ok {
		return nil
	}
	// Sub-controller chain: walk back via attesting. Per spec §5.1
	// "multi-context peers note", we need a custom find that filters by
	// THIS configure's liveSet — DefaultFindAuthorizing's deterministic
	// tie-break can pick a live cert from a different quorum (different
	// identity context) when the same peer is authorized under multiple
	// quorums. We want the cert whose hash is in OUR liveSet.
	if findCertInLiveSetByChain(cs, ix, agentRef.Data.Attesting, liveSet, attestation.DefaultMaxChainDepth) {
		return nil
	}
	return &configureErr{code: 400, kind: "binding_controller_not_live",
		msg: "agent_cert.attesting does not chain to any live controller in the trusted quorum"}
}

// findCertInLiveSetByChain walks attestations targeting peerHash looking
// for one whose hash is in liveSet, then recursively walks each candidate's
// own attesting chain (sub-controller path). Returns true if any path
// terminates in liveSet within maxDepth. Filters by current-context
// liveSet to avoid the "multi-context peers" pitfall: the same peer may
// be authorized under multiple unrelated quorums, and only the cert in
// THIS configure's liveSet is the right authorizing edge.
func findCertInLiveSetByChain(cs store.ContentStore, ix *attestation.Index, peerHash hash.Hash, liveSet map[hash.Hash]struct{}, maxDepth int) bool {
	if maxDepth <= 0 {
		return false
	}
	candidates := attestation.FindAttestationsTargeting(cs, ix, peerHash, nil)
	for _, c := range candidates {
		if _, ok := liveSet[c.Hash]; ok {
			return true
		}
		if findCertInLiveSetByChain(cs, ix, c.Data.Attesting, liveSet, maxDepth-1) {
			return true
		}
	}
	return false
}

// issueLocalPeerToControllerCap signs cap — a controller cap from
// controllerCapData — with the local agent's keypair and binds it at its
// controller's slot, localPeerToControllerCapPath(cap.Grantee) (§6.1 step 6,
// §11.6). grantController decides what cap to issue and indexes it.
func issueLocalPeerToControllerCap(
	w configureWriter,
	kp crypto.Keypair,
	localIdentity entity.Entity,
	cap types.CapabilityTokenData,
) (hash.Hash, error) {
	controllerKey := cap.Grantee
	if controllerKey.IsZero() {
		return hash.Hash{}, fmt.Errorf("controllerKey must be non-zero")
	}
	if err := cap.ValidateStructure(); err != nil {
		return hash.Hash{}, err
	}
	capEnt, err := cap.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	capPath := localPeerToControllerCapPath(controllerKey)
	if _, err := w.put(capEnt, capPath, "configure-controller-cap"); err != nil {
		return hash.Hash{}, err
	}
	// Sign the cap and bind ONLY at the V7 invariant pointer path
	// /{granter_peer_id}/system/signature/{cap_content_hash_hex} per
	// EXTENSION-IDENTITY v3.6 §6.0e (and the matching §6.0a Phase 4
	// pseudocode in v3.7). The prior PI-10 sibling-path
	// ({capPath}/signature) convention is removed entirely — discovery
	// walks find chain-participating cap signatures at the invariant
	// pointer (V7 §3.5 v7.44 / §6.2), not at an extension-private sibling.
	// Symmetric to ROLE v2.0 Amendment 3 (CP-3).
	sig := kp.Sign(capEnt.ContentHash.Bytes())
	sigData := types.SignatureData{
		Target: capEnt.ContentHash,
		Signer: localIdentity.ContentHash,

		Signature: sig,
	}
	sigEnt, err := sigData.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	idData, err := types.PeerDataFromEntity(localIdentity)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("resolve local peer_id for invariant signature path: %w", err)
	}
	// v7.65 §1.5: peer_id derives from (public_key, key_type).
	ktByte, ktOK := idData.KeyTypeByte()
	if !ktOK {
		return hash.Hash{}, fmt.Errorf("resolve local peer_id: unsupported key_type %q", idData.KeyType)
	}
	localPID, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("derive local peer_id: %w", err)
	}
	if _, err := w.put(sigEnt, types.InvariantSignaturePath(string(localPID), capEnt.ContentHash), "configure-controller-cap-sig-invariant"); err != nil {
		return hash.Hash{}, err
	}
	return capEnt.ContentHash, nil
}

// controllerCapExpiry is repair set §7.10: a controller cap ends no later
// than its record (record) and no later than the roads it was issued for
// (§7.10 amended: the earliest expires_at from the head back to its root, so
// a handoff's cap is bounded by the cert it rotated too). One cap stands for
// every head conferring controller on key (phase 4's de-duplication), so the
// latest of their bounds holds, and a road with none imposes none. nil is no
// bound.
func controllerCapExpiry(record *uint64, live roads, key hash.Hash) *uint64 {
	var cert *uint64
	for _, c := range live.heads {
		if c.ref.Data.Attested != key {
			continue
		}
		b := roadExpiry(c.road)
		if b == nil {
			return record
		}
		if cert == nil || *b > *cert {
			cert = b
		}
	}
	if cert == nil || (record != nil && *record <= *cert) {
		return record
	}
	v := *cert
	return &v
}

// controllerCapData is the local peer→controller cap a record mints for
// controllerKey (repair set §7.6 rule 2): granter the local peer, no parent
// and no minted_under, expires_at no later than peer_config's (nil when the
// record has none). created_at is the mint time (§7.9 rule 4; core §6.2's
// cross-cutting timestamp convention). Until cut E it was fixed at 0, so a
// re-mint from the same terms was the same cap, and a cap once revoked could
// never be minted again: the controller was locked out (G-09d-1).
func controllerCapData(localIdentity entity.Entity, controllerKey hash.Hash, grants []types.GrantEntry, expiresAt *uint64, createdAt uint64) types.CapabilityTokenData {
	return types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:   controllerKey,
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
		Nonce:     capability.NewNonce(),
	}
}

// configureErr is a typed error for configure flow steps. The handler
// translates these into wire-level error responses.
type configureErr struct {
	code uint
	kind string
	msg  string
}

func (e *configureErr) Error() string { return e.kind + ": " + e.msg }

func errorFromConfigureErr(err error) (*handler.Response, error) {
	if ce, ok := err.(*configureErr); ok {
		return handler.NewErrorResponse(ce.code, ce.kind, ce.msg)
	}
	return handler.NewErrorResponse(500, "internal_error", err.Error())
}

func zeroResult() types.IdentityConfigureResultData {
	return types.IdentityConfigureResultData{}
}
