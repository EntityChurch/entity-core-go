// Package handlers implements the system/handler handler — the handlers
// handler — per V7 §3.12 and §6.2. It exposes register and unregister
// operations that atomically install and remove handler manifests, their
// interface index entries, capability grants, and any associated types.
//
// All post-bootstrap handler installation flows through this handler; it is
// the spec-defined entrance. Bootstrap handlers (system/tree, system/handler,
// system/type, system/protocol/connect) are pre-loaded during peer
// initialization (V7 §6.9) without going through register.
package handlers

import (
	"github.com/fxamacker/cbor/v2"

	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const handlerPattern = "system/handler"

// Handler implements the system/handler handler with register/unregister.
//
// Handler authority (peer keypair + identity) is wired in after peer
// construction via SetupAuthority. Without it, register fails closed —
// because it would otherwise produce unsigned grants, which dispatch-time
// validation per V7 §6.8 would reject anyway. See the handler-grant
// authority spec-gap notes for context.
type Handler struct {
	mu       sync.RWMutex
	keypair  crypto.Keypair
	identity entity.Entity // local peer's system/peer entity
	ready    bool
}

// NewHandler creates a new handlers handler.
func NewHandler() *Handler { return &Handler{} }

func (h *Handler) Name() string { return "handler" }

// SetupAuthority wires the peer's signing authority into the handlers handler.
// Called by the peer-construction code (e.g., cmd/entity-peer/main.go) after
// peer.New, when the peer's keypair and identity entity become available.
// Until SetupAuthority has been called, register returns 503 because we
// cannot produce signed grants per V7 §6.2 / §6.8.
func (h *Handler) SetupAuthority(kp crypto.Keypair, identityEnt entity.Entity) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.keypair = kp
	h.identity = identityEnt
	h.ready = true
}

// Manifest returns the handler's self-description (V7 §6.2).
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "handler",
		Operations: map[string]types.HandlerOperationSpec{
			"register": {
				InputType:  types.TypeHandlerRegisterReq,
				OutputType: types.TypeHandlerRegisterRes,
			},
			"unregister": {
				InputType: "primitive/any", // empty-params per V7 §3.2
			},
		},
	}
}

// Handle dispatches to register or unregister.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "register":
		return h.handleRegister(ctx, req)
	case "unregister":
		return h.handleUnregister(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"system/handler does not support operation: "+req.Operation)
	}
}

// handleRegister atomically installs a new handler per V7 §6.2:
//   - manifest entity at the pattern path
//   - interface entity at system/handler/{pattern}
//   - signed capability grant at system/capability/grants/{pattern}
//   - signature entity at system/signature/{grant_hash} (v7.74 v0.4 §3.4
//     invariant-pointer convergence — same convention as every other
//     signature in the address space)
//   - any provided type definitions at system/type/{type_name}
//
// 0.8.2.13: no system/* prefix reservation — installation at any path,
// system/* included, is authorized by the dispatch capability check on
// `resource` (§6.2 / §3162), and refusing system/* is deployment policy, not a
// protocol constraint (§3164).
//
// V7 §3.12 / §6.2: grant scope comes from requested_scope, falling back to
// manifest.internal_scope. An empty scope is permitted — the handler is
// asserted pure-functional and its grant has authority to do nothing impure.
//
// V7 §6.2 / spec-gap-handler-grant-authority §S1: every grant emitted by
// register MUST have granter set to the local peer's identity, MUST be
// signed by the peer's keypair, and is verified at dispatch read.
func (h *Handler) handleRegister(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	h.mu.RLock()
	ready := h.ready
	keypair := h.keypair
	identity := h.identity
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"handlers handler authority not yet wired (SetupAuthority pending)")
	}

	// V7 §3.2 path-as-resource: pattern derives from the install path =
	// system/handler/{pattern}. The subject is drawn from effective_targets
	// (§5.2, 0.8.2.20) — never resource.Targets[0], which is the F68 bypass —
	// and §3.3's cardinality is taken on the EFFECTIVE set: an ABSENT/fully
	// self-excluded resource is path_required (remedy: supply a resource), MORE
	// THAN ONE is ambiguous_resource (remedy: disambiguate), and a single
	// pattern target, or one that is not a local system/handler/ path, is
	// malformed_resource.
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 {
		return handler.NewErrorResponse(400, "path_required",
			"register requires resource = system/handler/{pattern}")
	}
	if len(eff) > 1 {
		return handler.NewErrorResponse(400, "ambiguous_resource",
			"register requires exactly one resource = system/handler/{pattern}")
	}
	// A single PATTERN target is malformed_resource (§6.2, 0.8.2.20): the
	// install path names one handler. go read a wildcard here as a handler
	// pattern until 2026-11-03, and no row sent one.
	// A target ending in / names a listing, never a binding (§1.4, -E E7).
	if corecap.IsPattern(eff[0]) || strings.HasSuffix(eff[0], "/") {
		return handler.NewErrorResponse(400, "malformed_resource",
			"register requires a concrete install path, not a pattern or a listing: "+eff[0])
	}
	pattern, ok := patternFromHandlerResource(eff[0], hctx.LocalPeerID)
	if !ok {
		return handler.NewErrorResponse(400, "malformed_resource",
			"register resource must be system/handler/{pattern}: "+eff[0])
	}
	// 0.8.2.13: the system/* registration reservation is WITHDRAWN. §6.2/§3162
	// now state that installation at a system/* path is authorized by the same
	// dispatch capability check on `resource` as any other registration, and
	// "the protocol places no additional constraint on the system/* prefix";
	// refusing such a register is a deployment decision, not a protocol
	// constraint (§3164). The capability layer is the gate — DefaultConnectionGrants
	// grants no authority over the system/handler handler, so a default-posture
	// remote cannot reach this path at all. The former isReservedSystemPattern
	// prefix refusal was removed with this revision.

	var rr types.RegisterRequestData
	if err := ecf.Decode(req.Params.Data, &rr); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode register-request: "+err.Error())
	}

	// manifest.pattern policy (V7 §3.12): absent → derive; matches → use;
	// disagrees → reject. The resource-derived pattern is authoritative.
	// -41-C F4 (DRAFT 2): "differs" is byte inequality, and presence is not
	// truthiness: a present "" differs from every pattern. Only an absent (or
	// null, §1.3) member is derived.
	if manifestPatternPresent(req.Params.Data) && rr.Manifest.Pattern != pattern {
		return handler.NewErrorResponse(400, "manifest_pattern_mismatch",
			"manifest.pattern does not match resource-derived pattern")
	}
	rr.Manifest.Pattern = pattern

	// Refuse to clobber an existing registration. Unregister first, then re-register.
	// path_exists, not the 409 default: §3.3 enumerates it and the condition is
	// literally a binding already at the resolved path (rust, 2026-10-05; go
	// took `conflict` at X-10, which is conformant but drops the remedy).
	if existing, ok := hctx.LocationIndex.Get(pattern); ok {
		if ent, ok := hctx.Store.Get(existing); ok && ent.Type == types.TypeHandler {
			return handler.NewErrorResponse(409, "path_exists",
				"handler already registered at pattern: "+pattern)
		}
	}

	// Build the grant scope: prefer explicit requested_scope, else manifest
	// internal_scope. Empty scope is permitted — produces a signed
	// zero-authority grant for a pure-functional handler.
	// §6.2 step 3: requested_scope "if present", stated without truthiness
	// (0.8.3.29; -41-A Z6). A present [] asks for nothing; only an absent one
	// falls back to internal_scope.
	grantScope := rr.RequestedScope
	if grantScope == nil {
		grantScope = rr.Manifest.InternalScope
	}
	grantData := types.CapabilityTokenData{
		Grants:    grantScope, // may be empty — valid attenuation to "no impure authority"
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash, // peer is granting to itself for the handler context
		CreatedAt: uint64(time.Now().UnixMilli()),
		Nonce:     corecap.NewNonce(),
	}
	// Core post-0.8.3.25 rev 14 S-15: a register mints under the authority
	// its access runs under — rule 1, the grant's scope is within it (an
	// empty one stays empty); rule 2, it expires no later; rule 3, it records
	// that token as minted_under, and dispatch honours the grant only while
	// that link is valid and unrevoked. The token's chain is persisted so that
	// reader can answer after this request (S-10).
	//
	// Which authority (core -F Am. 5 F17, §6.8's table): the principal's
	// capability when the access serves a caller's request, on the wire or in
	// a sub-dispatch it propagates to; the executing handler's own grant
	// (SubDispatchGrant) when a handler registers on its own behalf. The
	// peer's own act — startup, local configuration — is the explicit state
	// hctx.PeerOwnAct, never inferred from a null, and only it mints with no
	// bound and no minted_under. Anything else is a mint at no authority.
	grantPath := "system/capability/grants/" + pattern
	var retention *handler.BoundRetention
	ownAct := hctx.PeerOwnAct()
	presented := hctx.CallerCapability
	if presented.ContentHash.IsZero() && !ownAct {
		presented = hctx.SubDispatchGrant
	}
	if !ownAct && presented.ContentHash.IsZero() {
		return handler.NewErrorResponse(403, "capability_denied",
			"register: no authority to mint under — not a caller's request, not a handler's own sub-dispatch, and not the peer's own act (-F F17)")
	}
	var carry corecap.MintCarry
	if !ownAct {
		// Core -N rule 4 (register's pseudocode): the grant is judged as a
		// delegation from the authority register runs under, before scope.
		// An empty grant scope passes nothing on and is never refused for a
		// caveat. The grant carries no delegation_caveats of its own: a
		// later mint by the handler reads them through its minted_under
		// (ChainOf), and its lifetime is clamped within the least
		// max_delegation_ttl below.
		// A denial keeps its ttl (core 0.8.4.18, -N Am. 5): an empty grant
		// that is not refused is still clamped by it.
		var cerr error
		carry, cerr = hctx.MintCaveats(presented, grantData.CreatedAt)
		if cerr != nil && len(grantScope) > 0 {
			return handler.NewErrorResponse(403, "capability_denied", "register: "+cerr.Error())
		}
		pd, err := corecap.DecodeCapability(presented)
		if err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"the authority register runs under does not decode (S-15): "+err.Error())
		}
		frame, ferr := corecap.ResolveGranterPeerID(pd.Granter, hctx.Store, hctx.LocalPeerID)
		if presented.ContentHash == hctx.CallerCapability.ContentHash {
			frame, ferr = hctx.CallerGranterFrame()
		}
		if ferr != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"the authority register runs under does not resolve to a granter (S-15): "+ferr.Error())
		}
		if err := corecap.WithinCaller(grantScope, presented, frame, hctx.LocalPeerID); err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"the handler's grant must be within the authority register runs under (S-15): "+err.Error())
		}
		bound, err := corecap.BoundFromCaller(presented)
		if errors.Is(err, ecerrors.ErrCapabilityExpired) {
			return handler.NewErrorResponse(403, "capability_expired", err.Error())
		}
		if err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority", err.Error())
		}
		// -N rules 2 and 4: MIN_DEFINED(presented.expires_at, now + ttl);
		// a grant that would already be empty is never stored (rule 2).
		expires := carry.ClampExpiry(grantData.CreatedAt, bound.ExpiresAt)
		if expires != nil && *expires <= grantData.CreatedAt {
			return handler.NewErrorResponse(403, "capability_expired",
				"register: the grant would expire at its own created_at (§6.2 rules 2 and 4)")
		}
		// The stored chain is authority register keeps for later, so it is
		// held — retained under this grant's generation — and ends when the
		// grant is no longer bound: unregister, a removal, a replacement
		// (core C DRAFT 10 item 3c). Retained before the grant binds.
		retention, err = hctx.BeginBoundRetention(grantPath, handler.GrantAuthority(bound.MintedUnder))
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
		defer retention.Abandon()
		if err := hctx.KeepCapability(presented, retention.Effect()); err != nil {
			return handler.NewErrorResponse(500, "internal_error",
				"failed to persist the chain register mints under (S-15 rule 3): "+err.Error())
		}
		grantData.ExpiresAt = expires
		grantData.MintedUnder = &bound.MintedUnder
	}
	grantEnt, err := grantData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build grant entity: "+err.Error())
	}

	// Sign the grant's content hash. The signature entity references the
	// grant by its content hash and identifies the signer (granter).
	sigData := types.SignatureData{
		Target: grantEnt.ContentHash,
		Signer: identity.ContentHash,

		Signature: keypair.Sign(grantEnt.ContentHash.Bytes()),
	}
	sigEnt, err := sigData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build signature entity: "+err.Error())
	}

	// Interface entity (public contract).
	ifacePath := "system/handler/" + pattern
	ifaceData := types.HandlerInterfaceData{
		Pattern:    pattern,
		Name:       rr.Manifest.Name,
		Operations: rr.Manifest.Operations,
	}
	ifaceEnt, err := ifaceData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build interface entity: "+err.Error())
	}

	// Handler entity (dispatch target — what tree-walk finds).
	handlerData := types.HandlerData{
		Interface:      ifacePath,
		MaxScope:       rr.Manifest.MaxScope,
		InternalScope:  rr.Manifest.InternalScope,
		ExpressionPath: rr.Manifest.ExpressionPath,
		ConstraintKeys: rr.Manifest.ConstraintKeys,
		// core -J J1: register is the act that chooses the code, so it
		// records the hash bound at expression_path now; dispatch runs only
		// that expression. Absent when nothing is bound there.
		Expression: handler.BoundExpression(hctx.LocationIndex, hctx.LocalPeerID, rr.Manifest.ExpressionPath),
	}
	handlerEnt, err := handlerData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build handler entity: "+err.Error())
	}

	// Ensure the granter identity is in the content store so dispatch-time
	// validation can resolve granter -> public key. The peer's identity is
	// usually already there; this is idempotent (content-addressed put).
	if _, err := hctx.Store.Put(identity); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to store granter identity: "+err.Error())
	}

	// Atomic install. Order: interface first (so the handler entity's interface
	// ref resolves immediately), then grant + signature, then handler entity
	// (which makes the pattern dispatch-resolvable last).
	if err := putAt(hctx, ifacePath, ifaceEnt, "register-interface"); err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	if err := putAt(hctx, grantPath, grantEnt, "register-grant"); err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	if retention != nil {
		if err := retention.Bound(); err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
	}
	signaturePath := types.LocalSignaturePath(grantEnt.ContentHash)
	if err := putAt(hctx, signaturePath, sigEnt, "register-grant-signature"); err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	if err := putAt(hctx, pattern, handlerEnt, "register-handler"); err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}

	// Optional type installation. Type definitions land at system/type/{name}.
	for typeName, typeDef := range rr.Types {
		typeEnt, err := typeDef.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error",
				"failed to build type entity for "+typeName+": "+err.Error())
		}
		if err := putAt(hctx, "system/type/"+typeName, typeEnt, "register-type"); err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
	}

	return handler.NewResponse(200, types.TypeHandlerRegisterRes, types.RegisterResultData{
		Pattern: pattern,
		Grant:   grantData,
	})
}

// handleUnregister removes a previously registered handler per V7 §6.2.
// Removes the handler entity, interface index entry, grant, and grant
// signature. Type definitions are left in place (they may be shared by
// other handlers).
func (h *Handler) handleUnregister(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	// V7 §3.2 path-as-resource: pattern derives from the install path =
	// system/handler/{pattern}, drawn from effective_targets (§5.2, 0.8.2.20),
	// never resource.Targets[0]. Unregister takes no params (empty primitive/any
	// per the empty-params wire shape). §3245 covers register and unregister in
	// one sentence, so §3.3's cardinality on the EFFECTIVE set applies here too:
	// ABSENT/fully self-excluded → path_required, MORE THAN ONE →
	// ambiguous_resource, register-specific malformed → malformed_resource.
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 {
		return handler.NewErrorResponse(400, "path_required",
			"unregister requires resource = system/handler/{pattern}")
	}
	if len(eff) > 1 {
		return handler.NewErrorResponse(400, "ambiguous_resource",
			"unregister requires exactly one resource = system/handler/{pattern}")
	}
	// A single PATTERN target is malformed_resource (§6.2, 0.8.2.20): the
	// install path names one handler. go read a wildcard here as a handler
	// pattern until 2026-11-03, and no row sent one.
	// A target ending in / names a listing, never a binding (§1.4, -E E7).
	if corecap.IsPattern(eff[0]) || strings.HasSuffix(eff[0], "/") {
		return handler.NewErrorResponse(400, "malformed_resource",
			"unregister requires a concrete install path, not a pattern or a listing: "+eff[0])
	}
	pattern, ok := patternFromHandlerResource(eff[0], hctx.LocalPeerID)
	if !ok {
		return handler.NewErrorResponse(400, "malformed_resource",
			"unregister resource must be system/handler/{pattern}: "+eff[0])
	}
	// 0.8.2.13: the system/* reservation is withdrawn (see handleRegister).
	// Unregister at a system/* pattern is governed by the same capability
	// check, not a hardcoded prefix refusal.

	existing, ok := hctx.LocationIndex.Get(pattern)
	if !ok {
		return handler.NewErrorResponse(404, "not_registered",
			"no handler registered at pattern: "+pattern)
	}
	ent, ok := hctx.Store.Get(existing)
	if !ok || ent.Type != types.TypeHandler {
		return handler.NewErrorResponse(404, "not_registered",
			"no handler entity at pattern: "+pattern)
	}

	// Core rev 5 §6.2/§6.13(a): unregister unbinds the manifest, the
	// interface and the grant at system/capability/grants/{pattern}, and
	// REMOVES NO SIGNATURE. A signature is not authority (markers are, S-7)
	// and a verified binding is never displaced (S-10). The landed form
	// removed the signature over whatever token grants/{pattern} named at the
	// time — a path anyone holding a capability on it can rebind to another
	// token this peer signed, so unregister deleted that token's signature.
	grantPath := "system/capability/grants/" + pattern

	for _, rm := range []struct{ path, op string }{
		{pattern, "unregister-handler"},
		{"system/handler/" + pattern, "unregister-interface"},
		{grantPath, "unregister-grant"},
	} {
		if _, _, _, err := hctx.TreeRemove(rm.path, rm.op); err != nil {
			return nil, err
		}
	}
	// The grant is no longer bound, so the chain register retained for it
	// is released: a link nothing else holds stops being held, and keep of
	// its signature answers 404 target_not_held (core C DRAFT 10 item 3c).
	// The peer's own grant signature is collectable now; nothing removes it.
	_ = hctx.ReleaseBound(grantPath)

	return &handler.Response{Status: 200}, nil
}

// putAt stores ent in the content store and binds it at path with a
// MutationContext-carrying TreeSet (so emit consumers see the write).
func putAt(hctx *handler.HandlerContext, path string, ent entity.Entity, op string) error {
	h, err := hctx.Store.Put(ent)
	if err != nil {
		return fmt.Errorf("store %s entity: %w", path, err)
	}
	if _, err := hctx.TreeSet(path, h, op); err != nil {
		return fmt.Errorf("bind %s entity: %w", path, err)
	}
	return nil
}

// patternFromHandlerResource extracts the user pattern from a register/unregister
// resource target of the form `system/handler/{pattern}` or
// `/{peer_id}/system/handler/{pattern}`. Returns ("", false) if the path
// doesn't match either shape or has an empty pattern segment.
func patternFromHandlerResource(resourcePath string, local crypto.PeerID) (string, bool) {
	// §6.2: the install path is effective_targets(resource, local)[0], read
	// in its canonical form. Every spelling of a local path names the same
	// handler (system/handler/x, /{local}/system/handler/x,
	// entity://{local}/system/handler/x); a foreign one names none. Until
	// 2026-11-03 this stripped whatever first segment it found, so the
	// entity:// spelling was refused and a foreign peer's path read as local
	// (keystone ROUTING-2026-11-03-a §2, the same shape at its five peers).
	abs := corecap.Canonicalize(resourcePath, local)
	prefix := "/" + string(local) + "/system/handler/"
	if !strings.HasPrefix(abs, prefix) {
		return "", false
	}
	pattern := abs[len(prefix):]
	if pattern == "" {
		return "", false
	}
	return pattern, true
}

// Suppress unused-import warning if hash package isn't directly referenced
// elsewhere in this file.
var _ = hash.Hash{}

// manifestPatternPresent reports whether a register-request's manifest
// carries a `pattern` member that is not null (-41-C F4): the typed decode
// reads an absent member and "" alike.
func manifestPatternPresent(params cbor.RawMessage) bool {
	var req map[string]cbor.RawMessage
	if cbor.Unmarshal(params, &req) != nil {
		return false
	}
	var man map[string]cbor.RawMessage
	if cbor.Unmarshal(req["manifest"], &man) != nil {
		return false
	}
	v, ok := man["pattern"]
	return ok && !(len(v) == 1 && v[0] == 0xf6)
}
