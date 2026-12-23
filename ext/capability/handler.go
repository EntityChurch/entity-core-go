// Package capability implements the system/capability handler — V7 v7.62 §6.2.
//
// Four operations (all MUST per v7.62):
//
//   - request:   policy-table-bounded attenuation from the caller's
//     authenticated cap. Subset-validates the request payload
//     against BOTH the caller's cap AND any matching policy
//     entry at system/capability/policy/{caller_peer_hex} (or
//     the `default` fallback). Mints a token at the local peer
//     and returns it inline.
//   - revoke:    universal revocation entry point. Path-agnostic: tree-
//     unbinds the cap (if path-bound via capability_path_for)
//     AND writes a marker at system/capability/revocations/
//     {cap_hash_hex}. No cross-dispatch to role or any other
//     handler. Authorization is the standard "hold a cap
//     covering system/capability:revoke on the target."
//   - configure: writes a system/capability/policy/{peer_pattern} entry
//     under the handler's own grant.
//   - delegate:  caller-driven self-attenuation. Verifies the caller
//     holds the parent directly (parent.grantee == caller's
//     authenticated identity) and mints a narrowed child.
//     Self-attenuation only in v1 — grantee = caller always;
//     third-party handoff deferred to a future amendment.
//
// Result envelope (§7): request and delegate return inline. The included
// map carries the issued token, its signature, and the granter identity.
// SDKs MAY include the full parent-chain bundle for cross-peer use.
//
// Per §2a, all created_at / expires_at / revoked_at timestamps are
// handler-set wall-clock millis since Unix epoch; caller-supplied values
// are ignored (replay-surface defense).
//
// Authority is wired in after peer construction via SetupAuthority (same
// pattern as ext/handlers). Until then, request/delegate/configure fail
// closed with 503; revoke is allowed when the caller's cap covers it
// (the marker write is governed by the standard cap check, not the
// handler's signing identity).
package capability

import (
	"context"
	"encoding/hex"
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
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	handlerPattern = "system/capability"

	// PolicyPathPrefix is the storage root for per-peer policy entries
	// (V7 v7.62 §4 + closeout F8: literal fallback segment is `default`,
	// not `*`, to remove the glyph collision with V7's glob-match `*`).
	// Entries are bound at PolicyPathPrefix + "/" + peer_pattern where
	// peer_pattern is either a 66-hex-char identity hash or the literal
	// segment "default".
	PolicyPathPrefix = "system/capability/policy"

	// policyFallbackSegment is the literal path segment used for the
	// default-for-unknown-peers entry (V7 closeout F8). Renamed from "*"
	// to "default" since `*` is V7's glob-match glyph everywhere else.
	policyFallbackSegment = "default"

	// peerPatternHexLen is the one hex width a policy peer_pattern can match:
	// the §3.5 invariant-pointer hex of a system/peer identity hash, which
	// §4.5a item 1a authors at the ECFv1-SHA-256 floor unconditionally (go
	// refuses a system/peer under any other format — core/entity). 1 format
	// byte + 32 digest bytes = 66 hex. lookupPolicy keys on the caller's
	// identity hash, so an entry of any other width can never match, and
	// 0.8.3.24 §6.2 refuses it at configure (keystone U-2). §6.2 words the
	// width as "the active content_hash_format's"; on the floor format the two
	// agree, and the SHA-384 wording is reported to arch as a conflict with
	// item 1a, not decided here.
	peerPatternHexLen = 66
)

// Handler implements the V7 v7.62 §6.2 capability handler.
type Handler struct {
	mu       sync.RWMutex
	keypair  crypto.Keypair
	identity entity.Entity
	ready    bool
	debugLog func(format string, args ...any) // nil → silent; v7.65 §3.6 lazy-canon event log
}

// NewHandler constructs a capability handler. SetupAuthority MUST be
// called before request/delegate/configure will succeed.
func NewHandler() *Handler { return &Handler{} }

// SetDebugLog wires a debug-log sink for v7.65 §3.6 rule 3 lazy-canonicalization
// mint events (Base58 peer_pattern minted while peer's pubkey is unknown).
// nil-safe; default silent.
func (h *Handler) SetDebugLog(fn func(format string, args ...any)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.debugLog = fn
}

// Name implements handler.Handler.
func (h *Handler) Name() string { return "capability" }

// SetupAuthority wires the peer's keypair and identity into the
// handler so request/delegate can sign the tokens they issue. Idempotent.
func (h *Handler) SetupAuthority(kp crypto.Keypair, identityEnt entity.Entity) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.keypair = kp
	h.identity = identityEnt
	h.ready = true
}

// Manifest returns the handler's self-description (V7 v7.62 §6.2).
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "capability",
		Operations: map[string]types.HandlerOperationSpec{
			"request": {
				InputType:  types.TypeCapRequest,
				OutputType: types.TypeCapGrant,
			},
			"revoke": {
				InputType: types.TypeCapRevokeRequest,
			},
			"configure": {
				InputType: types.TypeCapPolicyEntry,
			},
			"delegate": {
				InputType:  types.TypeCapDelegateRequest,
				OutputType: types.TypeCapGrant,
			},
		},
	}
}

// Handle dispatches to one of the four operations. Unknown operations
// return 501 unsupported_operation per V7 v7.62 §6.2 status-code semantic
// note (handler IS registered but does not implement the named operation —
// distinct from 404 handler_not_found and 403 capability_denied).
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "request":
		return h.handleRequest(ctx, req)
	case "delegate":
		return h.handleDelegate(ctx, req)
	case "revoke":
		return h.handleRevoke(ctx, req)
	case "configure":
		return h.handleConfigure(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"system/capability does not implement operation: "+req.Operation)
	}
}

// handleRequest mints a token attenuated from the caller's authenticated
// cap, bounded ALSO by any matching policy entry per V7 v7.62 §4. The
// subset-validation pattern: the request payload IS the answer — the
// handler validates it as a subset of both ceilings (caller's cap AND
// policy entry) and mints exactly what was asked. On violation, returns
// 403 scope_exceeds_authority.
func (h *Handler) handleRequest(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	h.mu.RLock()
	ready := h.ready
	keypair := h.keypair
	identity := h.identity
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"capability handler authority not yet wired (SetupAuthority pending)")
	}

	if hctx.CallerCapability.ContentHash.IsZero() {
		return handler.NewErrorResponse(401, "authentication_failed",
			"request requires an authenticated caller capability")
	}

	if resp := grantsListRefusal(req.Params.Data); resp != nil {
		return resp, nil
	}
	var rr types.CapabilityRequestData
	if err := ecf.Decode(req.Params.Data, &rr); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode capability-request: "+err.Error())
	}
	if len(rr.Grants) == 0 {
		return handler.NewErrorResponse(400, "invalid_params",
			"capability-request must specify at least one grant entry")
	}
	// §3.6 / §5.2 grant_readable at mint (0.8.3.24, P-2), before H1 and the
	// subset bound: an unreadable requested grant is 400 invalid_request, or
	// unsupported_key_type when a non-canonical peers value is its only defect.
	if resp := unreadableGrantRefusal(rr.Grants); resp != nil {
		return resp, nil
	}
	// H1 (§5.2/§5.4/§6.2, 0.8.2.21): refuse a capability carrying an unmatchable
	// scope pattern at the authoring surface — an unmatchable exclude is
	// fail-open (carves out nothing → a grant wider than written), so the
	// granter, the party the widening harms, is told here.
	if bad := corecap.FirstUnmatchableScopePattern(rr.Grants); bad != "" {
		return handler.NewErrorResponse(400, "invalid_path",
			"grant scope pattern "+bad+" is unmatchable (§5.4 NEVER_MATCH); refuse rather than mint a grant wider than written")
	}

	parentCap, err := corecap.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		// -H H2: a caller capability of another type is no capability, a
		// refusal of the caller, never this peer's internal error.
		if errors.Is(err, ecerrors.ErrCapabilityDenied) {
			return handler.NewErrorResponse(403, "capability_denied", err.Error())
		}
		return handler.NewErrorResponse(500, "internal_error",
			"failed to decode caller capability: "+err.Error())
	}

	// Core -N rule 4 (§6.2 request step 2a): the mint is judged as a
	// delegation from the presented capability, before scope. A caveat of
	// its chain that forbids a child — no_delegation, an exhausted
	// max_delegation_depth, a caveat not understood — refuses it 403
	// capability_denied; otherwise the token carries the depth that remains
	// and lives within the least max_delegation_ttl (below). The chain
	// resolves through the request's view, where it was verified.
	createdAt := uint64(time.Now().UnixMilli())
	carry, cerr := hctx.MintCaveats(hctx.CallerCapability, createdAt)
	if cerr != nil {
		return handler.NewErrorResponse(403, "capability_denied", cerr.Error())
	}

	// Step 1: subset-validate against the caller's presented capability, each
	// side in its own frame (proposal POST-0.8.3.31-A E5, §5.5a surface 4):
	// the ask in this peer's frame, the presented capability in its granter's.
	// This read both sides locally until X-12, which minted a foreign leaf's
	// `data/*` as `/{P}/data/*` and refused the legitimate `/{X}/data/sub/*`.
	frame, ferr := hctx.CallerGranterFrame()
	if ferr != nil {
		return handler.NewErrorResponse(403, "scope_exceeds_authority",
			"the caller's capability does not resolve to a granter: "+ferr.Error())
	}
	if err := corecap.WithinCaller(rr.Grants, hctx.CallerCapability, frame, hctx.LocalPeerID); err != nil {
		return handler.NewErrorResponse(403, "scope_exceeds_authority",
			"request grants exceed caller cap: "+err.Error())
	}

	// Step 2: subset-validate against the matched policy entry (per-peer
	// ceiling), if one exists. exact-match-or-`*`-fallback per §4. A
	// missing policy entry just skips this ceiling (pure attenuation
	// from the caller's cap still works without policy). The lookup is
	// hoisted out of the guard so the entry's ttl_ms is available to the
	// temporal ceiling below.
	// The entry is this peer's own stored authority, so both sides read in
	// the local frame (proposal POST-0.8.3.31-A §1.3 item 6).
	policy, policyOK, _ := h.lookupPolicy(hctx, hctx.AuthorHash, hctx.Author)
	if policyOK {
		if err := requireAttenuation(rr.Grants, policy.Grants, hctx.LocalPeerID); err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"request grants exceed policy entry: "+err.Error())
		}
	}

	var policyTTL *uint64
	if policyOK {
		policyTTL = policy.TTLMs
	}
	expiresAt := clampMintExpiry(createdAt, parentCap.ExpiresAt, policyTTL, rr.TTLMs)
	if policyOK {
		expiresAt = corecap.ClampToEntry(expiresAt, policy) // rev 14 S-15
	}
	// -N rule 4: within the least max_delegation_ttl in force, clamped (step
	// 4's fourth MIN_DEFINED term). The clamp is not itself a refusal, and it
	// does not exempt the mint from rule 2 below: a token it leaves with no
	// lifetime is 403 capability_expired (-N Am. 3 §12, CAVEAT-MINT-10).
	expiresAt = carry.ClampExpiry(createdAt, expiresAt)
	// §6.2 Mints at a caller's request rule 2, which binds request too
	// (post-0.8.4 -A R8): a mint whose expires_at would not be later than its
	// created_at — ttl_ms 0, or a presented capability already past its end —
	// is refused, and nothing is stored. It minted an empty token until
	// 2026-12-06.
	if expiresAt != nil && *expiresAt <= createdAt {
		return handler.NewErrorResponse(403, "capability_expired",
			"the token request would mint has an empty validity interval (expires_at not later than created_at): a peer never stores a grant that is already empty (§6.2 rule 2)")
	}

	childData := types.CapabilityTokenData{
		Grants:    rr.Grants,
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   hctx.AuthorHash,
		CreatedAt: createdAt,
		Nonce:     corecap.NewNonce(),
		ExpiresAt: expiresAt,
		// -N rule 4: the depth that remains, so nothing derived from the
		// token is passed on further than a child of the presented
		// capability could be.
		DelegationCaveats: carry.Caveats(),
	}
	return h.mintAndReturn(hctx, keypair, identity, childData)
}

// handleDelegate mints a child token via caller-driven self-attenuation
// (V7 v7.62 §9 + §11 + closeout F1). The caller MUST be the local peer
// (v1 is same-peer-only — cross-peer self-attenuation is structurally
// impossible because the handler signs the child with the local keypair,
// breaking §5.5 chain validation when the caller is remote). The caller
// MUST hold the parent directly (parent.grantee == caller's authenticated
// identity). The minted child has granter = grantee = caller's identity.
// Third-party handoff (grantee = some other peer) is deferred to a future
// amendment.
//
// Per closeout F1 §2.1-§2.2, the same-peer gate is the first substantive
// check after authority + caller-cap presence: cross-peer delegate is a
// "missing-mechanism" case (501 unsupported_operation), not a missing-
// authority case (403). 501 fires before payload validation, parent
// lookup, or direct-hold so remote callers are routed to client-side
// attenuation without leaking parent-existence side-channels.
func (h *Handler) handleDelegate(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	h.mu.RLock()
	ready := h.ready
	keypair := h.keypair
	identity := h.identity
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"capability handler authority not yet wired (SetupAuthority pending)")
	}

	if hctx.CallerCapability.ContentHash.IsZero() {
		return handler.NewErrorResponse(401, "authentication_failed",
			"delegate requires an authenticated caller capability")
	}

	// Same-peer-only gate (V7 closeout F1) — fires before payload decode,
	// parent lookup, and direct-hold so remote callers get a clean 501
	// "this op doesn't exist in this dispatch context" without any
	// information about whether the named parent exists locally.
	if hctx.AuthorHash != identity.ContentHash {
		return handler.NewErrorResponse(501, "unsupported_operation",
			"delegate v1 is same-peer-only; cross-peer self-attenuation is unsupported (construct + sign the attenuated child client-side from the parent)")
	}

	if resp := grantsListRefusal(req.Params.Data); resp != nil {
		return resp, nil
	}
	var dr types.CapabilityDelegateRequestData
	if err := ecf.Decode(req.Params.Data, &dr); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode delegate-request: "+err.Error())
	}
	if dr.Parent.IsZero() {
		return handler.NewErrorResponse(400, "invalid_params",
			"delegate-request.parent MUST be a non-zero hash")
	}
	if len(dr.Grants) == 0 {
		return handler.NewErrorResponse(400, "invalid_params",
			"delegate-request must specify at least one grant entry")
	}
	// §3.6 / §5.2 grant_readable at mint (0.8.3.24, P-2), before H1 and the
	// subset bound: an unreadable requested grant is 400 invalid_request, or
	// unsupported_key_type when a non-canonical peers value is its only defect.
	if resp := unreadableGrantRefusal(dr.Grants); resp != nil {
		return resp, nil
	}
	// H1 (§5.2/§5.4/§6.2, 0.8.2.21): refuse an unmatchable scope pattern at
	// delegation too — same reason as request; the fail-open exclude harms the
	// granter, told here.
	if bad := corecap.FirstUnmatchableScopePattern(dr.Grants); bad != "" {
		return handler.NewErrorResponse(400, "invalid_path",
			"grant scope pattern "+bad+" is unmatchable (§5.4 NEVER_MATCH); refuse rather than mint a grant wider than written")
	}

	parentEnt, ok := hctx.Store.Get(dr.Parent)
	if !ok && hctx.Included != nil {
		if e, includedOk := hctx.Included[dr.Parent]; includedOk {
			parentEnt = e
			ok = true
		}
	}
	if !ok {
		return handler.NewErrorResponse(404, "parent_not_found",
			"delegate parent token not in store: "+dr.Parent.String())
	}
	if parentEnt.Type != types.TypeCapToken {
		return handler.NewErrorResponse(400, "invalid_parent",
			"delegate parent must be system/capability/token, got: "+parentEnt.Type)
	}

	parentData, err := types.CapabilityTokenDataFromEntity(parentEnt)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to decode parent token: "+err.Error())
	}

	// Direct-hold check (V7 v7.62 §9 + §15): caller MUST hold the parent
	// directly. Chain-walk authority (check_creator_authority) would
	// silently broaden authority and is explicitly NOT used here. Under
	// the same-peer gate above, caller == local peer, so direct-hold means
	// parent.grantee == local identity hash.
	if parentData.Grantee != hctx.AuthorHash {
		return handler.NewErrorResponse(403, "scope_exceeds_authority",
			"delegate requires direct-hold: parent.grantee MUST equal caller's authenticated identity")
	}

	// The child is this peer's, read locally; the parent link in its own
	// granter's frame (§5.5a surface 2 — delegate is bounded by its parent
	// link and is not a surface-4 mint, proposal POST-0.8.3.31-A §1.3 item 5).
	parentFrame, ferr := corecap.ResolveGranterPeerID(parentData.Granter, hctx.Store, hctx.LocalPeerID)
	if ferr != nil {
		return handler.NewErrorResponse(403, "scope_exceeds_authority",
			"the parent's granter does not resolve: "+ferr.Error())
	}
	if !corecap.IsAttenuated(types.CapabilityTokenData{Grants: dr.Grants}, types.CapabilityTokenData{Grants: parentData.Grants}, hctx.LocalPeerID, parentFrame, hctx.LocalPeerID) {
		return handler.NewErrorResponse(403, "scope_exceeds_authority",
			"child grants exceed parent: requested scope is not a subset of the bounding capability")
	}

	createdAt := uint64(time.Now().UnixMilli())
	// §5.6 attenuation ceiling: MIN_DEFINED(parent.expires_at, createdAt+request.ttl_ms).
	// Reuse the mint-ceiling construction so both surfaces treat ttl_ms==0 as expire
	// immediately (CAP-6 rule 2 → createdAt) and a term whose createdAt+ttl overflows as
	// absent (dropped, never wrapped). The parent's expires_at is one of the MIN terms, so
	// the child can never outlive the parent — the invariant the old raw `createdAt+ttl`
	// (which could wrap) plus explicit parent-clamp expressed. This is the third ttl_ms==0
	// surface beyond the two clampMintExpiry guards arch's ROUTING-2026-08-17-h §2 named;
	// CAP-6 rule 2 is stated generally over the §5.6 construction, which delegation is.
	expiresAt := clampMintExpiry(createdAt, parentData.ExpiresAt, nil, dr.TTLMs)
	// §6.2 Mints at a caller's request rule 2: delegate is a mint at the
	// caller's request, so an empty interval is refused and nothing stored.
	if expiresAt != nil && *expiresAt <= createdAt {
		return handler.NewErrorResponse(403, "capability_expired",
			"the delegated token would have an empty validity interval (expires_at not later than created_at): a peer never stores a grant that is already empty (§6.2 rule 2)")
	}

	parentH := parentEnt.ContentHash
	childData := types.CapabilityTokenData{
		Grants:    dr.Grants,
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   hctx.AuthorHash,
		Parent:    &parentH,
		CreatedAt: createdAt,
		Nonce:     corecap.NewNonce(),
		ExpiresAt: expiresAt,
	}
	return h.mintAndReturn(hctx, keypair, identity, childData)
}

// handleRevoke is the universal revocation entry point (V7 v7.62 §5).
// Path-agnostic: looks up the cap's storage path via capability_path_for;
// if path-bound, tree-unbinds it; always writes a revocation marker at
// system/capability/revocations/{cap_hash_hex}.
//
// Authorization (§6.2): the caller holds a cap covering
// system/capability:revoke on the target — the dispatch check, refused 403
// capability_denied (S-7). No granter carve-out: a delegator holds no token at
// the root peer, so it revokes there only if the root peer's grant to it
// covers revoke; otherwise it bounds what it delegates by expires_at.
func (h *Handler) handleRevoke(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	h.mu.RLock()
	ready := h.ready
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"capability handler authority not yet wired (SetupAuthority pending)")
	}

	var rr types.CapabilityRevokeRequestData
	if err := ecf.Decode(req.Params.Data, &rr); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode revoke-request: "+err.Error())
	}
	if rr.Token.IsZero() {
		return handler.NewErrorResponse(400, "invalid_params",
			"revoke-request.token MUST be a non-zero hash")
	}

	// S-7 (rev 13): revoke's resource is the marker it writes, so the
	// caller's grant must cover system/capability/revocations/{hex(target)}
	// as it covers every other write — a grant scoped to app/only/* revokes
	// nothing. The request names its target in params, not in `resource`, so
	// dispatch's resource dimension did not see it; this is that check, under
	// the act's authority (B-466): a handler revoking on its own behalf is
	// judged by its own grant, not refused for having no caller.
	if resp := hctx.CheckActPath("revoke", corecap.RevocationPathFor(rr.Token)); resp != nil {
		return resp, nil
	}

	// The marker is the revocation (S-7), kept as landed. revoked_at is
	// handler-set wall-clock millis per §2a. A second revoke of the same
	// token returns the first marker.
	marker, err := hctx.RevokeCapability(rr.Token, rr.Reason)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to write revocation marker: "+err.Error())
	}

	// Index housekeeping: drop the cap's storage-path binding if it has
	// one. A path is an index, not evidence (S-7) — this revokes nothing on
	// its own; the marker above does.
	if hctx.CapabilityIndex != nil {
		if capPath, ok := hctx.CapabilityIndex.PathFor(rr.Token); ok {
			hctx.TreeRemove(capPath, "capability-revoke")
		}
	}

	return handler.NewResponse(200, types.TypeCapRevocation, marker)
}

// handleConfigure writes a policy entry at
// system/capability/policy/{peer_pattern}.
//
// v7.65 §3.6 cap-pattern peer-reference canonicalization governs the
// peer_pattern semantics:
//
//   - **Hex form** (66 hex chars): canonical content_hash form per §1.5
//     mandate; stored as-is.
//   - **"default"**: literal fallback segment.
//   - **Base58 form** (Ed25519 wire peer_id): §3.6 rule 3 lazy-canonicalization
//     state. The mint succeeds with the pattern stored as Base58 (the
//     §3.6 `pending-canonicalization` state, represented in this impl as
//     "Base58-form entry exists; no hex-form entry exists yet"). On first
//     cap-match attempt, lookupPolicy + canonicalizePolicyEntry rewrite
//     the entry to hex form and delete the Base58 shadow (the §3.6
//     normative "canonicalize on first contact" event).
//
// The handler validates that peer_pattern is one of these three shapes;
// partial-prefix patterns, wildcards, and other malformed strings are
// rejected. Under §3.6 rule 3, Base58 mints for peers whose pubkey is
// not yet known to this peer emit a debug log advising the lazy-canon
// pending state.
func (h *Handler) handleConfigure(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	h.mu.RLock()
	ready := h.ready
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"capability handler authority not yet wired (SetupAuthority pending)")
	}

	if resp := grantsListRefusal(req.Params.Data); resp != nil {
		return resp, nil
	}
	var pe types.CapabilityPolicyEntryData
	if err := ecf.Decode(req.Params.Data, &pe); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode policy-entry: "+err.Error())
	}
	if code, err := validatePeerPattern(pe.PeerPattern); err != nil {
		// P-8: the code is unsupported_key_type (a non-canonical Base58 peer-id) or
		// invalid_request (none of the three §6.2 forms) — never the no-such-spec
		// invalid_peer_pattern.
		return handler.NewErrorResponse(400, code, err.Error())
	}
	// -41-C F2: configure is authorized on the path it writes, as revoke is
	// (S-7). The request names its entry in params, not in `resource`, so
	// dispatch's resource dimension did not see it, and a configure grant
	// scoped to one entry could otherwise write any, `default` included.
	// Judged under the act's authority (B-466), as the entry is bounded
	// below: until 2026-12-09 this read the caller's capability alone, so a
	// handler's own-behalf configure was refused here and the own-behalf
	// bound below was unreachable.
	if resp := hctx.CheckActPath("configure", PolicyPathPrefix+"/"+pe.PeerPattern); resp != nil {
		return resp, nil
	}
	// §3.6 / §5.2 grant_readable at configure (0.8.3.24, P-2): a stored policy
	// grant is a ceiling every later mint is bounded by, so an unreadable one is
	// refused here rather than stored (keystone §5: all five stored them).
	if resp := unreadableGrantRefusal(pe.Grants); resp != nil {
		return resp, nil
	}
	// Core post-0.8.3.25 rev 14 S-15: at a caller's request the entry is
	// attenuated from the caller's presented capability — rule 1, its grants
	// are within it; rule 2, expires_at no later; rule 3, minted_under = the token,
	// and a mint under the entry treats it as absent once that link fails.
	// The peer sets both fields; whatever the caller supplied is dropped, and
	// an entry the peer writes itself carries neither. (A raw tree:put on
	// system/capability/policy/ is not bounded here: write authority over
	// that subtree is authority over everything an entry there can grant.)
	pe.ExpiresAt, pe.MintedUnder = nil, nil
	policyPath := PolicyPathPrefix + "/" + pe.PeerPattern
	var retention *handler.BoundRetention
	// Which authority is the dispatch's explicit state (B-466; -F F17), never
	// the author: a sub-dispatch's author defaults to this peer, and reading
	// it as the peer's own act let one write an unbounded entry.
	authority, own := hctx.ActAuthority()
	if !own && authority.ContentHash.IsZero() {
		return handler.NewErrorResponse(403, "capability_denied",
			"configure: no authority to bound the entry under — not a caller's request, not a handler's own sub-dispatch, and not the peer's own act (B-466)")
	}
	if !own {
		// Core -N rule 4 (configure's Order: the path check's 403, then
		// this one, then scope_exceeds_authority): the entry is judged as a
		// delegation from the authority configure runs under. The entry
		// carries no caveat of its own (no new field, -N N-g): every
		// handshake and renew under it reads its minted_under chain. The
		// withdrawal form (grants: []) passes nothing on and is never
		// refused for a caveat (N-e).
		if len(pe.Grants) > 0 {
			if _, cerr := hctx.MintCaveats(authority, uint64(time.Now().UnixMilli())); cerr != nil {
				return handler.NewErrorResponse(403, "capability_denied", "configure: "+cerr.Error())
			}
		}
		frame, ferr := hctx.AuthorityFrame(authority)
		if ferr != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"the authority configure runs under does not resolve to a granter (S-15): "+ferr.Error())
		}
		if err := corecap.WithinCaller(pe.Grants, authority, frame, hctx.LocalPeerID); err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority",
				"the policy entry's grants must be within the authority configure runs under (S-15): "+err.Error())
		}
		bound, err := corecap.BoundFromCaller(authority)
		if errors.Is(err, ecerrors.ErrCapabilityExpired) {
			return handler.NewErrorResponse(403, "capability_expired", err.Error())
		}
		if err != nil {
			return handler.NewErrorResponse(403, "scope_exceeds_authority", err.Error())
		}
		// The stored chain is authority configure keeps for later, so it is
		// held — retained under this entry's generation — and ends when the
		// entry is no longer bound: its removal, a configure at the same key,
		// §6.9a.1's canonicalization (core C DRAFT 10 item 3c).
		retention, err = hctx.BeginBoundRetention(policyPath, handler.PolicyAuthority(bound.MintedUnder))
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
		defer retention.Abandon()
		if err := hctx.KeepCapability(authority, retention.Effect()); err != nil {
			return handler.NewErrorResponse(500, "internal_error",
				"failed to persist the capability chain configure runs under (S-15 rule 3): "+err.Error())
		}
		pe.ExpiresAt, pe.MintedUnder = bound.ExpiresAt, &bound.MintedUnder
	}
	// An empty `grants` array is VALID and meaningful — the *withdrawal* form
	// (PROPOSAL-CAPABILITY-EMPTY-GRANTS-AND-POLICY-WITHDRAWAL / arch ROUTING-2026-08-17-f
	// D2). Because an exact-match entry suppresses the `default` fallback by existing,
	// an empty entry means "this peer matches and is granted nothing": at `request` it
	// is the per-peer ceiling, so every non-empty request fails subset-validation with
	// 403 scope_exceeds_authority (see handleRequest step 2); at §4.4 authenticate it is
	// a union term contributing nothing, so the peer still receives the SHOULD floor.
	// It is a withdrawal, not a ban. `configure` MUST NOT reject `grants: []` — rejecting
	// it (the prior behavior) left withdrawal expressible only via *removal*, which drops
	// the peer through to `default` (public scope on a sharing deployment) — the
	// conservative-looking guard producing the more permissive outcome. (Distinct from
	// `request`/`delegate`, which mint tokens and still reject empty grants below.)

	// v7.65 §3.6 rule 3 lazy-canonicalization: if the pattern is Base58
	// (wire peer_id form, not hex content_hash), check whether we can
	// canonicalize now. If the peer's public_key is reachable from the
	// pattern itself (identity-form PeerID), we could canonicalize at mint;
	// if not (SHA-256-form or pubkey-unknown identity-form), the entry stays
	// in pending state until first contact. Either way emit a debug log so
	// operators see the canonicalization trajectory.
	if h.debugLog != nil && pe.PeerPattern != policyFallbackSegment {
		isHexForm := len(pe.PeerPattern) == peerPatternHexLen && isHexString(pe.PeerPattern)
		if !isHexForm {
			// Pattern is Base58 (wire peer_id) — §3.6 lazy-canon mint.
			if pub, _, ok := crypto.DerivePeerFromPeerID(crypto.PeerID(pe.PeerPattern)); ok {
				_ = pub
				h.debugLog("v7.65 §3.6 rule 3: Base58 identity-form peer_pattern minted; canonicalization deferred to first cap-match (lookupPolicy will rewrite hex+delete Base58); pattern=%s", pe.PeerPattern)
			} else {
				h.debugLog("v7.65 §3.6 rule 3: Base58 SHA-256-form peer_pattern minted for unknown peer; pending-canonicalization until handshake reveals public_key; pattern=%s", pe.PeerPattern)
			}
		}
	}

	entryEnt, err := pe.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build policy-entry: "+err.Error())
	}
	if _, err := hctx.Store.Put(entryEnt); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to store policy-entry: "+err.Error())
	}
	if _, err := hctx.TreeSet(policyPath, entryEnt.ContentHash, "capability-configure"); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to bind policy-entry at "+policyPath+": "+err.Error())
	}
	if retention != nil {
		if err := retention.Bound(); err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
	}

	return handler.NewResponse(200, types.TypeCapPolicyEntry, pe)
}

// clampMintExpiry computes a request-minted token's expires_at as the MIN of
// every DEFINED temporal ceiling (§6.2 request step 4, the §5.6 construction
// generalized from ROLE to `request` — PROPOSAL-CAPABILITY-MINT-TEMPORAL-CEILING):
//
//	MIN(callerExp, createdAt + policyTTLMs, createdAt + reqTTLMs)
//
// A request-minted token is a ROOT cap (parent:null), so §5.6's parent→child
// expiry attenuation cannot reach it; without this clamp a caller could mint a
// token that outlives the very capability that authorized it, or the ttl_ms the
// policy that ceilinged it declared. Only defined values participate; callerExp
// is absolute, the two ttl_ms values are relative to createdAt. Per CAP-6
// (0.8.1, ENTITY-CORE-PROTOCOL §5.6 rule 2) a NIL ttl_ms is "not defined" (no
// bound from that source), but a ttl_ms of 0 is DEFINED and means expire
// immediately — its term is createdAt+0 = createdAt. nil is the only "no bound"
// spelling; 0 is never it. If nothing is defined, the result is nil (no expiry).
func clampMintExpiry(createdAt uint64, callerExp, policyTTLMs, reqTTLMs *uint64) *uint64 {
	var out *uint64
	clamp := func(candidate uint64) {
		if out == nil || candidate < *out {
			c := candidate
			out = &c
		}
	}
	// A ttl_ms so large that createdAt+ttl overflows uint64 is treated as
	// "no bound from this source" — the term drops out (matching rust's
	// `created_at.checked_add(ttl)` → None). Wrapping would mint a token born
	// already-expired from a huge ttl, silently inverting the requester's
	// intent; dropping the term leaves the other (real) ceilings to bind.
	addTTL := func(ttl uint64) (uint64, bool) {
		sum := createdAt + ttl
		if sum < createdAt {
			return 0, false // overflow
		}
		return sum, true
	}
	if callerExp != nil {
		clamp(*callerExp)
	}
	if policyTTLMs != nil {
		if v, ok := addTTL(*policyTTLMs); ok {
			clamp(v)
		}
	}
	if reqTTLMs != nil {
		if v, ok := addTTL(*reqTTLMs); ok {
			clamp(v)
		}
	}
	return out
}

// isHexString reports whether s consists only of lowercase hex digits.
// Lowercase only: path segments are lowercase-hex-normative (RT-14), and §6.2's
// classification order (X-7 step 3) reads "a lowercase hex digit"; an uppercase
// A-F value goes on to the Base58 decode test.
// Used by handleConfigure to distinguish canonical hex peer_pattern from
// Base58 wire-form peer_pattern under v7.65 §3.6 rule 3.
func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// lookupPolicy resolves the policy entry for a caller. Returns (entry, false)
// when no policy applies.
//
// v7.65 §3.6 (canonicalization timing) supersedes the v7.64 dual-form
// semantics: the resolution order below is the legacy-decode site for §5
// wire-acceptance + §3.6 rule 3 lazy-canonicalization. Hex (canonical)
// always wins; Base58 fallback is the pending-canonicalization state and
// triggers canonicalizePolicyEntry on hit (rewrite hex, delete Base58).
//
// Per v7.65 §3.6, the resolution order is:
//
//  1. Hex form: PolicyPathPrefix/{caller_hex} — canonical, written when the
//     operator already has the peer's public_key / system/peer entity (always
//     available via DerivePeerFromPeerID for identity-form PeerIDs).
//  2. Base58 form: PolicyPathPrefix/{caller_peer_id_base58} — operator
//     convenience for SHA-256-form peers OR pre-tooling operator pasting a
//     handle before first contact. Resolves to the same peer; per §2.3
//     self-healing canonicalization, the handler MAY canonicalize on first
//     match (write hex, delete Base58 — both safe under partial failure).
//  3. Default: PolicyPathPrefix/default — fallback for unknown peers.
//
// If both hex and Base58 entries exist for the same peer (inconsistent state
// — should not happen with normal tooling), the hex form wins per §2.2.
func (h *Handler) lookupPolicy(hctx *handler.HandlerContext, caller hash.Hash, callerPeerID crypto.PeerID) (entry types.CapabilityPolicyEntryData, ok, exact bool) {
	if hctx.LocationIndex == nil || hctx.Store == nil {
		return types.CapabilityPolicyEntryData{}, false, false
	}
	callerHex := hex.EncodeToString(caller.Bytes())
	// 1. Hex form: canonical precedence.
	if entry, ok := readPolicyEntry(hctx, callerHex); ok {
		return entry, true, true
	}
	// 2. Base58 form: pre-policy affordance for hash-form peers.
	if len(callerPeerID) > 0 {
		if entry, ok, readable := readPolicyEntryState(hctx, string(callerPeerID)); ok {
			// An entry the peer cannot read is dead where it is: it is not
			// rewritten into a readable one at the hex key (-F F12).
			if !readable {
				return entry, true, true
			}
			// v7.65 §3.6 rule 3 lazy-canon canonicalization event:
			// the pattern was in pending state (Base58 form, no hex shadow);
			// first contact has revealed the caller's identity. Rewrite the
			// entry to canonical hex form and delete the Base58 shadow.
			// Both ops are idempotent; partial failure leaves the system in
			// a state where the next match heals it (hex precedence ensures
			// no double-apply). Emit a debug log so operators see the canon
			// trajectory.
			if h.debugLog != nil {
				h.debugLog("v7.65 §3.6 rule 3: canonicalizing peer_pattern on first cap-match (Base58=%s → hex=%s)", callerPeerID, callerHex)
			}
			canonicalizePolicyEntry(hctx, entry, callerHex, string(callerPeerID))
			return entry, true, true
		}
	}
	// 3. Default-for-unknown-peers entry.
	if entry, ok := readPolicyEntry(hctx, policyFallbackSegment); ok {
		return entry, true, false
	}
	return types.CapabilityPolicyEntryData{}, false, false
}

// canonicalizePolicyEntry implements §2.3 self-healing canonicalization:
// write an equivalent hex-form entry, then delete the Base58 entry. Both
// ops are idempotent. Soft-fail on any error — the precedence rule in
// lookupPolicy means a partial state is correctly resolved on the next
// match (hex wins; Base58 is a redundant shadow that the next call retries
// to delete).
func canonicalizePolicyEntry(hctx *handler.HandlerContext, entry types.CapabilityPolicyEntryData, hexPattern, base58Pattern string) {
	// Build a hex-form entry with the same grants/metadata; only PeerPattern
	// changes. The new entry's content_hash is different from the Base58 one
	// (different peer_pattern bytes), so the canonicalization produces a new
	// entity on the store.
	canonical := entry
	canonical.PeerPattern = hexPattern
	canonicalEnt, err := canonical.ToEntity()
	if err != nil {
		return
	}
	if _, err := hctx.Store.Put(canonicalEnt); err != nil {
		return
	}
	hexPath := PolicyPathPrefix + "/" + hexPattern
	// The same authority moves to the canonical key, so what it relies on
	// stays held: its chain is retained under the hex path's generation
	// before the Base58 binding goes, and that removal releases nothing the
	// moved entry still relies on (core C DRAFT 10 item 3c, per target).
	var retention *handler.BoundRetention
	if a, ok := handler.BoundAuthority(canonicalEnt); ok {
		if retention, err = hctx.BeginBoundRetention(hexPath, a); err != nil {
			return
		}
		defer retention.Abandon()
		if err := retainStoredChain(hctx, *entry.MintedUnder, retention.Effect()); err != nil {
			return
		}
	}
	if _, err := hctx.TreeSet(hexPath, canonicalEnt.ContentHash, "capability-canonicalize"); err != nil {
		// Hex write failed; leave Base58 entry in place — next match retries.
		return
	}
	if retention != nil {
		if err := retention.Bound(); err != nil {
			return
		}
	}
	// Idempotent delete of the Base58 entry. Failure is non-fatal — next
	// match will retry the delete.
	base58Path := PolicyPathPrefix + "/" + base58Pattern
	_, _, _, _ = hctx.TreeRemove(base58Path, "capability-canonicalize")
}

// retainStoredChain retains, under effect, the chain configure stored for an
// entry minted under the token mintedUnder: every link from it to its root,
// read from the peer's own durable store. A link not there is an error.
func retainStoredChain(hctx *handler.HandlerContext, mintedUnder hash.Hash, effect string) error {
	durable := store.DurableContent(hctx.Store)
	cur, ok := durable.Get(mintedUnder)
	if !ok {
		return fmt.Errorf("stored chain: %s is not held", mintedUnder)
	}
	chain, err := corecap.CollectAuthorityChain(cur, durable.Get)
	if err != nil {
		return err
	}
	for _, l := range chain {
		if err := store.Retain(durable, l.ContentHash, effect); err != nil {
			return err
		}
	}
	return nil
}

func readPolicyEntry(hctx *handler.HandlerContext, pattern string) (types.CapabilityPolicyEntryData, bool) {
	entry, ok, _ := readPolicyEntryState(hctx, pattern)
	return entry, ok
}

// readPolicyEntryState is readPolicyEntry, and whether the entry could be
// read at all. An entry bound at the path that is not held, or that does not
// decode as a policy entry, still matches and grants nothing (core -F
// Amendment 3 F12): it is never read as absent, so it never falls back to
// `default`. readable is false for it, and nothing rewrites it.
func readPolicyEntryState(hctx *handler.HandlerContext, pattern string) (entry types.CapabilityPolicyEntryData, ok, readable bool) {
	path := PolicyPathPrefix + "/" + pattern
	h, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return types.CapabilityPolicyEntryData{}, false, false
	}
	ent, ok := hctx.Store.Get(h)
	if !ok {
		return corecap.UnreadablePolicyEntry(), true, false
	}
	entry, err := corecap.DecodePolicyEntry(ent)
	if err != nil {
		return corecap.UndecodablePolicyEntry(ent), true, false
	}
	// An entry that is expired, or whose parent is expired or revoked, still
	// matches and grants nothing, so it suppresses `default` (0.8.3.26 §6.2
	// configure; F98). Liveness is read from durable state, never the
	// request's view.
	if !corecap.PolicyEntryLive(entry, store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)) {
		return corecap.DeadPolicyEntry(entry), true, true
	}
	return entry, true, true
}

// validatePeerPattern classifies a policy peer_pattern at `configure` in the one
// order §6.2 states (PROPOSAL-POST-0.8.3.24 X-7, folding at 0.8.3.25); the first
// step that applies decides the outcome:
//
//  1. the literal "default" → the default entry;
//  2. is_canonical_peer_id(p) (§5.2) → the Base58 form;
//  3. non-empty and all lowercase hex → the hex form if it is "00" followed by
//     64 hex digits (X-1: an identity hash is a floor hash on every home, §4.5a
//     item 1a), otherwise invalid_request;
//  4. decode_peer_id(p) (§7.4) decodes → unsupported_key_type (a peer-id in a
//     form §1.5 does not admit — the same predicate a `peers` value uses);
//  5. anything else → invalid_request.
//
// It returns the refusal CODE a caller passes straight to the wire ("" on
// success); never the no-such-spec `invalid_peer_pattern` (P-8).
//
// Before X-7 go tested the 66-character width first and the hex alphabet second:
// a 66-character hex value not starting "00" was ACCEPTED (it can never match a
// caller), a short lowercase-hex value that Base58-decodes was
// unsupported_key_type, and a 66-character non-hex value never reached the
// decode test.
func validatePeerPattern(p string) (code string, err error) {
	if p == policyFallbackSegment {
		return "", nil
	}
	if crypto.IsCanonicalPeerID(crypto.PeerID(p)) {
		return "", nil
	}
	if p != "" && isHexString(p) {
		if len(p) == peerPatternHexLen && strings.HasPrefix(p, "00") {
			return "", nil
		}
		return "invalid_request", fmt.Errorf("policy-entry.peer_pattern: a %d-char lowercase-hex value is not \"00\" followed by 64 hex digits, the only hex form a system/peer identity hash takes (§6.2, §4.5a item 1a, X-1/X-7)", len(p))
	}
	// §7.4 "decodes" — crypto.DecodesAsPeerID, not `Decode() == nil`: a key_type
	// of 0xFF decodes (go's decoder refused it until 2026-10-06, which answered
	// invalid_request here), and so does a well-formed code above 0xFF.
	if crypto.DecodesAsPeerID(crypto.PeerID(p)) {
		return "unsupported_key_type", fmt.Errorf("policy-entry.peer_pattern %q decodes as a peer-id but is not the one form §1.5 admits for its key_type (X-7 step 4)", p)
	}
	return "invalid_request", fmt.Errorf("policy-entry.peer_pattern MUST be one of the three §6.2 forms: %q, \"00\" + 64 lowercase hex, or a canonical Base58 peer-id (got len=%d, none of the three)",
		policyFallbackSegment, len(p))
}

// mintAndReturn signs the supplied token data, persists token +
// signature into the content store, and returns a system/capability/grant
// result with the issued token + signature + granter identity in `included`
// (V7 v7.62 §7 result envelope shape).
func (h *Handler) mintAndReturn(
	hctx *handler.HandlerContext,
	keypair crypto.Keypair,
	identity entity.Entity,
	childData types.CapabilityTokenData,
) (*handler.Response, error) {
	format := mintFormat(hctx, childData)
	capEnt, err := childData.ToEntityFormat(format)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build token entity: "+err.Error())
	}
	sig := keypair.Sign(capEnt.ContentHash.Bytes())
	sigEnt, err := types.SignatureData{
		Target: capEnt.ContentHash,
		Signer: identity.ContentHash,

		Signature: sig,
	}.ToEntityFormat(format)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to build signature entity: "+err.Error())
	}
	if _, err := hctx.Store.Put(identity); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to store granter identity: "+err.Error())
	}
	if _, err := hctx.Store.Put(capEnt); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to store token entity: "+err.Error())
	}
	if _, err := hctx.Store.Put(sigEnt); err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to store signature entity: "+err.Error())
	}
	// Core -K K3 (§6.2 request step 4): a root `request` mints is recorded
	// before it is returned; a failed record write fails the mint (500
	// storage_error / 507) and returns no token. A `delegate` child is not
	// recorded — its chain's root is.
	if childData.Parent == nil {
		if err := hctx.RecordIssuance(capEnt); err != nil {
			return nil, fmt.Errorf("request: %w", err)
		}
	}

	resp, err := handler.NewResponse(200, types.TypeCapGrant, types.CapabilityGrantData{
		Token: capEnt.ContentHash,
	})
	if err != nil {
		return nil, err
	}
	resp.Included = map[hash.Hash]entity.Entity{
		capEnt.ContentHash:   capEnt,
		sigEnt.ContentHash:   sigEnt,
		identity.ContentHash: identity,
	}
	// SDK SHOULD include the full authority chain for cross-peer use
	// (V7 v7.62 §7). When the child has a parent, walk the chain and
	// include each cap + its signature + its granter identity. Errors
	// here are non-fatal — the minted token is still returned with at
	// least the leaf bundle.
	if childData.Parent != nil {
		chainResolver := capabilityChainResolver(hctx)
		if parentEnt, ok := chainResolver(*childData.Parent); ok {
			addChainToIncluded(resp.Included, parentEnt, chainResolver, hctx)
		}
	}
	return resp, nil
}

// mintFormat is the content_hash_format a minted token is authored under.
// V7 §4.5a item 5: a child keeps its parent's, so the chain stays one format.
// Item 1: a root returned to a caller on a negotiated connection is minted
// for that connection, under its active format. Otherwise — a local caller,
// or a binding that negotiates nothing — the home.
func mintFormat(hctx *handler.HandlerContext, childData types.CapabilityTokenData) byte {
	if childData.Parent != nil {
		return childData.Parent.Algorithm
	}
	if cs, ok := hctx.ConnectionState.(*protocol.ConnectionState); ok && cs != nil && cs.Completed {
		return cs.ActiveHashFormat
	}
	return entity.DefaultHashAlgorithm()
}

// capabilityChainResolver resolves cap-chain ancestors out of the local
// store first, falling back to the envelope's included map (the
// store-then-included precedence used elsewhere).
func capabilityChainResolver(hctx *handler.HandlerContext) func(hash.Hash) (entity.Entity, bool) {
	return func(h hash.Hash) (entity.Entity, bool) {
		if hctx.Store != nil {
			if ent, ok := hctx.Store.Get(h); ok {
				return ent, true
			}
		}
		if hctx.Included != nil {
			if ent, ok := hctx.Included[h]; ok {
				return ent, true
			}
		}
		return entity.Entity{}, false
	}
}

// addChainToIncluded walks parent links from the given cap and adds each
// cap + signature + granter identity to `included`. Bounded by
// corecap chain depth via the standard CollectAuthorityChain primitive.
func addChainToIncluded(
	included map[hash.Hash]entity.Entity,
	cap entity.Entity,
	resolve func(hash.Hash) (entity.Entity, bool),
	hctx *handler.HandlerContext,
) {
	chain, err := corecap.CollectAuthorityChain(cap, resolve)
	if err != nil {
		return
	}
	for _, link := range chain {
		included[link.ContentHash] = link
		capData, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			continue
		}
		// Granter identity.
		if granterHash, single := capData.Granter.SingleHash(); single {
			if granterEnt, ok := resolve(granterHash); ok {
				included[granterHash] = granterEnt
			}
		}
		// Signature lives at the V7 §3.5 invariant pointer path.
		if granterHash, single := capData.Granter.SingleHash(); single {
			if granterEnt, ok := resolve(granterHash); ok {
				if granterData, err := types.PeerDataFromEntity(granterEnt); err == nil {
					// v7.65 §1.5/§3.5: peer_id derives from (public_key, key_type).
					if ktByte, ktOK := granterData.KeyTypeByte(); ktOK {
						if granterPID, pidErr := crypto.PeerIDFromPublicKey(granterData.PublicKey, ktByte); pidErr == nil {
							sigPath := types.InvariantSignaturePath(string(granterPID), link.ContentHash)
							if hctx.LocationIndex != nil {
								if sigHash, ok := hctx.LocationIndex.Get(sigPath); ok {
									// Carried only when it is the granter's signature
									// over this link (§3.5's read recipe): anything else
									// at the pointer is not found here.
									if sigEnt, ok := resolve(sigHash); ok && corecap.IsSignatureBy(sigEnt, granterEnt, link.ContentHash) {
										included[sigHash] = sigEnt
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

// requireAttenuation verifies that every entry in `child` is covered by
// some entry in `parent`, BOTH read in the local frame. That is right only
// when both are this peer's own (the policy ceiling); a presented capability
// is read in its granter's frame (corecap.WithinCaller).
func requireAttenuation(child, parent []types.GrantEntry, localPeerID crypto.PeerID) error {
	parentToken := types.CapabilityTokenData{Grants: parent}
	childToken := types.CapabilityTokenData{Grants: child}
	if !corecap.IsAttenuated(childToken, parentToken, localPeerID, localPeerID, localPeerID) {
		return fmt.Errorf("requested scope is not a subset of the bounding capability")
	}
	return nil
}
