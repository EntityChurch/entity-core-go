package protocol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DispatchEnvelope processes an incoming wire envelope from a remote peer.
// Returns an execute response envelope, or an error.
// For locally-originated envelopes that may target remote peers, use DispatchLocalEnvelope.
func (d *Dispatcher) DispatchEnvelope(ctx context.Context, env entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	// Validate all entity hashes.
	if err := env.ValidateAll(); err != nil {
		d.diagnoseEnvelope("incoming", env)
		return entity.Envelope{}, fmt.Errorf("validate envelope: %w", err)
	}

	root := env.Root
	d.debugf("dispatch: root_type=%s", root.Type)

	switch root.Type {
	case types.TypeExecute:
		resp, err := d.handleExecute(ctx, env, connState)
		if err == nil && connState != nil && connState.SessionBinding != nil {
			resp = nameTheRequest(resp, root.ContentHash)
		}
		return resp, err
	case types.TypeExecuteResponse:
		// Responses are correlated by the caller, not dispatched.
		return entity.Envelope{}, fmt.Errorf("unexpected execute response in dispatch")
	default:
		return entity.Envelope{}, fmt.Errorf("unknown root type: %s", root.Type)
	}
}

// handleSessionConnect is the connect branch on a session (core post-0.8.3.25
// S-2, S-6): authenticate once, before establishment (a second is 409
// connection_already_established); renew and ping only after it (before:
// 409 connection_sequence_error); hello is not a request on a session.
func (d *Dispatcher) handleSessionConnect(ctx context.Context, handlerPath string, execData types.ExecuteData, env entity.Envelope, cs *ConnectionState) (entity.Envelope, error) {
	switch execData.Operation {
	case "authenticate":
		if cs.Completed {
			return d.makeErrorResponse(execData.RequestID, 409, "connection_already_established", "a second authenticate on an established session (S-2)")
		}
	case "renew", "ping":
		if !cs.Completed {
			return d.makeErrorResponse(execData.RequestID, 409, "connection_sequence_error", execData.Operation+" before the session is established (S-6)")
		}
	case "hello":
		return d.makeErrorResponse(execData.RequestID, 409, "connection_sequence_error", "on a session the responder's hello is its first frame; there is no hello request (S-2)")
	default:
		return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation", "connect operation not implemented: "+execData.Operation)
	}
	return d.dispatchToHandler(ctx, handlerPath, execData, env, cs)
}

func (d *Dispatcher) handleExecute(ctx context.Context, env entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("decode execute: %w", err)
	}

	// PD-1h / §1.4 dispatch routing + §9.1 (ruled 2026-08-31 → entity-core-
	// protocol ba2f5a3, 0.8.2.2). An inbound EXECUTE whose HANDLER uri names a
	// peer_id that is not us MUST be refused at canonicalization — 400
	// invalid_request — BEFORE handler resolution AND before the connect branch.
	// §6.5 step 3 is a GATE, not an ordering preference: an impl MUST NOT reach
	// the refusal by stripping the peer id, resolving the LOCAL handler, and
	// letting the §5.2 peers dimension decide — that path lets a grant carrying a
	// matching `peers` scope authorize a foreign namespace, the live escalation
	// this closes (P1 → 200 in the minority-of-6). The peers dimension is
	// evaluated on §1.4's INTERNAL-dispatch class only, unreachable from the
	// inbound wire by construction.
	//
	// This gates the HANDLER uri's peer segment (execData.URI), NOT the resource
	// target: a tree:put to entity://{local}/system/tree with
	// Resource.Targets[0]=/{other}/… is the universal-address-space slot (§1.4)
	// and stays conformant — ExtractPeer reads the handler uri, which is local
	// there. Same extract_peer as §5.2 Dimension 4 (core/capability), one
	// implementation, so routing and authorization cannot diverge.
	//
	// 0.8.3.24 (P-5, §4.7 address table, §6.5): a wire EXECUTE whose handler
	// path fails validate_absolute_path is 400 invalid_path, ordered BEFORE the
	// foreign-namespace row. Without it a non-canonical peer-id segment passed
	// isPeerID's shape test and was answered as foreign (400 invalid_request),
	// and a segment that is no peer-id at all fell through to handler
	// resolution. Wire dispatch only (connState != nil): internal dispatch
	// builds its own URIs and is §1.4's other class.
	if connState != nil && absoluteURIPathInvalid(execData.URI) {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_path",
			"EXECUTE handler uri "+execData.URI+" is not a valid absolute path (§5.4 validate_absolute_path; §4.7, §6.5, 0.8.3.24)")
	}
	if target := capability.ExtractPeer(execData.URI, d.LocalPeerID); target != d.LocalPeerID {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
			"EXECUTE handler uri targets non-local peer_id "+string(target)+
				": this peer dispatches only its own namespace (§1.4 dispatch routing; §9.1)")
	}

	handlerPath := entity.ExtractHandlerPath(execData.URI)
	d.debugf("execute: req=%s uri=%s op=%s", execData.RequestID, execData.URI, execData.Operation)
	isConnect := handlerPath == connectPath || (len(handlerPath) > len(connectPath) && handlerPath[:len(connectPath)+1] == connectPath+"/")

	// Core post-0.8.3.25 S-12: a session carries only frames its
	// authenticated peer authored. After the address gate and before any
	// signature: an EXECUTE whose author is another peer, or one with no
	// author whose target is not system/protocol/connect, is 401
	// not_session_author. A relay writing a stranger's envelope onto its own
	// session is exactly the first case.
	// Core post-0.8.3.25 S-5's address-gate rows (on a session): a
	// request_id over 128 bytes, and an authored EXECUTE that does not name
	// this peer as its audience or carries no issued_at, are 400
	// invalid_request — ahead of authorship and the signature.
	if connState != nil && connState.SessionBinding != nil {
		if len(execData.RequestID) > maxRequestIDLen {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_request", "request_id longer than 128 bytes (S-5)")
		}
		if !execData.Author.IsZero() {
			if execData.Audience != string(d.LocalPeerID) {
				return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
					fmt.Sprintf("audience %q is not this peer; a signed request names its receiver (S-5)", execData.Audience))
			}
			if execData.IssuedAt == 0 {
				return d.makeErrorResponse(execData.RequestID, 400, "invalid_request", "issued_at is required on a signed request (S-5)")
			}
		}
	}

	if connState != nil && connState.SessionBinding != nil {
		if execData.Author.IsZero() && !isConnect {
			return d.makeErrorResponse(execData.RequestID, 401, "not_session_author",
				"an EXECUTE with no author on a session must target system/protocol/connect (S-12)")
		}
		if !execData.Author.IsZero() && connState.Completed && execData.Author != connState.RemoteIdentityHash {
			return d.makeErrorResponse(execData.RequestID, 401, "not_session_author",
				"this EXECUTE's author is not the session's authenticated peer; a session carries only frames its peer authored (S-12)")
		}
		if isConnect {
			return d.handleSessionConnect(ctx, handlerPath, execData, env, connState)
		}
	}

	// Connect path: no auth required, but only before connection is established.
	if isConnect {
		// §4.7 / §6.5 (0.8.3.10, supersedes PD-1g's 400): a well-formed connect
		// operation this peer does not implement is 501 unsupported_operation —
		// the same disposition as any unimplemented operation, distinct from the
		// 409 state-conflict rows (a second hello → connection_already_established;
		// a §4.6 replay → invalid_nonce) and from a malformed request. 0.8.2.30
		// made an unimplemented connect op 501, and 0.8.3.10's total refusal order
		// keeps it there; go previously read it as 400 invalid_request (PD-1g).
		// Recognized connect ops fall through to the state-based dispatch below.
		switch execData.Operation {
		case "hello", "authenticate", "ping":
			// recognized — continue
		default:
			return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation",
				"connect operation not implemented: "+execData.Operation+" (§4.7, 0.8.3.10)")
		}
		// §5.1 keepalive ping: the one connect-handler op gated the INVERSE
		// way — it rides only an ESTABLISHED connection (ValidateConnection-
		// Sequence enforces Completed). Like hello/authenticate it skips the
		// capability verification below: the ping proves protocol-level
		// liveness of the session itself and carries no authority.
		if execData.Operation == "ping" {
			if connState != nil {
				if err := ValidateConnectionSequence(connState, execData.Operation); err != nil {
					// §4.7 out-of-order row (0.8.2.4): a pre-handshake ping is an
					// operation this peer implements arriving in a state that
					// forbids it → 409 connection_sequence_error. (Was 403
					// connection_required — a code that appears in no spec; the
					// §4.7 table has no such row, and the failure is a state
					// conflict, the same class as a second hello mid-handshake.)
					return d.makeErrorResponse(execData.RequestID, 409, "connection_sequence_error", err.Error())
				}
			}
			return d.dispatchToHandler(ctx, handlerPath, execData, env, connState)
		}
		if connState != nil && connState.Completed {
			// RT-6 (§4.6): a second authenticate on an already-established
			// connection replays the consumed single-use nonce. The anti-replay
			// property MUST surface as 401 invalid_nonce — the mechanism
			// (established-state tracking here) is impl-defined, only the status
			// is pinned. A generic 409 connection_already_established
			// under-signals the replay to the peer, so authenticate is special-
			// cased; other connect ops keep 409. (Fresh-connection re-handshakes
			// — R3a idempotency — carry a fresh nonce and never reach this path.)
			if execData.Operation == "authenticate" {
				return d.makeErrorResponse(execData.RequestID, 401, "invalid_nonce", "authenticate nonce already consumed (single-use per §4.6; connection already established)")
			}
			return d.makeErrorResponse(execData.RequestID, 409, "connection_already_established", "connection already established")
		}
		if connState != nil {
			if err := ValidateConnectionSequence(connState, execData.Operation); err != nil {
				// FM-1 (§4.7 row 6, ruled 2026-08-30 →
				// entity-core-protocol 804876e). An `authenticate` arriving
				// before any `hello` nonce was issued is the wire form of the
				// replay attack §4.6 step 1 exists to stop: a captured
				// authenticate replayed onto a fresh connection IS an
				// authenticate-before-hello. It MUST surface as 401
				// invalid_nonce — the same status as the established-connection
				// replay special-cased above (RT-6) — because a 409/state-conflict
				// under-signals the replay (§4.6 Hardening). Completed is already
				// false here (that branch returned), so an authenticate reaching
				// this point is exactly the pre-hello case.
				if execData.Operation == "authenticate" {
					return d.makeErrorResponse(execData.RequestID, 401, "invalid_nonce", "authenticate before hello: no nonce has been issued for this connection (§4.6 single-use nonce; FM-1)")
				}
				// §4.7 out-of-order row (0.8.2.4) → 409 connection_sequence_error.
				// Reached by a SECOND hello mid-handshake: ValidateConnectionSequence
				// now returns ErrConnectionSequence for a hello arriving while
				// Phase == "awaiting_authenticate" (before this it returned nil and
				// the second hello re-issued a nonce, leaving this arm dead).
				// authenticate-before-hello is special-cased to 401 invalid_nonce
				// just above (FM-1, and §4.7 pins that input as invalid_nonce, NOT
				// connection_sequence_error); ping is handled earlier; unknown ops
				// were diverted to 400 invalid_request.
				return d.makeErrorResponse(execData.RequestID, 409, "connection_sequence_error", err.Error())
			}
		}
		return d.dispatchToHandler(ctx, handlerPath, execData, env, connState)
	}

	// Non-connect EXECUTE before the handshake completes (§4.2 third
	// pre-authorization rule + §5.2a; ENTITY-CORE-PROTOCOL 0.8.2.5 note under
	// §4.7). It carries no verified signer, so it is AUTH-class, not authz-class:
	// §5.2a's discriminator puts an EXECUTE that cannot be authenticated at 401
	// authentication_failed. Ruled at 0.8.1 (F32 replaced this bullet's blanket
	// 403 with the auth/authz split); go emitted 403 connection_required — a code
	// in no spec set, named non-conformant by the 0.8.2.5 note — because it read
	// §4.7's connection-state vocabulary, where the rule is not findable. 403 is
	// wrong here twice: it is the retired blanket status AND it asserts
	// "authenticated but not permitted", false of an input with no verified signer.
	if connState != nil && !connState.Completed {
		return d.makeErrorResponse(execData.RequestID, 401, "authentication_failed", "connection not established: EXECUTE carries no verified signer (§4.2 pre-authorization / §5.2a auth-class)")
	}

	// EXTENSION-SIGNALING §6.5 (b) "Wielding", receive half. If the EXECUTE
	// names a capability it did NOT inline, and that hash is one we authored
	// as a reciprocal grant, supply the triple from our own side before
	// verification. Every downstream check — grantee resolution,
	// grantee == author, the §5.5 chain walk — then runs unchanged on the
	// augmented set, so this widens what RESOLVES, never what PASSES.
	env = d.resolveAuthoredGrant(env, execData)

	// Verify request integrity.
	//
	// V7 v7.71 §A4-AUTHZ status+code discrimination (the AUTHZ-* matrix
	// regression pin). VerifyRequestWithBinding aggregates several distinct
	// sentinel classes; the wire surface MUST surface the domain-defined
	// code per V7 §3.3, NOT a catch-all default like
	// `authentication_failed` / `verification_failed`. The four cases:
	//
	//   - ErrUnresolvableGrantee  → 401 unresolvable_grantee (PR-3 single
	//     401 carve-out / §5.2 grantee resolution)
	//   - ErrCapabilityRevoked    → 403 capability_revoked   (core rev 4
	//     L-18: the one revocation surface, everywhere — the ROLE §5.5
	//     401 carve-out is deleted.)
	//   - ErrCapabilityDenied     → 403 capability_denied    (the §5.2
	//     authorization-domain default: cap structure / chain link /
	//     attenuation / granter unresolvable / expiry / etc.)
	//   - ErrAuthenticationFailed → 401 authentication_failed (auth-class
	//     failures: missing author / signer-author mismatch / signature
	//     verify fail / unsupported key_type)
	//
	// An error matching no sentinel still fails closed, as 403 capability_denied
	// — the §5.2 authorization-domain default above, and a pair §4.7's registry
	// has. This read 403 authentication_failed until 2026-10-05: a 401 code on a
	// 403, the very pair our own AUTHZ-NO-CATCHALL-1 scores as a FAIL. No error
	// reached it at that date; the default is what a NEW unwrapped error would
	// get, so it must be a pair a client can act on (rust found its own
	// status-blind default emitting a forbidden code on seven 403 paths).
	// §6.2 case (b), core rev 5 S-7: a revoke whose `capability` IS its
	// target, by a granter at or above it (or a multi-granter constituent of
	// the root), is decided as case (b) when its predicate holds — the
	// target's chain verifies by signature and root (VerifyRevokeByGranter) —
	// and otherwise as case (a): ordinary verification, so a holder that
	// presents its own token to revoke it is authorized by that token's own
	// scope, as landed §6.2 allows. Any other revoke is case (a).
	caseB := isGranterRevoke(handlerPath, execData, env.Included)
	// Core rev 4/5 S-9: a key's self-revocation is accepted from any
	// envelope — including one whose request is then refused — so it is read
	// before the request is decided.
	d.ingestPeerRevocations(env.Included)
	// Core rev 7 G-1: the chain step is chain alone; S-8's validity is its
	// own step, after scope (below).
	verify := func() error {
		if !caseB {
			return verifyRequestWithBinding(env, d.LocalPeerID, d.LocalIdentityHash, d.IdentityBindingChecker, false)
		}
		errB := VerifyRevokeByGranter(env, d.withdrawalLocal())
		if errB == nil {
			return nil
		}
		caseB = false
		if errors.Is(errB, ecerrors.ErrAuthenticationFailed) {
			return errB // the request itself does not authenticate; neither case can hold
		}
		errA := verifyRequestWithBinding(env, d.LocalPeerID, d.LocalIdentityHash, d.IdentityBindingChecker, false)
		if errA == nil {
			return nil
		}
		// S-7: a revoke in case (b)'s form that neither case authorizes is
		// 403 capability_denied — including a multi-granter constituent's
		// revoke of a link below the root.
		return fmt.Errorf("%w: revoke: not a granter at or above the target (%v), and the target does not authorize its author (%v)", ecerrors.ErrCapabilityDenied, errB, errA)
	}
	// S-5 freshness: after the signature, before the chain (the pinned
	// order). verify() re-runs the signature, so a request whose signature
	// fails is reported there, as the order requires.
	var s5Deadline uint64
	s5 := connState != nil && connState.SessionBinding != nil
	if s5 {
		if _, aerr := authenticateRequest(env); aerr == nil {
			resp, dl, ok := d.freshnessCheck(execData)
			if !ok {
				return *resp, nil
			}
			s5Deadline = dl
		}
	}
	if err := verify(); err != nil {
		d.debugf("execute: auth failed: %s", err)
		switch {
		case errors.Is(err, ecerrors.ErrChainTooDeep):
			// V7 §4.10(b) (v7.75 §9.1 floor MUST): a chain over max depth is a
			// client-correctable structural excess, not an authz verdict.
			// Keystone analysis pinned 400 (not 403) so callers can
			// distinguish "too deep" from "you lack the capability". This
			// branch precedes ErrCapabilityDenied so the depth code wins
			// even when downstream wrapping re-asserts ErrCapabilityDenied.
			return d.makeErrorResponse(execData.RequestID, 400, "chain_depth_exceeded", err.Error())
		case errors.Is(err, ecerrors.ErrUnresolvableGrantee):
			return d.makeErrorResponse(execData.RequestID, 401, "unresolvable_grantee", err.Error())
		case errors.Is(err, ecerrors.ErrCapabilityRevoked):
			return d.makeErrorResponse(execData.RequestID, 403, "capability_revoked", err.Error())
		case errors.Is(err, ecerrors.ErrCapabilityExpired):
			// Core rev 3 S-6/S-8: expiry has its own code — the remedy is to
			// renew from whoever issued the link, not to ask for more scope.
			return d.makeErrorResponse(execData.RequestID, 403, "capability_expired", err.Error())
		case errors.Is(err, ecerrors.ErrCapabilityNotYetValid):
			return d.makeErrorResponse(execData.RequestID, 403, "capability_not_yet_valid", err.Error())
		case errors.Is(err, ecerrors.ErrCapabilityDenied):
			return d.makeErrorResponse(execData.RequestID, 403, "capability_denied", err.Error())
		case errors.Is(err, ecerrors.ErrAuthenticationFailed):
			return d.makeErrorResponse(execData.RequestID, 401, "authentication_failed", err.Error())
		default:
			return d.makeErrorResponse(execData.RequestID, 403, "capability_denied", err.Error())
		}
	}
	d.debugf("execute: auth ok")

	// Signature ingestion (§6.5) runs after the record is admitted, below:
	// core rev 7 R-1 makes it a charged durable write, or request-scoped.

	// V7 §6.6: tree is the source of truth for handler dispatch. Walk the tree
	// for the longest-prefix system/handler entity covering handlerPath, then
	// look up either the expression (entity-native) or compiled code by pattern.
	res, errCode, ok := d.resolveHandler(handlerPath)
	if !ok {
		switch errCode {
		case "no_impl":
			return d.makeErrorResponse(execData.RequestID, 404, "not_found",
				"handler bound at "+handlerPath+" has neither expression_path nor compiled implementation")
		case "decode_failed":
			return d.makeErrorResponse(execData.RequestID, 500, "internal_error", "failed to decode handler entity")
		default:
			return d.makeErrorResponse(execData.RequestID, 404, "handler_not_found", "no handler for path: "+handlerPath)
		}
	}
	pattern := res.pattern
	h := res.compiled
	entityNative := res.handlerData.ExpressionPath != ""
	d.debugf("execute: resolved handler=%s entity_native=%t", pattern, entityNative)

	// CQ-30 (ENTITY-CORE-PROTOCOL 0.8.2.30): the 501 operation-existence check
	// is POST-check_permission — it runs BELOW the capability check, after the
	// caller has been authorized for the operation. §6.2's "the caller's
	// authority is irrelevant" is a CODE rule (do not report an undefined
	// operation as 403 when the caller IS authorized), not an ORDERING rule.
	// §6.7's refutation of the operation-enumeration leak depends on 501 being
	// unreachable until the caller is authorized for the operation: were the
	// manifest consulted first, 501-vs-403 would be a two-valued oracle over the
	// handler's operation set for any caller holding a grant on the path. See
	// the check below, after the capability check.
	capEntity, capOk := env.FindIncluded(execData.Capability)
	if !capOk {
		return d.makeErrorResponse(execData.RequestID, 403, "capability_not_found", "capability entity not in envelope")
	}
	capData, err := types.CapabilityTokenDataFromEntity(capEntity)
	if err != nil {
		return d.makeErrorResponse(execData.RequestID, 403, "invalid_capability", err.Error())
	}

	// Core rev 7 R-1: nothing an inbound EXECUTE carries is persisted on
	// receipt — not its signatures, and not the system/peer entities beside
	// them (landed §6.5 persisted those too). Every entity in `included`,
	// keyed by its own hash, is resolvable by hash for this request through a
	// request-scoped overlay — store first — which is landed §6.5's "available
	// to handlers in-memory", for handlers that look up by hash in the store.
	reqOverlay := store.NewRequestOverlay(string(d.LocalPeerID))
	for h, e := range env.Included {
		if e.ContentHash == h {
			reqOverlay.Hold(e)
		}
	}
	reqStore := reqOverlay.Content(d.Store)
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, reqStore, d.LocalPeerID)
	if gerr != nil {
		// WB-27 receiver-side rejected marker per EXTENSION-CONTINUATION
		// v1.20 §3.10.3: chain-dispatches only (bindRejectedChainErrorMarker
		// no-ops when Bounds.ChainID is empty). Returns zero hash for
		// ordinary EXECUTEs; the response's RejectedMarker is then
		// omitted via omitzero.
		rejectedMarker := d.bindRejectedChainErrorMarker(
			execData, "capability_denied", execData.URI, requestingPeerIDFromExec(execData, env))
		return d.makeErrorResponseWithRejectedMarker(execData.RequestID, 403, "capability_denied",
			"granter unresolvable: "+gerr.Error(), rejectedMarker)
	}
	// Core rev 4 S-13: an entry carrying a `constraints` key the target
	// handler does not declare (the stored system/handler's constraint_keys)
	// is skipped inside the grant search; the next entry may authorize.
	// Core rev 7 G-1: scope alone here; validity is the next step.
	matchingGrant, permitted := capability.ScopeMatchingGrantForHandler(execData, capData, pattern, d.LocalPeerID, granterPeerID, res.handlerData.ConstraintKeys, handler.ConstraintValueCheck(h))
	// Core rev 7 S-7: who a case-(b) revoke's record is charged to — the
	// withdrawing constituent, always, for a withdrawal; the chain's root
	// grantee when that grantee is operator-chosen, for a marker; and nobody
	// for a floor-rooted chain, whose revoke is held in the bounded cache.
	var revokePayer hash.Hash
	revokeCached := false
	if caseB {
		// §6.2 case (b), core rev 4 S-7: authority is the author's own grant on
		// the target's chain, already verified (VerifyRevokeByGranter). The
		// target's scope does not need to cover revoke, so check_permission
		// is not consulted — but only the capability handler may be reached.
		if pattern != "system/capability" {
			return d.makeErrorResponse(execData.RequestID, 403, "capability_denied",
				"a granter's revoke is valid only at system/capability")
		}
		permitted, matchingGrant = true, types.GrantEntry{}
		if target, ok := env.FindIncluded(execData.Capability); ok {
			path := capability.RevocationPathFor(execData.Capability)
			payer, chosen := d.chainPayer(target, env.Included)
			if capability.IsConstituentWithdrawal(target, execData.Author, env.Included) {
				// Rev 7 R-4: the withdrawer never chooses its payer.
				path = capability.WithdrawalPathFor(execData.Capability, execData.Author)
				payer, chosen = execData.Author, true
			}
			switch {
			case d.LocationIndex.Has(path):
				// Already bound: the repeat answers the existing record and
				// writes nothing, so nothing is charged.
			case !chosen:
				revokeCached = true
			case !d.quotaCharge(payer, 1):
				return d.makeErrorResponse(execData.RequestID, 429, "rate_limited",
					"the quota of the party this revocation record is charged to is reached (S-7)")
			default:
				revokePayer = payer
			}
		}
	}
	if !permitted {
		rejectedMarker := d.bindRejectedChainErrorMarker(
			execData, "capability_denied", execData.URI, requestingPeerIDFromExec(execData, env))
		return d.makeErrorResponseWithRejectedMarker(execData.RequestID, 403, "capability_denied",
			"insufficient capability for handler scope", rejectedMarker)
	}

	// Core rev 7 R-3: the conformance surface needs a capability the
	// operator chose. Neither the floor nor the `default` entry may cover
	// system/validate/*, whatever a deployment configured them to grant: a
	// chain rooted at no operator-chosen grantee is refused here.
	if strings.HasPrefix(pattern, capability.SeamsPrefix) {
		if _, chosen := d.chainPayer(capEntity, env.Included); !chosen {
			return d.makeErrorResponse(execData.RequestID, 403, "capability_denied",
				"system/validate/* is reachable only on a chain rooted at a party the operator chose; the floor and the default entry never cover it (core rev 7 R-3)")
		}
	}

	// Validity — S-8's predicate on every link, its own step after scope
	// (core rev 7 G-1). A case-(b) target's validity is not checked: revoking
	// a dead link is harmless.
	if !caseB {
		if err := capability.ChainValidity(capEntity, env.Included); err != nil {
			switch {
			case errors.Is(err, ecerrors.ErrCapabilityNotYetValid):
				return d.makeErrorResponse(execData.RequestID, 403, "capability_not_yet_valid", err.Error())
			case errors.Is(err, ecerrors.ErrCapabilityExpired):
				return d.makeErrorResponse(execData.RequestID, 403, "capability_expired", err.Error())
			default:
				return d.makeErrorResponse(execData.RequestID, 403, "capability_denied", err.Error())
			}
		}
	}

	// Revocation of every link and key — after chain, scope and expiry, as
	// the pinned verify_request order puts it (core post-0.8.3.25 S-5, rev 3).
	// V7 v7.62 §5.1 + RULING-CLASS-C-403-CAPABILITY-REVOKED-CORE:
	// revocation check on the presented capability. Walks the chain from the
	// presented link to its root and, at EVERY link (core rev 2 S-7), checks
	// the binding (via the observational capability_path_for index) and the
	// explicit marker at system/capability/revocations/{link_hash_hex}. Wire-only caps are
	// covered by the marker check; path-bound caps get defense in depth.
	//
	// RULING-CLASS-C: when is_revoked returns true the verifier KNOWS the
	// cap is revoked — emit (403, capability_revoked), the RECOMMENDED core
	// surface that preserves the revocation semantic per v7.71 §3.3 line 900
	// ("defined code where one applies"). Core rev 4 L-18 made it the only
	// surface: the ROLE §5.5 (401, capability_revoked) carve-out is deleted.
	// Core rev 3 S-9: a request whose author is a revoked or denied key is
	// refused 403 peer_revoked — at the revocation step of the pinned
	// order, after the signature and the chain verified.
	if capability.KeyRevoked(d.Store, d.LocationIndex, d.peerRevocationCache(), execData.Author, nil) {
		return d.makeErrorResponse(execData.RequestID, 403, "peer_revoked",
			"the request's author key is revoked or denied by this peer (S-9)")
	}
	// A case-(b) target's own revocation is not checked (rev 4 S-7):
	// revoking a revoked link is harmless and its marker is never overwritten.
	if capEntity, ok := env.FindIncluded(execData.Capability); ok && !caseB {
		if capability.IsRevoked(capEntity, capability.RevocationContext{
			ContentStore:  d.Store,
			LocationIndex: d.LocationIndex,
			Included:      env.Included,
			KeyCache:      d.peerRevocationCache(),
			MarkerCache:   d.markerCache(),
		}) {
			return d.makeErrorResponse(execData.RequestID, 403, "capability_revoked",
				"capability revoked")
		}
	}

	// Handler grant (0.8.3.13 / §6.8): validated AFTER check_permission and
	// BEFORE the handler step. A caller that check_permission refuses never
	// observes it; a request that also has no runnable body is permission_denied,
	// not 501. A missing OR invalid grant refuses dispatch with 403
	// permission_denied for EVERY handler — language-native or entity-native —
	// never the caller's capability_denied. The old "compiled handler with no
	// seeded grant falls through and dispatches" carve-out is gone: §6.9 seeds a
	// grant for every handler at init (createHandlerGrants / SeedHandlersFromRegistry),
	// so a missing grant is a real refusal, not a bootstrap gap.
	handlerGrant, gErr := d.loadValidatedGrant(pattern)
	if gErr != nil {
		status, code := gErr.status, gErr.code
		if code == "missing" || code == "missing_entity" {
			status, code = 403, "permission_denied"
		}
		return d.makeErrorResponse(execData.RequestID, status, code, gErr.message)
	}

	// Handler-step existence checks (0.8.3.13): all run AFTER check_permission and
	// the grant, so each reveals only the HANDLER's state — never the path or
	// operation to a caller with no authority over it (§6.5, §6.7, 0.8.2.30).
	var entityNativeExprPath string
	if entityNative {
		if d.EvaluateExpression == nil {
			return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation",
				"compute extension not wired for entity-native dispatch")
		}
		entityNativeExprPath = qualifyIfRelative(string(d.LocalPeerID), res.handlerData.ExpressionPath)
	}
	// A resolved handler with no runnable body → 501 unsupported_operation.
	if res.noBody {
		return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation",
			"handler bound at "+handlerPath+" has neither expression_path nor compiled implementation")
	}
	// Operation not in the handler's manifest → 501 unsupported_operation.
	if env501, has := d.checkOpInManifest(execData.RequestID, pattern, execData.Operation, h, res); has {
		return env501, nil
	}

	// Build handler context.
	var authorPeerID crypto.PeerID
	if !execData.Author.IsZero() {
		authorEntity, ok := env.FindIncluded(execData.Author)
		if ok {
			var idData types.PeerData
			if err := decodeEntity(authorEntity.Data, &idData); err == nil {
				// v7.65 §1.5: peer_id derives from (public_key, key_type).
				if ktByte, ktOK := idData.KeyTypeByte(); ktOK {
					if pid, pidErr := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte); pidErr == nil {
						authorPeerID = pid
					}
				}
			}
		}
	}

	var bounds *types.BoundsData
	if execData.Bounds != nil {
		bounds = execData.Bounds
	}

	// Decode params — spec §3.4: params contains an entity (type + data + content_hash).
	var paramsEntity entity.Entity
	if len(execData.Params) > 0 {
		if err := decodeRawEntity(execData.Params, &paramsEntity); err != nil {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_params", "params is not a valid entity: "+err.Error())
		}
		if paramsEntity.Type == "" {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_params", "params entity missing type field (spec §3.4: params must be an entity)")
		}
	}

	// Normalize resource targets: entity://local_peer/path → path.
	// Cross-peer URIs (entity://other_peer/path) stay as-is.
	normalizedResource := normalizeResourceTargets(execData.Resource, d.LocalPeerID)

	// Validate resource target paths (R12 V1): reject reserved prefixes,
	// empty segments, and malformed peer IDs. Canonicalize to absolute form
	// first so validate_absolute_path can check the peer ID segment.
	if normalizedResource != nil {
		for _, target := range normalizedResource.Targets {
			if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
				return d.makeErrorResponse(execData.RequestID, 400, "invalid_path",
					"reserved path prefix: paths starting with ./ or ../ are not allowed")
			}
			if strings.Contains(target, "//") {
				return d.makeErrorResponse(execData.RequestID, 400, "invalid_path",
					"invalid path: contains empty segments (consecutive //)")
			}
			// Canonicalize to absolute and validate peer ID segment.
			abs := capability.Canonicalize(target, d.LocalPeerID)
			if err := store.ValidateAbsolutePath(abs); err != nil {
				return d.makeErrorResponse(execData.RequestID, 400, "invalid_path",
					"invalid resource path: "+err.Error())
			}
		}
	}

	// SessionPeerID — the authenticated wire-session peer. For direct
	// EXECUTE this equals authorPeerID; for cross-peer dispatch they
	// diverge (the relay re-issues Alice's EXECUTE on its own connection,
	// so SessionPeerID = relay while Author = Alice). See HandlerContext
	// docs + RELAY §3.2.
	var sessionPeerID crypto.PeerID
	if connState != nil {
		sessionPeerID = connState.RemotePeerID
	}
	// §6.8 row 1 ceiling (ctx.serve_bound, 0.8.3.2/.3): the manifest's max_scope
	// when declared, else the handler's own grant. Resolved once here so a
	// caller-serving access (CheckPathCapability) need not re-decode per path.
	hgData, _ := types.CapabilityTokenDataFromEntity(handlerGrant)
	serveBound := capability.ServeBound(res.handlerData.MaxScope, hgData).Grants
	// Core rev 7 R-1 (S-10 §6.5): the signatures this EXECUTE carries are
	// planned here and decided by the chain's root. Rooted at an
	// operator-chosen grantee → bound, charged to it, and refused 429 past
	// its quota before anything is recorded; otherwise → request-scoped,
	// visible at their pointer to this request's handlers, persisted nowhere.
	sigPlan, perr := PlanEnvelopeSignatures(d.Store, d.LocationIndex, env.Included, env.Root.ContentHash)
	if perr != nil {
		d.debugf("execute: signature ingestion failed: %s", perr)
		return d.makeErrorResponse(execData.RequestID, 400, "signature_path_conflict", perr.Error())
	}
	var sigPayer hash.Hash
	sigDurable := false
	if len(sigPlan) > 0 {
		sigPayer, sigDurable = d.chainPayer(capEntity, env.Included)
		if sigDurable && !d.quotaAdmits(sigPayer, len(sigPlan)) {
			return d.makeErrorResponse(execData.RequestID, 429, "rate_limited",
				"the quota of this chain's root grantee for ingested signatures is reached (S-7, S-10)")
		}
	}

	// S-5 repeat and capacity: after every authorization step, durable
	// before the request's first effect.
	if s5 && !execData.Author.IsZero() && s5Deadline != 0 {
		if resp, ok := d.admitRecord(execData, s5Deadline); !ok {
			return *resp, nil
		}
	}

	reqIndex := reqOverlay.Index(d.LocationIndex)
	if len(sigPlan) > 0 {
		if sigDurable {
			if !d.quotaCharge(sigPayer, len(sigPlan)) {
				return d.makeErrorResponse(execData.RequestID, 429, "rate_limited",
					"the quota of this chain's root grantee for ingested signatures is reached (S-7, S-10)")
			}
			if err := BindPlannedSignatures(d.Store, d.LocationIndex, sigPlan); err != nil {
				return d.makeErrorResponse(execData.RequestID, 500, "storage_error", err.Error())
			}
		} else {
			addPlannedSignatures(reqOverlay, sigPlan)
		}
	}

	hctx := &handler.HandlerContext{
		Author:            authorPeerID,
		AuthorHash:        execData.Author,
		SessionPeerID:     sessionPeerID,
		LocalPeerID:       d.LocalPeerID,
		CallerCapability:  capEntity,
		LocalIdentityHash: d.LocalIdentityHash,
		HandlerGrant:      handlerGrant,
		ServeBound:        serveBound,
		MatchingGrant:     &matchingGrant,
		Resource:          normalizedResource,
		Store:             reqStore,
		LocationIndex:     reqIndex,
		CapabilityIndex:   d.CapabilityIndex,
		HandlerPattern:    pattern,
		RequestID:         execData.RequestID,
		Bounds:            bounds,
		ChainDepth:        inheritedChainDepth(bounds),
		Included:          env.Included,
		ConnectionState:   connState,
		GranterRevoke:     caseB,
		RevokePayer:       revokePayer,
		RevokeCached:      revokeCached,
		MarkerCache:       d.markerCache(),
		PeerRevocations:   d.peerRevocationCache(),
		OnKeyRevoked:      d.OnKeyRevoked,
	}
	hctx.Execute = d.makeLocalExecute(ctx, hctx)
	hctx.GoAsync = d.submitAsync

	req := &handler.Request{
		Path:      handlerPath,
		Operation: execData.Operation,
		Params:    paramsEntity,
		Context:   hctx,
	}

	// Durability Contract (EXTENSION-DURABILITY — exploratory extension; the
	// silent-discard rule was reverted out of V7 §3.2 along with the v7.47
	// retraction). When the request carries a durability_request, it is
	// reconciled against this peer's own policy at acceptance and answered
	// with status + the durability field. A must_have level that cannot be
	// met is refused HERE (412), before the handler runs or any async
	// delivery is spawned: refused at acceptance, no run-then-fail, no
	// double execution (EXTENSION-DURABILITY §5 invariant).
	var durResult *types.DurabilityResultData
	var durAsync bool
	if execData.DurabilityRequest != nil {
		// EXTENSION-DURABILITY §5 / §8 — duplicate (author, request_id) → 409. Idempotency
		// check fires BEFORE reconcile so a replayed durable request never
		// re-executes the handler. Author is required for durability; if zero,
		// skip the dedup index (the request couldn't be uniquely identified
		// and the reconcile will see what it sees).
		if !execData.Author.IsZero() {
			key := dedupKey(execData.Author, execData.RequestID)
			if priorHandle, ok := d.preservedRequests.Load(key); ok {
				return d.makeDurabilityDuplicate(
					execData.RequestID,
					execData.DurabilityRequest.Level,
					priorHandle.(string),
				)
			}
		}
		v := d.durabilityPolicy().Reconcile(*execData.DurabilityRequest)
		if !v.PerformOp {
			return d.makeDurabilityRefusal(execData.RequestID, v.Result)
		}
		// Preservation paths split by sync vs. async (EXTENSION-DURABILITY §6):
		//
		// - SYNC (no deliver_to): preserve right now. Handle = the path we
		//   wrote to. applied stays at its reconciled level.
		//
		// - ASYNC (deliver_to present): the inbox handler will preserve on
		//   delivery. At response time NOTHING is physically preserved yet,
		//   so applied MUST be downgraded to none (the §5 "applied =
		//   physical now" invariant), with the originally-reconciled level
		//   moved to committed and status forced to 202. Handle predicts
		//   where the inbox handler will write — `<deliver_to_path>/<rid>`.
		if v.Preserve {
			if execData.DeliverTo == nil {
				if path, ok := d.preserveDurableRequest(execData.RequestID, env.Root); ok {
					v.Result.Handle = path
					// Register the (author, request_id) → handle entry so a
					// replay returns 409 with the original handle (§9.2.4).
					if !execData.Author.IsZero() {
						d.preservedRequests.Store(dedupKey(execData.Author, execData.RequestID), path)
					}
				} else {
					v.Result.Applied = types.DurabilityNone
					v.Result.Committed = ""
					v.Result.Reason = types.ReasonNoDurableStore
					v.Async = false
				}
			} else {
				committed := v.Result.Applied
				v.Result.Applied = types.DurabilityNone
				v.Result.Committed = committed
				v.Async = true
				v.Result.Handle = predictDeliverToHandle(execData.DeliverTo, execData.RequestID)
			}
		}
		durResult = &v.Result
		durAsync = v.Async
	}

	// Build the handler invocation. Entity-native handlers (system/handler
	// with expression_path) and compiled handlers go through the same
	// dispatch flow from here — sync and deliver_to alike. The only
	// difference is which line invokes the implementation. V7 §6.6 makes
	// the tree the source of truth for what binds at a pattern; the
	// dispatcher honors deliver_to uniformly regardless of handler shape.
	//
	// Dispatch hooks fire entry+exit around the call per GUIDE-
	// INSPECTABILITY v1.1 §2.1 #3. Both inline; hot path.
	invoke := func(ctx context.Context) (*handler.Response, error) {
		d.fireDispatchHooks(handler.DispatchEvent{
			Phase:      handler.DispatchEntry,
			TargetURI:  execData.URI,
			Operation:  execData.Operation,
			ParamsHash: paramsEntity.ContentHash,
			RequestID:  execData.RequestID,
			Timestamp:  time.Now(),
		})
		var resp *handler.Response
		var err error
		if entityNativeExprPath != "" {
			resp, err = d.EvaluateExpression(ctx, entityNativeExprPath, req)
		} else {
			resp, err = h.Handle(ctx, req)
		}
		exit := handler.DispatchEvent{
			Phase:      handler.DispatchExit,
			TargetURI:  execData.URI,
			Operation:  execData.Operation,
			ParamsHash: paramsEntity.ContentHash,
			RequestID:  execData.RequestID,
			Timestamp:  time.Now(),
		}
		if resp != nil {
			exit.ResponseStatus = resp.Status
			exit.ResponseHash = resp.Result.ContentHash
		}
		d.fireDispatchHooks(exit)
		return resp, err
	}

	// Async delivery detection: if deliver_to is present, validate and handle async.
	if execData.DeliverTo != nil {
		if execData.DeliverToken.IsZero() {
			return d.makeErrorResponse(execData.RequestID, 400, "missing_deliver_token",
				"deliver_to field present but deliver_token is missing")
		}
		// Verify deliver_token entity is in included.
		deliverTokenEntity, dtOk := env.FindIncluded(execData.DeliverToken)
		if !dtOk {
			return d.makeErrorResponse(execData.RequestID, 400, "missing_deliver_token",
				"deliver_token entity not in envelope included")
		}

		// Launch async processing on the bounded pool. Pass original
		// envelope included so the delivery can include the token's
		// signature for chain verification. If the pool is saturated,
		// refuse with 429 rather than spawn an unbounded goroutine
		// (EXTENSION-INBOX §9.3 backpressure; the caller retries per §9.2).
		included := env.Included
		if !d.submitAsync(func() {
			d.processAsyncDelivery(ctx, invoke, execData, deliverTokenEntity, included)
		}) {
			d.debugf("execute: async dispatch pool saturated, returning 429")
			return d.makeErrorResponse(execData.RequestID, 429, "rate_limited",
				"async delivery pool saturated; retry later")
		}

		// Return 202 acknowledgement. When durability was requested, the
		// verdict rides the same 202 (the existing async-ack 202 meaning,
		// reused — EXTENSION-INBOX §7.1 / EXTENSION-DURABILITY §5); `applied` still reports
		// only what is physically in place now.
		d.debugf("execute: async delivery, returning 202")
		if durResult != nil {
			return d.make202ResponseDur(execData.RequestID, durResult)
		}
		return d.make202Response(execData.RequestID)
	}

	resp, err := invoke(ctx)
	if err != nil {
		return d.makeErrorResponse(execData.RequestID, 500, "handler_error", err.Error())
	}

	d.debugf("execute: -> status=%d entity_native=%t", resp.Status, entityNativeExprPath != "")
	return d.finishExecute(execData.RequestID, resp, durResult, durAsync)
}

func (d *Dispatcher) dispatchToHandler(ctx context.Context, handlerPath string, execData types.ExecuteData, env entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	d.debugf("connect: op=%s", execData.Operation)
	res, errCode, ok := d.resolveHandler(handlerPath)
	if !ok {
		switch errCode {
		case "decode_failed":
			return d.makeErrorResponse(execData.RequestID, 500, "internal_error", "failed to decode handler entity")
		default:
			return d.makeErrorResponse(execData.RequestID, 404, "handler_not_found", "no handler for path: "+handlerPath)
		}
	}
	// 0.8.3.13: a resolved handler with no runnable body → 501, never 404.
	if res.noBody {
		return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation",
			"handler bound at "+handlerPath+" has neither expression_path nor compiled implementation")
	}

	// Decode params — spec §3.4: params contains an entity (type + data + content_hash).
	var paramsEntity entity.Entity
	if len(execData.Params) > 0 {
		if err := decodeRawEntity(execData.Params, &paramsEntity); err != nil {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_params", "params is not a valid entity: "+err.Error())
		}
		if paramsEntity.Type == "" {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_params", "params entity missing type field (spec §3.4: params must be an entity)")
		}
	}

	var sessionPeerID crypto.PeerID
	if connState != nil {
		sessionPeerID = connState.RemotePeerID
	}
	hctx := &handler.HandlerContext{
		LocalPeerID:       d.LocalPeerID,
		LocalIdentityHash: d.LocalIdentityHash,
		SessionPeerID:     sessionPeerID,
		Store:             d.Store,
		LocationIndex:     d.LocationIndex,
		CapabilityIndex:   d.CapabilityIndex,
		HandlerPattern:    res.pattern,
		RequestID:         execData.RequestID,
		Included:          env.Included,
		ConnectionState:   connState,
		PeerRevocations:   d.peerRevocationCache(),
		OnKeyRevoked:      d.OnKeyRevoked,
	}
	hctx.Execute = d.makeLocalExecute(ctx, hctx)
	hctx.GoAsync = d.submitAsync

	req := &handler.Request{
		Path:      handlerPath,
		Operation: execData.Operation,
		Params:    paramsEntity,
		Context:   hctx,
	}

	if res.handlerData.ExpressionPath != "" {
		if d.EvaluateExpression == nil {
			return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation",
				"compute extension not wired for entity-native dispatch")
		}
		exprPath := qualifyIfRelative(string(d.LocalPeerID), res.handlerData.ExpressionPath)
		resp, err := d.EvaluateExpression(ctx, exprPath, req)
		if err != nil {
			return d.makeErrorResponse(execData.RequestID, 500, "handler_error", err.Error())
		}
		return d.makeResponse(execData.RequestID, resp)
	}

	resp, err := res.compiled.Handle(ctx, req)
	if err != nil {
		return d.makeErrorResponse(execData.RequestID, 500, "handler_error", err.Error())
	}

	return d.makeResponse(execData.RequestID, resp)
}

// grantLoadError carries the wire-level shape of a grant-load failure so
// both dispatch entry points can produce consistent error responses.
type grantLoadError struct {
	code    string // "missing" | "missing_entity" | "permission_denied"
	status  uint
	message string
}

// loadValidatedGrant reads the handler grant entity at
// system/capability/grants/{pattern} and verifies it per V7 §6.2 / §6.8 +
// spec-gap-handler-grant-authority §S2. Returns the validated grant entity,
// or a grantLoadError describing the failure shape.
//
// Both wire-entry dispatch (handleExecute) and handler-internal sub-dispatch
// (makeLocalExecute) call this — every grant-load site applies the same
// validation, so a sub-dispatch can't pull a foreign grant from a child
// pattern path.
func (d *Dispatcher) loadValidatedGrant(pattern string) (entity.Entity, *grantLoadError) {
	grantPath := "system/capability/grants/" + pattern
	grantHash, ghOk := d.LocationIndex.Get(grantPath)
	if !ghOk {
		return entity.Entity{}, &grantLoadError{
			code:    "missing",
			status:  403,
			message: "no handler grant at " + grantPath,
		}
	}
	grantEnt, geOk := d.Store.Get(grantHash)
	if !geOk {
		return entity.Entity{}, &grantLoadError{
			code:    "missing_entity",
			status:  500,
			message: "grant path bound but content store has no entity",
		}
	}
	if d.LocalIdentityHash.IsZero() {
		// No local identity wired (test contexts) — skip validation.
		return grantEnt, nil
	}
	if err := capability.VerifyHandlerGrant(grantEnt, types.LocalSignaturePath(grantEnt.ContentHash),
		d.LocalIdentityHash, d.Store, d.LocationIndex); err != nil {
		gi, _ := capability.IsGrantInvalid(err)
		msg := "handler grant invalid: " + err.Error()
		if gi != nil {
			msg = "handler grant invalid (" + gi.Code + "): " + gi.Message
		}
		d.debugf("grant validation failed pattern=%s: %s", pattern, msg)
		return entity.Entity{}, &grantLoadError{
			code:    "permission_denied",
			status:  403,
			message: msg,
		}
	}
	return grantEnt, nil
}

// SeedHandlersFromRegistry writes minimal system/handler entities into the
// location index for every pattern in the registry. V7 §6.6 makes the tree
// the source of truth for dispatch resolution; this helper bootstraps that
// state for callers that build a Dispatcher directly (tests, custom embeds).
// The peer builder seeds richer entries via its own path; this is the minimal
// dispatch-resolvable shape.
func SeedHandlersFromRegistry(cs store.ContentStore, li store.LocationIndex, reg *handler.Registry) error {
	// §6.2 default self-grant scope — universal over this peer's handlers and the
	// /*/* address space. Spelled inline to keep core/protocol free of a core/peer
	// import; core/peer's createHandlerGrants seeds the production (signed) grants.
	defaultScope := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
	}}
	for pattern := range reg.Handlers() {
		impl, _ := reg.Lookup(pattern)
		hd := types.HandlerData{Interface: "system/handler/" + pattern, ConstraintKeys: handler.DeclaredConstraintKeys(impl)}
		ent, err := hd.ToEntity()
		if err != nil {
			return fmt.Errorf("build handler entity for %s: %w", pattern, err)
		}
		h, err := cs.Put(ent)
		if err != nil {
			return fmt.Errorf("store handler entity for %s: %w", pattern, err)
		}
		if err := li.Set(pattern, h); err != nil {
			return fmt.Errorf("bind handler entity for %s: %w", pattern, err)
		}
		// 0.8.3.13 / §6.8 / §6.9: every handler has a grant, and dispatch now
		// refuses a missing one with 403 permission_denied (no fall-through). A
		// test fixture that builds a Dispatcher directly must seed it too. These
		// contexts leave LocalIdentityHash unset, so loadValidatedGrant skips
		// signature validation — the grant only needs to exist and decode.
		grantPath := "system/capability/grants/" + pattern
		if _, exists := li.Get(grantPath); exists {
			continue
		}
		grantData := types.CapabilityTokenData{
			Grants:  defaultScope,
			Granter: types.SingleSigGranter(hash.Hash{}),
		}
		grantEnt, err := grantData.ToEntity()
		if err != nil {
			return fmt.Errorf("build handler grant for %s: %w", pattern, err)
		}
		gh, err := cs.Put(grantEnt)
		if err != nil {
			return fmt.Errorf("store handler grant for %s: %w", pattern, err)
		}
		if err := li.Set(grantPath, gh); err != nil {
			return fmt.Errorf("bind handler grant for %s: %w", pattern, err)
		}
	}
	return nil
}

// resolution carries the result of V7 §6.6 path dispatch: the longest prefix
// at which a system/handler entity exists in the tree, plus the decoded handler
// data and the bare pattern (without the leading peer-id segment). For
// language-native handlers, compiled is the registered implementation; for
// entity-native handlers (handlerData.ExpressionPath set), compiled is nil.
type resolution struct {
	pattern     string            // bare pattern, e.g. "system/tree"
	handlerData types.HandlerData // decoded system/handler entity
	compiled    handler.Handler   // compiled implementation, or nil for entity-native
	noBody      bool              // resolved handler with neither expression_path nor compiled impl (0.8.3.13: 501 after the checks)
}

// resolveHandler implements V7 §6.6 path dispatch. The tree is the source of
// truth: a handler exists iff a system/handler entity is bound at a path that
// is a prefix of handlerPath. The Registry is consulted only as a code lookup
// for the resolved pattern. Returns (resolution, true) on success.
//
// Errors (non-OK) are encoded by the caller into the appropriate wire response.
// "not_found" means no system/handler entity covers handlerPath. "no_impl"
// means the tree binds a handler entity but it has neither expression_path nor
// a compiled implementation registered for that pattern — a misconfiguration.
func (d *Dispatcher) resolveHandler(handlerPath string) (resolution, string, bool) {
	qualified := store.QualifyPath(string(d.LocalPeerID), handlerPath)
	patternFull, handlerEnt, found := d.treeWalkHandler(qualified)
	if !found {
		return resolution{}, "not_found", false
	}
	var hd types.HandlerData
	if err := ecf.Decode(handlerEnt.Data, &hd); err != nil {
		return resolution{}, "decode_failed", false
	}
	pattern := strings.TrimPrefix(patternFull, "/"+string(d.LocalPeerID)+"/")

	res := resolution{pattern: pattern, handlerData: hd}
	if hd.ExpressionPath == "" {
		impl, ok := d.Registry.Lookup(pattern)
		if !ok {
			// 0.8.3.13: a resolved handler with no runnable body is NOT refused
			// at resolution — a 404 here leaks handler existence before
			// check_permission. Carry it as resolved-but-bodiless; the dispatch
			// entry points answer 501 unsupported_operation AFTER check_permission
			// and the handler-grant check.
			res.noBody = true
			return res, "", true
		}
		res.compiled = impl
	}
	return res, "", true
}

// checkOpInManifest enforces V7 v7.62 §6.2's 501-wins-over-403 rule when
// the operation doesn't appear in the handler's manifest. Returns nil to
// pass through to the next dispatch stage; returns a 501 error response
// when the op is provably absent.
//
// The manifest is consulted in two places:
//
//  1. The compiled handler's `Manifest()` method (via the ManifestProvider
//     interface). Every system handler shipped in core + ext implements
//     this; it's the authoritative source for "what ops does this handler
//     declare."
//  2. The interface entity at `res.handlerData.Interface` — for entity-
//     native handlers (`ExpressionPath != ""`) that have no compiled code
//     to query. The interface entity carries the same operations map
//     advertised in the manifest.
//
// If neither source yields a manifest (older handlers without ops decl,
// or a misconfigured peer), we fall through — the existing cap-check path
// preserves the pre-v7.62 behavior. That preserves backward-compat for
// anything that didn't migrate to declaring its manifest.
func (d *Dispatcher) checkOpInManifest(requestID, pattern, operation string, compiled handler.Handler, res resolution) (entity.Envelope, bool) {
	if operation == "" {
		return entity.Envelope{}, false
	}
	if compiled != nil {
		if mp, ok := compiled.(handler.ManifestProvider); ok {
			m := mp.Manifest()
			if m.Operations != nil {
				if _, has := m.Operations[operation]; !has {
					env, _ := d.makeErrorResponse(requestID, 501, "unsupported_operation",
						"handler "+pattern+" does not implement operation: "+operation)
					return env, true
				}
				return entity.Envelope{}, false
			}
		}
	}
	if res.handlerData.Interface != "" {
		ifacePath := store.QualifyPath(string(d.LocalPeerID), res.handlerData.Interface)
		if h, ok := d.LocationIndex.Get(ifacePath); ok {
			if ent, ok := d.Store.Get(h); ok && ent.Type == types.TypeHandlerInterface {
				if iface, err := types.HandlerInterfaceDataFromEntity(ent); err == nil && iface.Operations != nil {
					if _, has := iface.Operations[operation]; !has {
						env, _ := d.makeErrorResponse(requestID, 501, "unsupported_operation",
							"handler "+pattern+" does not implement operation: "+operation)
						return env, true
					}
				}
			}
		}
	}
	return entity.Envelope{}, false
}

// treeWalkHandler walks backward from path through segments, checking each prefix
// for a system/handler entity (V7 §6.6).
func (d *Dispatcher) treeWalkHandler(qualifiedPath string) (string, entity.Entity, bool) {
	path := qualifiedPath
	for {
		if h, ok := d.LocationIndex.Get(path); ok {
			if ent, ok := d.Store.Get(h); ok && ent.Type == "system/handler" {
				return path, ent, true
			}
		}
		idx := strings.LastIndex(path, "/")
		if idx <= 0 {
			return "", entity.Entity{}, false
		}
		path = path[:idx]
	}
}

// absoluteURIPathInvalid reports whether an inbound EXECUTE's handler locator is
// ABSOLUTE (an entity:// URI or a leading "/") and fails §5.4
// validate_absolute_path — the same validator the tree applies, so the address
// table and the store cannot disagree about what a valid path is. A
// peer-relative locator ("system/tree") qualifies to the local namespace and is
// valid by construction, so it is not tested here.
func absoluteURIPathInvalid(uri string) bool {
	p := entity.NormalizePath(uri)
	if !strings.HasPrefix(p, "/") {
		return false
	}
	return store.ValidateAbsolutePath(p) != nil
}

// isGranterRevoke reports whether an EXECUTE has §6.2 case (b)'s FORM (core
// rev 5 S-7): a `system/capability:revoke` whose `capability` is the token it
// revokes, carried in `included`. Decided from the request alone, before
// verification; the case-(b) predicate (VerifyRevokeByGranter) then decides
// whether it holds, and otherwise the request is decided as case (a). A
// request of this form that neither case authorizes is 403
// capability_denied — which is what a multi-granter constituent's revoke of a
// link below the root gets.
func isGranterRevoke(handlerPath string, execData types.ExecuteData, included map[hash.Hash]entity.Entity) bool {
	if execData.Operation != "revoke" || execData.Capability.IsZero() {
		return false
	}
	if handlerPath != "system/capability" {
		return false
	}
	var paramsEntity entity.Entity
	if err := decodeRawEntity(execData.Params, &paramsEntity); err != nil {
		return false
	}
	var rr types.CapabilityRevokeRequestData
	if err := ecf.Decode(paramsEntity.Data, &rr); err != nil {
		return false
	}
	if rr.Token != execData.Capability {
		return false
	}
	_, ok := included[rr.Token]
	return ok
}

// nameTheRequest sets an EXECUTE_RESPONSE's `request` to the content hash of
// the EXECUTE it answers (core post-0.8.3.25 S-5): on a session the caller
// matches by it. A response is unsigned — the session authenticates it — so
// re-authoring its root is safe.
func nameTheRequest(resp entity.Envelope, request hash.Hash) entity.Envelope {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil || !rd.Request.IsZero() {
		return resp
	}
	rd.Request = request
	root, err := rd.ToEntity()
	if err != nil {
		return resp
	}
	return entity.NewEnvelope(root, resp.Included)
}
