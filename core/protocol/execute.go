package protocol

import (
	"context"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"strconv"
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
	resp, err := d.dispatchEnvelope(ctx, env, connState)
	var undecoded *undecodedRoot
	if errors.As(err, &undecoded) && connState != nil {
		// Carried-request DRAFT 6 §3a (F114): a root that does not decode as
		// an EXECUTE is still an entity, and dispatchEnvelope established
		// every hash in its envelope before handleExecute ran, so the refusal
		// names the envelope and the caller's wait ends on it.
		code := "invalid_request"
		if undecoded.code != "" {
			code = undecoded.code
		}
		resp, err = d.makeErrorResponse(undecoded.requestID, 400, code,
			"EXECUTE root does not decode: "+undecoded.cause.Error()+" (§4.11 pre-admission refusal; carried-request §3a)")
		if err != nil {
			return resp, err
		}
		// A member-types refusal answers a request like any other: -M Am. 1
		// §9.2 binds M2 to every refusal from member types on (a refusal
		// before them is outside it, -M Am. 2 §10.1).
		return d.SignWireResponseFor(resp, env, connState)
	}
	if err != nil || connState == nil {
		return resp, err
	}
	// Carried-request DRAFT 2 §3a: every response that crosses a wire is
	// signed by this peer and names the request it answers — on every
	// binding, so it verifies by its own bytes whatever carried it. The one
	// point every reply path goes through; in-process callers (connState
	// nil) get the response unsigned, since it never crosses a wire.
	// DRAFT 6: the name is the envelope's. Every caller of DispatchEnvelope
	// decoded through wire.DecodeFrame (canonical), and dispatchEnvelope's
	// ValidateAll bound every hash, so the envelope is established here.
	return d.SignWireResponseFor(resp, env, connState)
}

// SignWireResponseFor signs resp as this peer's answer to the established
// envelope req (SignWireResponse, naming RequestName(req)) on a connection in
// connState (nil: the floor format, no session peer), and applies core -M M2
// as Amendment 1 §9.2 rules it: a response that carries request and answers a
// request whose author is not the session's peer carries the responder's
// identity entity — the 202, and every refusal from member types on. Every
// reply path that names an envelope goes through here, so no refusal arm can
// leave the identity out. The drain's 503 session_closing, judged before
// member types, goes through here too and carries it, though M2 does not bind
// it (-M Am. 2 §10.1): carrying it is harmless (§9.2's disclosure).
func (d *Dispatcher) SignWireResponseFor(resp, req entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	format := hash.AlgorithmSHA256
	if connState != nil {
		format = connState.ActiveHashFormat
	}
	signed, err := d.SignWireResponse(resp, RequestName(req), format)
	if err != nil || !responderIdentityOwed(req, connState) {
		return signed, err
	}
	// The response's reader is not the session's peer: the request's author
	// is another identity, or it is delivered elsewhere. It carries the
	// responder's system/peer, the key it verifies under.
	if id, ok := d.localIdentityEntity(); ok {
		signed.Include(id)
	}
	return signed, nil
}

// responderIdentityOwed is -M M2's condition: the request carries deliver_to,
// or its author is not the session's peer (an author this peer cannot place
// counts as not the session's peer: carrying the identity is never wrong).
// The members are read raw, so a request refused at member types — whose
// root does not decode as an EXECUTE — is judged by the same test (-M Am. 1
// §9.2).
func responderIdentityOwed(env entity.Envelope, connState *ConnectionState) bool {
	var m map[string]cbor.RawMessage
	if ecf.Decode(env.Root.Data, &m) != nil {
		return true
	}
	if dt, ok := m["deliver_to"]; ok && !isCBORNull(dt) {
		return true
	}
	var authorHash hash.Hash
	if raw, ok := m["author"]; !ok || ecf.Decode(raw, &authorHash) != nil {
		return true
	}
	author, ok := env.FindIncluded(authorHash)
	if !ok {
		return true
	}
	if connState == nil {
		return true
	}
	pd, err := types.PeerDataFromEntity(author)
	if err != nil {
		return true
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return true
	}
	pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	return err != nil || pid != connState.RemotePeerID
}

// localIdentityEntity is this peer's system/peer under the hash responses are
// signed as (SignWireResponse's signer): the stored entity at
// LocalIdentityHash, else the keypair's own when it hashes to that.
func (d *Dispatcher) localIdentityEntity() (entity.Entity, bool) {
	kpID, err := d.LocalKeypair.IdentityEntity()
	if d.LocalIdentityHash.IsZero() {
		return kpID, err == nil
	}
	if d.Store != nil {
		if e, ok := d.Store.Get(d.LocalIdentityHash); ok && e.ContentHash == d.LocalIdentityHash {
			return e, true
		}
	}
	if err == nil && kpID.ContentHash == d.LocalIdentityHash {
		return kpID, true
	}
	return entity.Entity{}, false
}

// SignWireResponse signs resp as this peer, naming request (zero: §4.11's
// uncorrelated refusal, which has none). The signer is the keypair's own
// identity: LocalIdentityHash when wired (cmd/entity-peer wires it), derived
// from the keypair when not — a library-built peer leaves it zero, which must
// not leave its responses unsigned. format is the connection's active
// content_hash_format (§4.5a item 1); before negotiation it is the floor. A
// dispatcher with no keypair returns resp unchanged.
func (d *Dispatcher) SignWireResponse(resp entity.Envelope, request hash.Hash, format byte) (entity.Envelope, error) {
	if d.LocalKeypair.PrivateKey == nil {
		return resp, nil
	}
	id := d.LocalIdentityHash
	if id.IsZero() {
		e, err := d.LocalKeypair.IdentityEntity()
		if err != nil {
			return entity.Envelope{}, fmt.Errorf("sign response: %w", err)
		}
		id = e.ContentHash
	}
	return SignResponse(d.LocalKeypair, id, resp, request, format)
}

func (d *Dispatcher) dispatchEnvelope(ctx context.Context, env entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	// Validate all entity hashes.
	if err := env.ValidateAll(); err != nil {
		d.diagnoseEnvelope("incoming", env)
		return entity.Envelope{}, fmt.Errorf("validate envelope: %w", err)
	}

	root := env.Root
	d.debugf("dispatch: root_type=%s", root.Type)

	switch root.Type {
	case types.TypeExecute:
		return d.handleExecute(ctx, env, connState, false)
	case types.TypeExecuteResponse:
		// Responses are correlated by the caller, not dispatched.
		return entity.Envelope{}, fmt.Errorf("unexpected execute response in dispatch")
	default:
		return entity.Envelope{}, fmt.Errorf("unknown root type: %s", root.Type)
	}
}

// handleSessionConnect is the connect branch on a session (core post-0.8.3.25
// S-2, S-6): authenticate once, before establishment (a second is 409
// connection_already_established); renew and ping only after it. Before
// establishment nothing but authenticate is admitted and nothing is answered
// (rev 13): the peer ends the session with no frame (core/peer), and an
// in-process caller gets an error, never a frame. hello is not a request on
// a session: an unknown connect operation.
func (d *Dispatcher) handleSessionConnect(ctx context.Context, handlerPath string, execData types.ExecuteData, env entity.Envelope, cs *ConnectionState) (entity.Envelope, error) {
	switch execData.Operation {
	case "authenticate":
		if cs.Completed {
			return d.makeErrorResponse(execData.RequestID, 409, "connection_already_established", "a second authenticate on an established session (S-2)")
		}
	case "renew", "ping":
		if !cs.Completed {
			return entity.Envelope{}, fmt.Errorf("session: %s before establishment ends the session with no frame (S-2)", execData.Operation)
		}
	default:
		return d.makeErrorResponse(execData.RequestID, 501, "unsupported_operation", "connect operation not implemented: "+execData.Operation)
	}
	// §4.7 step 4, after the operation (501) and the state (409): a connect
	// operation is the session's own, so it carries none of the members that
	// bind a request to an author — author, capability, audience, expires_at
	// (§4.2a's partition; amendment PROPOSAL-POST-0.8.3.28 D-6 and D-13) —
	// served, an authored renew carried on another peer's session was
	// answered as that session's own. None of these is judged
	// before this point on a connect operation (handleExecute skips S-5's
	// audience gate and the carried-request structure step for it), so the
	// 501 and the 409 above answer whatever these members hold (G-K32-1).
	if !execData.Author.IsZero() || !execData.Capability.IsZero() || execData.Audience != "" || execData.ExpiresAt != nil {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
			"a connect operation carries no author, capability, audience or expires_at: it is the session's own (§4.2a, §4.7 step 4; D-6, D-13)")
	}
	// §4.7 step 4, §4.5a item 1b: authenticate crosses before a format is
	// negotiated, so it is authored under the floor. A format this peer does
	// not run was refused at step 1 (§1.2); a supported non-floor one is
	// structure. Without this a SHA-384 initiator's authenticate was admitted
	// and only a peer that shares its home could ever answer it.
	if execData.Operation == "authenticate" && env.Root.ContentHash.Algorithm != hash.AlgorithmSHA256 {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
			fmt.Sprintf("authenticate is authored under content_hash_format 0x%02x; it crosses before negotiation and is authored under the floor, 0x00 (§4.5a item 1b, §4.7 step 4)", env.Root.ContentHash.Algorithm))
	}
	return d.dispatchToHandler(ctx, handlerPath, execData, env, cs)
}

// carried is a request carried admission dispatches (AdmitCarried): it has no
// connection, and its structure, deadline and once steps run as on the wire.
func (d *Dispatcher) handleExecute(ctx context.Context, env entity.Envelope, connState *ConnectionState, carried bool) (entity.Envelope, error) {
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, &undecodedRoot{requestID: readRequestID(env.Root), cause: err}
	}
	// Member types (§5.2's first step): params is declared core/entity (§3.2),
	// so on the wire it is an entity — a text type, data, and a content_hash
	// that binds them — or the request is refused here, named (amendment
	// PROPOSAL-POST-0.8.3.28 D-2, leaning (b), with the binding: without it
	// a params whose hash is false reaches the handler, and go's store then
	// refuses it as 500 internal_error).
	if connState != nil {
		if rerr := requiredMembersPresent(env.Root.Data); rerr != nil {
			return entity.Envelope{}, &undecodedRoot{requestID: execData.RequestID, cause: rerr}
		}
		perr := paramsIsEntity(execData.Params)
		unrunParams := errors.Is(perr, errParamsUnrunFormat)
		if perr != nil && !unrunParams {
			return entity.Envelope{}, &undecodedRoot{requestID: execData.RequestID, cause: perr}
		}
		if merr := statedMinimums(execData); merr != nil {
			return entity.Envelope{}, &undecodedRoot{requestID: execData.RequestID, cause: merr}
		}
		// core -L L1: a params whose content_hash is under a format this
		// peer does not run is refused here, after every member's type is
		// judged (malformed wins inside member types).
		if unrunParams {
			return entity.Envelope{}, &undecodedRoot{requestID: execData.RequestID, cause: perr, code: "unsupported_content_hash_format"}
		}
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
	// post-0.8.3.30 D: a uri dispatch_path refuses targets no peer, and is
	// answered as the address it is not, never as a foreign namespace.
	if target := capability.ExtractPeer(execData.URI, d.LocalPeerID); target == capability.NoPeer {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_path",
			"EXECUTE handler uri "+execData.URI+" names no peer (§1.4 dispatch_path, §5.2 extract_peer)")
	} else if target != d.LocalPeerID {
		return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
			"EXECUTE handler uri targets non-local peer_id "+string(target)+
				": this peer dispatches only its own namespace (§1.4 dispatch routing; §9.1)")
	}

	handlerPath := entity.ExtractHandlerPath(execData.URI)
	d.debugf("execute: req=%s uri=%s op=%s", execData.RequestID, execData.URI, execData.Operation)
	isConnect := handlerPath == connectPath || (len(handlerPath) > len(connectPath) && handlerPath[:len(connectPath)+1] == connectPath+"/")
	// A connect operation on a session judges every authoring member at §4.7
	// step 4, after its 501 and 409 (handleSessionConnect; D-6, D-7, D-13):
	// §6.5's connect branch comes before the address gate, so neither S-5's
	// audience gate nor the carried-request structure step reaches it. Until
	// 2026-10-18 both ran first, and an authored connect operation was 400
	// where the text answers 501 or 409 (keystone G-K32-1).
	sessionConnect := isConnect && connState != nil && connState.SessionBinding != nil

	// An EXECUTE with no author whose target is not system/protocol/connect
	// is 401 authentication_failed on a session (B C-14). One whose author is
	// another peer is a carried request (below), no longer S-12's 401
	// not_session_author.
	// Core post-0.8.3.25 S-5 (rev 13): an authored EXECUTE that does not name
	// this peer as its audience is 400 invalid_request, ahead of authorship
	// and the signature. Audience is a field of the signed request, so §6.5
	// checks it on every channel, not only a session. Wire dispatch only:
	// internal dispatch builds its own requests. request_id is landed's: the
	// per-connection correlation key.
	if connState != nil && !execData.Author.IsZero() && !sessionConnect {
		if execData.Audience != string(d.LocalPeerID) {
			return d.makeErrorResponse(execData.RequestID, 400, "invalid_request",
				fmt.Sprintf("audience %q is not this peer; a signed request names its receiver (S-5)", execData.Audience))
		}
	}
	// Carried-request proposal DRAFT 3 §3 (replaces §4.2a's S-12
	// not_session_author): the STRUCTURE step, after the address gate and
	// before the signature. A session carries any authored request and
	// verifies it on its own; only a request whose author is the session's
	// peer, on a secure binding, is protected by the channel. Every other one
	// is unprotected and must carry the expiry its author signed. The
	// deadline itself is judged after the signature (deadlineStep, below).
	if ((connState != nil && connState.Completed) || carried) && !execData.Author.IsZero() && !sessionConnect {
		if st, code, msg := RequestStructureRefusal(execData, connState); st != 0 {
			return d.makeErrorResponse(execData.RequestID, st, code, msg)
		}
	}
	if connState != nil && connState.SessionBinding != nil {
		// Core post-0.8.3.25 B C-14 (ruled): an unauthored non-connect
		// EXECUTE fails §5.2's signature step — there is no author to verify —
		// so it is 401 authentication_failed (§6.5).
		if execData.Author.IsZero() && !isConnect {
			return d.makeErrorResponse(execData.RequestID, 401, "authentication_failed",
				"an EXECUTE with no author on a session must target system/protocol/connect: there is no author for §5.2's signature step (B C-14)")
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

	// EXTENSION-SIGNALING §6.5 (b) "Wielding": the wielder carries the
	// capability, the granter's identity and the granter's signature in
	// `included`. A capability named by reference is not resolved from our
	// side (SIGNALING step 2, arch -20-e G-20b-5); it fails the walk below.
	// Gate: TestWieldingByReferenceIsRefused.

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
	//     failures: missing author / signer-author mismatch / the author's
	//     signature does not verify)
	//   - ErrUnsupportedKeyType  → 400 unsupported_key_type (§7.3: a
	//     signature under a key_type this peer does not verify)
	//
	// An error matching no sentinel still fails closed, as 403 capability_denied
	// — the §5.2 authorization-domain default above, and a pair §4.7's registry
	// has. This read 403 authentication_failed until 2026-10-05: a 401 code on a
	// 403, the very pair our own AUTHZ-NO-CATCHALL-1 scores as a FAIL. No error
	// reached it at that date; the default is what a NEW unwrapped error would
	// get, so it must be a pair a client can act on (rust found its own
	// status-blind default emitting a forbidden code on seven 403 paths).
	// Core rev 7 G-1: the chain step is chain alone; S-8's validity is its
	// own step, after scope (below).
	//
	// Carried-request DRAFT 3 §3 (F110): the author's deadline is judged
	// inside verification, immediately after the signature and before the
	// chain. expires_at is the author's only once the signature says so, so
	// an expired forgery is 401, and an expired, signed request outside its
	// capability is 403 request_expired.
	var deadlineStep func(types.ExecuteData) error
	if (connState != nil && connState.Completed) || carried {
		deadlineStep = func(ed types.ExecuteData) error {
			if st, code, msg := RequestDeadlineRefusal(ed, capability.FreshnessNow(), capability.Skew()); st != 0 {
				return &stepRefusal{st, code, msg}
			}
			return nil
		}
	}
	verify := func() error {
		return verifyRequestWithBinding(env, d.LocalPeerID, d.LocalIdentityHash, d.IdentityBindingChecker, false, deadlineStep)
	}
	if err := verify(); err != nil {
		d.debugf("execute: auth failed: %s", err)
		var ref *stepRefusal
		switch {
		case errors.As(err, &ref):
			return d.makeErrorResponse(execData.RequestID, ref.status, ref.code, ref.message)
		case errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat):
			// -41-B G4 (DRAFT 5): an address under a format this peer does not
			// run, refused by name at the step that resolves it (§1.2) — the
			// author at the signature step, the capability, a grantee, a
			// granter, a signer or a parent at the chain step. Never a miss.
			return d.makeErrorResponse(execData.RequestID, 400, "unsupported_content_hash_format", err.Error())
		case errors.Is(err, ecerrors.ErrUnsupportedKeyType):
			// §7.3, §1.5: a signature under a key_type this peer does not
			// verify, the author's or a chain link's granter's (-C row 4).
			return d.makeErrorResponse(execData.RequestID, 400, "unsupported_key_type", err.Error())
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

	// Resource admission (§6.5, §5.4), before handler resolution and scope:
	// an inadmissible path is a fault in the caller's own bytes, the same for
	// every caller, so it is 400 invalid_path ahead of 404 and every 403
	// (amendment PROPOSAL-POST-0.8.3.28 F128). Every path the caller writes in resource is admitted —
	// exclude as well as targets (D-14): an exclude that canonicalizes to
	// NEVER_MATCH would otherwise empty the set and draw path_required, the
	// remedy for a resource never supplied.
	// Normalize resource targets: entity://local_peer/path → path.
	// Cross-peer URIs (entity://other_peer/path) stay as-is.
	//
	// Admission reads the entries the caller WROTE, not normalizeResourceTargets'
	// output (post-0.8.3.29 D-15): that strips a local entity:// prefix through
	// ParseURI, which turned entity://{local}//x into /x and so hid its empty
	// segment from the path rules until 2026-10-19.
	normalizedResource := normalizeResourceTargets(execData.Resource, d.LocalPeerID)
	if execData.Resource != nil {
		for _, paths := range [][]string{execData.Resource.Targets, execData.Resource.Exclude} {
			for _, p := range paths {
				if msg := inadmissibleResourcePath(p, d.LocalPeerID); msg != "" {
					return d.makeErrorResponse(execData.RequestID, 400, "invalid_path", msg)
				}
			}
		}
	}

	// V7 §6.6: tree is the source of truth for handler dispatch. Walk the tree
	// for the longest-prefix system/handler entity covering handlerPath, then
	// look up either the expression (entity-native) or compiled code by pattern.
	//
	// A handler that resolves and cannot run here is NOT refused at this step:
	// resolveHandler carries it as resolved, and handlerStep answers it 501 at
	// operation-existence, after scope, validity, revocation, the issuance
	// record and the handler's grant (core §6.1 *No runnable body*, §5.2's
	// order). Never 404 — that code asserts no handler is registered.
	res, errCode, ok := d.resolveHandler(handlerPath)
	if !ok {
		return d.refusalEnvelope(execData.RequestID, resolutionRefusal(errCode, handlerPath))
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
	if !permitted {
		rejectedMarker := d.bindRejectedChainErrorMarker(
			execData, "capability_denied", execData.URI, requestingPeerIDFromExec(execData, env))
		return d.makeErrorResponseWithRejectedMarker(execData.RequestID, 403, "capability_denied",
			"insufficient capability for handler scope", rejectedMarker)
	}

	// Validity — S-8's predicate on every link, its own step after scope
	// (core rev 7 G-1).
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

	// Revocation of every link — after chain, scope and expiry, as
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
	if capEntity, ok := env.FindIncluded(execData.Capability); ok {
		// -41-B G7 (DRAFT 5): a request's chain is what it carries. The
		// markers are the peer's own facts and are read from its tree; the
		// links they are read for come from the request's included, never the
		// content store (§6.5, §6.8). Step 3 already verified the chain from
		// included, so the store never decided a verdict here; it no longer
		// reads it at all.
		revoked, rerr := capability.Revocation(capEntity, capability.RevocationContext{
			LocationIndex: d.LocationIndex,
			Included:      env.Included,
		})
		if rerr != nil {
			// S-2: a marker the store could not read is 500 storage_error,
			// never "not revoked" (-K DRAFT 3 §3.3, Amendment 1 item 3).
			return d.makeHandlerErrorResponse(execData.RequestID, rerr)
		}
		if revoked {
			return d.makeErrorResponse(execData.RequestID, 403, "capability_revoked",
				"capability revoked")
		}
		// Root trust's record half (core -K K2), its own step immediately
		// after revocation (-K DRAFT 3 §3.3, §6.5): the chain is rooted here,
		// so this peer must hold its issuance record of the root. Every
		// earlier step answers the same with or without the record — a revoked
		// root is capability_revoked, an expired one capability_expired, an
		// out-of-scope one scope's code — so no code depends on record state.
		if err := capability.IssuedHere(capEntity, env.Included, nil, d.LocationIndex); err != nil {
			return d.makeErrorResponse(execData.RequestID, 403, "capability_denied", err.Error())
		}
	}

	// Handler grant (0.8.3.13 / §6.8): validated AFTER check_permission and
	// BEFORE the handler step. A caller that check_permission refuses never
	// observes it; a request that also has no runnable body is permission_denied,
	// not 501. A missing OR invalid grant refuses dispatch with 403
	// permission_denied for EVERY handler — language-native or entity-native —
	// never the caller's capability_denied. The old "compiled handler with no
	// seeded grant falls through and dispatches" carve-out is gone: §6.9 seeds a
	// grant for every handler that declares a scope (createHandlerGrants /
	// SeedHandlersFromRegistry), so a missing grant is a real refusal. The one
	// absence that is not: a compiled handler that declares no scope receives
	// no grant (B-2, grantAbsenceDeclared).
	//
	// Handler-step existence checks (0.8.3.13): all run AFTER check_permission and
	// the grant, so each reveals only the HANDLER's state — never the path or
	// operation to a caller with no authority over it (§6.5, §6.7, 0.8.2.30).
	// handlerStep is the grant and §6.1's *No runnable body*, the one decision
	// both dispatch roads make.
	handlerGrant, ref := d.handlerStep(res, handlerPath)
	if ref != nil {
		return d.refusalEnvelope(execData.RequestID, ref)
	}
	var entityNativeExprPath string
	if entityNative {
		entityNativeExprPath = qualifyIfRelative(string(d.LocalPeerID), res.handlerData.ExpressionPath)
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
	// The signatures this EXECUTE carries are verified and request-scoped —
	// visible at their pointer to this request's handlers, persisted nowhere
	// (post-0.8.3.30 C DRAFT 2 item 3: carrying persists nothing, without
	// exception). A handler that relies on one later keeps it as its own
	// effect (HandlerContext.KeepCarriedSignature).
	sigPlan := PlanEnvelopeSignatures(d.Store, d.LocationIndex, env.Included, env.Root.ContentHash)

	reqIndex := reqOverlay.Index(d.LocationIndex)
	addPlannedSignatures(reqOverlay, sigPlan)

	hctx := &handler.HandlerContext{
		Author:            authorPeerID,
		AuthorHash:        execData.Author,
		SessionPeerID:     sessionPeerID,
		LocalPeerID:       d.LocalPeerID,
		CallerCapability:  capEntity,
		LocalIdentityHash: d.LocalIdentityHash,
		HandlerGrant:      handlerGrant,
		ServeBound:        serveBound,
		ServeBoundOf:      d.serveBoundOf,
		ConstraintKeysOf:  d.constraintKeysOf,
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
		CarriedSignatures: carriedByTarget(sigPlan),
	}
	// The dial-only option (go's SDK feature) is never on the wire: a wire
	// EXECUTE's ctx never carries it. Only an in-process envelope dispatch
	// (DispatchLocalEnvelope) under a marked ctx arrives here with it.
	if handler.OpenConnectionOnlyFrom(ctx) {
		hctx.MarkOpenConnectionOnly()
	}
	hctx.Execute = d.makeLocalExecute(ctx, hctx)
	hctx.GoAsync = d.submitAsync
	hctx.AdmitCarried = d.AdmitCarried
	hctx.DeliverTokenGrant = d.DeliverTokenGrant
	hctx.MintDeliverToken = d.makeDeliverTokenMint(hctx)

	// EXTENSION-CONTINUATION §3.9: the dispatch layer judges the chain_depth
	// it receives (core §3.11: a receiver initializes from the incoming
	// value), so an inbound request already past the ceiling is braked here,
	// not only a sub-dispatch (makeLocalExecute). go registers no §3.9
	// suspension handler (a MAY), so the answer carries no suspended_at: the
	// answer -D Am. 5 §10.2 reads to establish RESUME-AUTHOR-1's
	// not-applicable class (arch -10-c ④, G-10c-3). Until 2026-12-10 an
	// inbound chain_depth past the ceiling was served.
	if depth := inheritedChainDepth(bounds); depth > d.maxChainDepth() {
		return d.makeErrorResponse(execData.RequestID, 429, "bounds_exceeded",
			fmt.Sprintf("continuation chain depth %d exceeds maximum %d (EXTENSION-CONTINUATION §3.9)", depth, d.maxChainDepth()))
	}

	req := &handler.Request{
		Path:      handlerPath,
		Operation: execData.Operation,
		Params:    paramsEntity,
		Context:   hctx,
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
		// A deliver_token that is not a system/hash reaches here (D-9: core
		// member types does not judge it); EXTENSION-INBOX refuses it as it
		// refuses an absent one, now that §5.2's order has admitted the request.
		if execData.DeliverTokenMalformed {
			return d.makeErrorResponse(execData.RequestID, 400, "missing_deliver_token",
				"deliver_token is not a system/hash (EXTENSION-INBOX §2.3)")
		}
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

		// Return 202 acknowledgement (EXTENSION-INBOX §7.1).
		d.debugf("execute: async delivery, returning 202")
		return d.make202Response(execData.RequestID)
	}

	resp, err := invoke(ctx)
	if err != nil {
		return d.makeHandlerErrorResponse(execData.RequestID, err)
	}

	d.debugf("execute: -> status=%d entity_native=%t", resp.Status, entityNativeExprPath != "")
	return d.makeResponse(execData.RequestID, resp)
}

func (d *Dispatcher) dispatchToHandler(ctx context.Context, handlerPath string, execData types.ExecuteData, env entity.Envelope, connState *ConnectionState) (entity.Envelope, error) {
	d.debugf("connect: op=%s", execData.Operation)
	res, errCode, ok := d.resolveHandler(handlerPath)
	if !ok {
		return d.refusalEnvelope(execData.RequestID, resolutionRefusal(errCode, handlerPath))
	}
	// 0.8.3.13: a resolved handler with no runnable body → 501, never 404.
	// The connect road runs no permission or grant step, so nothing precedes it.
	if res.noBody {
		return d.refusalEnvelope(execData.RequestID, noRunnableBody(handlerPath, "no language-native body is bound and it has no expression_path"))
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
		ConstraintKeysOf:  d.constraintKeysOf,
	}
	// The dial-only option (go's SDK feature) is never on the wire: a wire
	// EXECUTE's ctx never carries it. Only an in-process envelope dispatch
	// (DispatchLocalEnvelope) under a marked ctx arrives here with it.
	if handler.OpenConnectionOnlyFrom(ctx) {
		hctx.MarkOpenConnectionOnly()
	}
	hctx.Execute = d.makeLocalExecute(ctx, hctx)
	hctx.GoAsync = d.submitAsync
	hctx.AdmitCarried = d.AdmitCarried
	hctx.DeliverTokenGrant = d.DeliverTokenGrant
	hctx.MintDeliverToken = d.makeDeliverTokenMint(hctx)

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
			return d.makeHandlerErrorResponse(execData.RequestID, err)
		}
		return d.makeResponse(execData.RequestID, resp)
	}

	resp, err := res.compiled.Handle(ctx, req)
	if err != nil {
		return d.makeHandlerErrorResponse(execData.RequestID, err)
	}

	return d.makeResponse(execData.RequestID, resp)
}

// makeHandlerErrorResponse answers a handler's returned error. A store failure
// is §3.3's own code — 507 storage_full, 500 storage_error (core -K K8;
// workbench-go K-5): a client told only "500" cannot tell a full disk from a
// bug. Anything else is §3.3's default, 500 internal_error. go answered an
// undefined `handler_error` here until rust's R-20a-3 asked what it sent.
func (d *Dispatcher) makeHandlerErrorResponse(requestID string, err error) (entity.Envelope, error) {
	switch {
	case errors.Is(err, ecerrors.ErrStorageFull):
		return d.makeErrorResponse(requestID, 507, "storage_full", err.Error())
	case errors.Is(err, ecerrors.ErrStorage):
		return d.makeErrorResponse(requestID, 500, "storage_error", err.Error())
	}
	return d.makeErrorResponse(requestID, 500, "internal_error", err.Error())
}

// grantLoadError carries the wire-level shape of a grant-load failure so
// both dispatch entry points can produce consistent error responses.
type grantLoadError struct {
	code    string // "missing" | "missing_entity" | "permission_denied"
	status  uint
	message string
}

// inadmissibleResourcePath is §6.5's resource admission on one entry of
// resource.targets or resource.exclude (0.8.3.29 F157, as amended by
// post-0.8.3.29 DRAFT 1): the entry, normalized (§1.4) and otherwise as
// written, breaking §1.4's path rules (store.PathRulesHold: a control
// character, an empty segment), or canonicalizing to NEVER_MATCH. It returns
// the refusal's message, or "" when the entry is admitted.
//
// D-15: the scheme is not a segment. entity://{p}/x normalizes to /{p}/x and
// is admitted, answered by scope; entity://{p}//x and entity:///x keep their
// empty segment through normalize and are refused. go tested the raw string
// for "//" until 2026-10-19 and so refused every entity:// entry naming
// another peer, which §5.5a requires a cross-peer capability to be able to
// write.
//
// F164: admission does not call validate_absolute_path and does not test the
// first segment, because an entry may be a pattern ("/*/secret"); a concrete
// entry whose first segment is not a peer-id is admitted and answered by
// scope (check_resource_scope fails it closed, G6).
func inadmissibleResourcePath(p string, local crypto.PeerID) string {
	if err := store.PathRulesHold(entity.NormalizePath(p)); err != nil {
		return err.Error() + " (§1.4 path rules, §6.5 admission; post-0.8.3.29 D-15, D-16)"
	}
	if capability.CanonicalizesToNeverMatch(p, local) {
		return "unmatchable path: " + strconv.Quote(p) + " canonicalizes to NEVER_MATCH (./, ../ or */ leading, §1.4, §5.4)"
	}
	return ""
}

// statedMinimums is member types on the two minimums §3.2 states for the
// EXECUTE's members: resource.targets "MUST contain at least one entry", and
// request_id is "any non-empty string" (amendment PROPOSAL-POST-0.8.3.28
// D-11). Presence and cardinality are structure, so a resource with no
// targets key, or targets: [], is refused here, before any authority:
// check_resource_scope returns true over an empty list without evaluating
// anything. Until 2026-10-18 both reached scope and the handler, which
// answered 403 (keystone G-K32-2, F152). The self-excluded resource
// (targets: [P], exclude: [P]) is well-typed and stays the handler's
// 400 path_required (§3.3).
func statedMinimums(d types.ExecuteData) error {
	if d.RequestID == "" {
		return fmt.Errorf("request_id is the empty string: §3.2 declares it non-empty, and the empty string is reserved for a refusal that read none (D-8, D-11)")
	}
	if d.Resource != nil && len(d.Resource.Targets) == 0 {
		return fmt.Errorf("resource has no targets: system/protocol/resource-target.targets is required and MUST contain at least one entry (§3.2, NTS §9.4a; D-2, D-11)")
	}
	return nil
}

// requiredExecuteMembers are the members §3.2 declares without optional:
// true.
var requiredExecuteMembers = []string{"request_id", "uri", "operation", "params"}

// requiredMembersPresent is member types on presence (§5.2: "an absent
// required member is refused here"). The struct decode reads an absent uri or
// operation as "", which then reached the address gate (404
// handler_not_found) or the operation's existence (501); an absent member is
// structure, 400 invalid_request, ahead of both (keystone -08-e G-K08e-8).
func requiredMembersPresent(data cbor.RawMessage) error {
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("execute data is not a map: %w", err)
	}
	for _, k := range requiredExecuteMembers {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("%s is absent: §3.2 declares it required, and member types refuses an absent required member (§5.2)", k)
		}
	}
	return nil
}

// errParamsUnrunFormat: params is an entity in shape, and its content_hash is
// under a format this peer does not run (core -L L1).
var errParamsUnrunFormat = errors.New("params content_hash is under a format this peer does not run (core -L L1, §1.2)")

// paramsIsEntity is D-2's member-types test on params: it decodes as an
// entity and that entity is self-consistent. A params whose content_hash is
// under an unrun format, and is otherwise an entity in shape, is
// errParamsUnrunFormat: its binding cannot be checked here.
func paramsIsEntity(raw cbor.RawMessage) error {
	var shape struct {
		Type        string          `cbor:"type"`
		Data        cbor.RawMessage `cbor:"data"`
		ContentHash hash.Address    `cbor:"content_hash"`
	}
	if ecf.Decode(raw, &shape) == nil && shape.Type != "" && len(shape.Data) > 0 {
		if h := hash.Hash(shape.ContentHash); !h.IsZero() && !h.Runs() {
			return errParamsUnrunFormat
		}
	}
	var e entity.Entity
	if err := decodeRawEntity(raw, &e); err != nil {
		return fmt.Errorf("params is not an entity: %w", err)
	}
	if err := e.Validate(); err != nil {
		return fmt.Errorf("params is not an entity: %w", err)
	}
	return nil
}

// grantAbsenceDeclared reports whether a grant-load failure is the one absence
// core post-0.8.3.25 B-2 makes normal (§6.8 item 1, the grant-scope
// condition): a handler with no expression_path and an empty grant scope
// receives no grant. Only "nothing bound" qualifies — a bound grant that fails
// validation, or whose entity is gone, still refuses (§6.8). A registered
// (entity-native) handler always has a grant: its parent is how revoking the
// registering token reaches it (S-15 rule 3). The caller proceeds with no
// HandlerGrant, so the serve bound admits nothing (capability.ServeBound) and
// sub-dispatch is refused.
//
// The grant scope is read where the handler keeps it. A compiled handler's is
// its manifest's internal_scope, as the peer installed it. A handler with no
// body bound has no manifest to ask, so its scope is the stored
// system/handler's internal_scope: empty, it is §6.1's "compiled handler with
// an empty grant scope written into the tree directly", whose missing grant
// opens nothing and which answers 501 at operation-existence; non-empty, its
// missing grant is a broken install and refuses 403 permission_denied.
// (requested_scope rides register, which always mints a grant, so a handler
// with no grant never had one.)
func grantAbsenceDeclared(gErr *grantLoadError, res resolution) bool {
	if gErr.code != "missing" || res.handlerData.ExpressionPath != "" {
		return false
	}
	if res.noBody {
		return len(res.handlerData.InternalScope) == 0
	}
	return handler.DeclaresNoScope(res.compiled)
}

// resolutionRefusal is §5.2's handler-resolution step for a path
// resolveHandler did not resolve: 404 handler_not_found (§3.3's 404 row,
// §6.2) where no system/handler covers the path, 500 internal_error where the
// one that covers it does not decode. Both dispatch roads answer from it, so
// one path gets one (status, code) whichever road reached it. A handler that
// resolves and cannot run is never this step's (see handlerStep).
func resolutionRefusal(errCode, handlerPath string) *stepRefusal {
	if errCode == "decode_failed" {
		return &stepRefusal{500, "internal_error", "failed to decode handler entity"}
	}
	return &stepRefusal{404, "handler_not_found", "no handler for path: " + handlerPath}
}

// noRunnableBody is core §6.1 *No runnable body*: 501 unsupported_operation.
func noRunnableBody(handlerPath, why string) *stepRefusal {
	return &stepRefusal{501, "unsupported_operation",
		"no runnable body for the handler bound at " + handlerPath + ": " + why}
}

// handlerStep is §5.2's order after the issuance record, shared by both
// dispatch roads (handleExecute and makeLocalExecute): the handler's own grant
// (403 permission_denied, §6.8 item 1), then operation-existence for a handler
// that resolved and cannot run here (501 unsupported_operation, §6.1 *No
// runnable body*). It runs only after check_permission and every caller-side
// step, so a caller with no authority over the path is refused at scope and
// never learns the handler's state (§6.5, §6.7).
//
// §6.1 names three shapes. Here: no language-native body and no
// expression_path; an expression_path bound to nothing; and, for an
// entity-native handler at a peer with no evaluator wired, every expression
// (its kind is one this peer cannot evaluate). The evaluator answers the rest
// of the third — an expression it holds but cannot evaluate — itself, after
// §6.1 step 2's register-recorded check (ext/compute EvaluateAtPath).
//
// It returns the validated grant: the zero entity under the grant-scope
// condition (grantAbsenceDeclared).
func (d *Dispatcher) handlerStep(res resolution, handlerPath string) (entity.Entity, *stepRefusal) {
	grant, gErr := d.loadValidatedGrant(res.pattern)
	if gErr != nil && !grantAbsenceDeclared(gErr, res) {
		// Every loadValidatedGrant failure is the handler's own grant failing:
		// absent, bound to nothing held, or invalid — §6.8's one code.
		return entity.Entity{}, &stepRefusal{403, "permission_denied", gErr.message}
	}
	if res.noBody {
		return entity.Entity{}, noRunnableBody(handlerPath, "no language-native body is bound and it has no expression_path")
	}
	if exprPath := res.handlerData.ExpressionPath; exprPath != "" {
		if d.EvaluateExpression == nil {
			return entity.Entity{}, noRunnableBody(handlerPath, "its expression is of a kind this peer cannot evaluate (no evaluator is wired)")
		}
		// An unbound expression_path is §6.1's No runnable body whatever
		// register recorded (§6.1 step 2), so it is judged before the evaluator
		// runs — on every road, and before a deliver_to would acknowledge it.
		if _, bound := d.LocationIndex.Get(qualifyIfRelative(string(d.LocalPeerID), exprPath)); !bound {
			return entity.Entity{}, noRunnableBody(handlerPath, "its expression_path "+exprPath+" names no entity")
		}
	}
	return grant, nil
}

// refusalEnvelope is a stepRefusal as the wire road's response envelope.
func (d *Dispatcher) refusalEnvelope(requestID string, r *stepRefusal) (entity.Envelope, error) {
	return d.makeErrorResponse(requestID, r.status, r.code, r.message)
}

// response is a stepRefusal as the local road's handler response.
func (r *stepRefusal) response() *handler.Response {
	resp, _ := handler.NewErrorResponse(r.status, r.code, r.message)
	return resp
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
		// The grant's parent — the token it was minted under at a caller's
		// request — is revoked, expired or not yet valid. That is the handler's
		// own grant failing, so §6.8's code, not the parent's (0.8.3.26;
		// keystone F99, arch revision 15 ruling 2).
		var pl *capability.ErrParentLink
		if errors.As(err, &pl) {
			d.debugf("grant parent link failed pattern=%s: %v", pattern, err)
			return entity.Entity{}, &grantLoadError{
				code:    "permission_denied",
				status:  403,
				message: "handler grant's parent: " + err.Error(),
			}
		}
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
	// Core post-0.8.3.25 rev 14 S-15: no default self-grant. A seeded handler
	// gets the InternalScope its manifest declares, and one that declares none
	// gets no grant (B-2) — the same rule core/peer's createHandlerGrants
	// applies to production grants.
	for pattern := range reg.Handlers() {
		impl, _ := reg.Lookup(pattern)
		hd := types.HandlerData{Interface: "system/handler/" + pattern, ConstraintKeys: handler.DeclaredConstraintKeys(impl)}
		if mp, ok := impl.(handler.ManifestProvider); ok {
			hd.MaxScope = mp.Manifest().MaxScope // the serve bound (rev 14 §5)
		}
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
		// B-2: a handler that declares no scope receives no grant.
		if handler.DeclaresNoScope(impl) {
			continue
		}
		scope := impl.(handler.ManifestProvider).Manifest().InternalScope
		grantData := types.CapabilityTokenData{
			Grants:  scope,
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

// serveBoundOf is a local handler's serve bound (§6.3 serve_bound), resolved
// as dispatch resolves the executing handler's: the manifest's max_scope when
// declared, else the handler's validated own grant (capability.ServeBound);
// a declared grant absence is the empty bound, as dispatch reads it. A
// handler that does not resolve, or whose grant does not load, is an error
// — never a nil bound, which CheckCallerPathBounded reads as "no ceiling".
// HandlerContext.ServeBoundOf.
func (d *Dispatcher) serveBoundOf(pattern string) ([]types.GrantEntry, error) {
	res, code, ok := d.resolveHandler(pattern)
	if !ok {
		return nil, fmt.Errorf("serve bound of %s: handler %s", pattern, code)
	}
	var gd types.CapabilityTokenData
	grant, gErr := d.loadValidatedGrant(res.pattern)
	switch {
	case gErr == nil:
		var err error
		if gd, err = types.CapabilityTokenDataFromEntity(grant); err != nil {
			return nil, fmt.Errorf("serve bound of %s: %w", pattern, err)
		}
	case grantAbsenceDeclared(gErr, res):
		// As dispatch: a handler with no expression_path and an empty grant
		// scope has no grant, and its bound admits nothing (or is its max_scope).
	default:
		return nil, fmt.Errorf("serve bound of %s: %s", pattern, gErr.message)
	}
	return capability.ServeBound(res.handlerData.MaxScope, gd).Grants, nil
}

// constraintKeysOf is the constraint_keys (§3.7) the local handler at
// pattern declares, or nil for one that does not resolve here — on another
// peer, or not held (-41-C F8: it declares none, so a constrained entry is
// unreadable for it and fails closed). HandlerContext.ConstraintKeysOf.
func (d *Dispatcher) constraintKeysOf(pattern string) []string {
	res, _, ok := d.resolveHandler(pattern)
	if !ok {
		return nil
	}
	return res.handlerData.ConstraintKeys
}

// resolveHandler implements V7 §6.6 path dispatch. The tree is the source of
// truth: a handler exists iff a system/handler entity is bound at a path that
// is a prefix of handlerPath. The Registry is consulted only as a code lookup
// for the resolved pattern. Returns (resolution, true) on success.
//
// Errors (non-OK) are encoded by the caller through resolutionRefusal.
// "not_found" means no system/handler entity covers handlerPath (404
// handler_not_found); "decode_failed" means the one that covers it does not
// decode. A handler entity with neither expression_path nor a compiled
// implementation registered for its pattern RESOLVES (noBody): §6.1 answers it
// 501 at operation-existence, in handlerStep, never here.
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

// isCBORNull reports whether raw is CBOR null or undefined: a member present
// as null is the member absent (§3.2).
func isCBORNull(raw cbor.RawMessage) bool {
	return len(raw) == 1 && (raw[0] == 0xf6 || raw[0] == 0xf7)
}
