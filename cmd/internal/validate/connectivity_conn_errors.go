package validate

import (
	"context"
	"crypto/sha256"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// The ENTITY-CORE-PROTOCOL §4.7 connection-error probe family (G-28 / FM-1g).
//
// §4.7 is a normative MUST-emit contract: for each connect-handshake failure the
// (code, status) pair is fixed across impls. The wire suite covered only a
// fraction of its ten rows; this closes the gap for the rows that are cleanly
// wire-constructible AND on which the spec and the Go impl agree:
//
//   - row 1  incompatible_protocol  / 400  (a hello whose protocols are disjoint from ours)
//   - row 7  authentication_failed / 401  (an authenticate with an invalid signature)
//   - row 8  identity_mismatch     / 401  (authenticate.peer_id not derived from public_key)
//   - row 9  connection_already_established / 409  (a second hello after the handshake completes)
//   - §4.7  unsupported_operation / 501  (a connect EXECUTE naming an unknown operation —
//            0.8.3.10, supersedes PD-1g's 400; gated pre-handshake AND on an established
//            connection: unimplemented "in any state", and a probe that only dials into one
//            state leaves the clause half-tested cohort-wide)
//   - §4.5  invalid_request       / 400  (a hello carrying an empty protocols set — SA-PY-31 / FM-2e)
//   - CE-1  authentication_failed / 401  (a NON-connect EXECUTE before establishment — §4.2 third
//            pre-authorization rule + §5.2a auth-class; 0.8.2.5 note under §4.7. Was measured three-way
//            then RULED; 403 connection_required / 400 handshake_failed are named non-conformant)
//
// Already covered elsewhere, not duplicated here: row 2 (incompatible_hash_format,
// negotiation.format_disjoint_reject), row 4 (unsupported_key_type,
// format_agility.AGILITY-UNKNOWN-1 + negotiation.keytype_disjoint_reject), row 6
// (invalid_nonce, connect_prehello_authenticate / FM-1).
//
// Rows 1 and 10 moved into the gate 2026-09-01 when arch RULED them (spec-issue
// 2026-09-01-b): row 1 is a live gap all three seats owe (§4.5 pins protocols as
// a non-empty intersection; go now rejects a disjoint hello), and the unknown-op
// input is 501 unsupported_operation (0.8.3.10, supersedes PD-1g's 400; the
// sequence-conflict input stays 409). A cross-impl run may FAIL a sibling that has not yet landed the
// ruling — that FAIL is the owed work, not a contested-semantic artifact.
//
// TWO rows remain DELIBERATELY NOT gated (still §4.7-table-vs-impl discrepancies,
// spec-issue 2026-09-01-b): a wire check on either would test one reading of a
// contested semantic (the standing "a wire check MUST NOT discriminate on an
// unruled/divergent semantic" rule):
//
//   - row 3  incompatible_key_type: RETIRED by arch's ruling (predated §4.5); a
//     disjoint key_types hello is unsupported_key_type (v7.69 §4.5), which go
//     already emits and negotiation.keytype_disjoint_reject already gates.
//   - row 5  unsupported_content_hash_format: not wire-constructible on the connect
//     path (no connect ingest calls DispatchContentHashFormat; the entity builders
//     refuse an unallocated format byte). Covered library-level only
//     (crypto_agility.VARINT-MULTIBYTE-1). Surface scoped to §1.2 ingest.
//
// Scoring uses the FM-1 three-outcome taxonomy: a bare close is a distinct FAIL
// from a wrong (status, code); a setup failure is a WARN, never a false FAIL.

const catConnErrRef = "V7 §4.7"

// connErrOutcome is the observed result of driving a §4.7 failing input.
type connErrOutcome struct {
	status     uint
	code       string
	noResponse bool   // a bare connection close with no EXECUTE_RESPONSE
	warn       string // non-empty ⇒ setup failure, score as WARN
}

// scoreConnErr applies the §4.7 MUST-emit contract to an observed outcome.
func scoreConnErr(name, desc string, wantStatus uint, wantCode string, o connErrOutcome) CheckResult {
	const cat = catConnectivity
	if o.warn != "" {
		return warn(cat, name, catConnErrRef, o.warn)
	}
	if o.noResponse {
		return fail(cat, name, catConnErrRef, "FAIL:no-response — "+desc+
			" got a connection CLOSE with no EXECUTE_RESPONSE frame; §4.7 + §4.6 require the coded error be emitted BEFORE the close. Scored distinctly from wrong-status.")
	}
	if o.status == wantStatus && o.code == wantCode {
		return pass(cat, name, catConnErrRef, fmt.Sprintf("%s rejected with (%d %s) (§4.7 satisfied)", desc, wantStatus, wantCode))
	}
	return fail(cat, name, catConnErrRef, fmt.Sprintf(
		"FAIL:wrong-status — %s got (%d %q); §4.7 pins (%d %s). The (code, status) pair is a normative MUST-emit contract.",
		desc, o.status, o.code, wantStatus, wantCode))
}

// helloLeg opens the transport and sends a valid hello for kp, returning the
// peer-issued nonce. The client is left transport-open with NO background reader
// (manual framing), so the caller drives the authenticate leg with
// writeEnvelope/readFrame directly. On any setup failure it returns a non-nil
// warn.
func helloLeg(ctx context.Context, addr string, kp crypto.Keypair) (pc *PeerClient, peerNonce []byte, warnMsg string) {
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return nil, nil, "could not create probe client: " + err.Error()
	}
	if err := pc.Connect(ctx); err != nil {
		pc.Close()
		return nil, nil, "probe connect failed: " + err.Error()
	}
	helloEnv, _, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		pc.Close()
		return nil, nil, "could not build hello: " + err.Error()
	}
	if err := pc.writeEnvelope(ctx, helloEnv); err != nil {
		pc.Close()
		return nil, nil, "could not send hello: " + err.Error()
	}
	respBytes, err := pc.readFrame(ctx)
	if err != nil {
		pc.Close()
		return nil, nil, "hello got no response: " + err.Error()
	}
	var respEnv entity.Envelope
	if err := ecf.Decode(respBytes, &respEnv); err != nil {
		pc.Close()
		return nil, nil, "could not decode hello response: " + err.Error()
	}
	status, _, respData, err := extractStatusAndCode(respEnv)
	if err != nil {
		pc.Close()
		return nil, nil, "could not decode hello response status: " + err.Error()
	}
	if status != 200 {
		pc.Close()
		return nil, nil, fmt.Sprintf("hello was not accepted (status %d) — cannot reach the authenticate step", status)
	}
	var helloResult entity.Entity
	if err := ecf.Decode(respData.Result, &helloResult); err != nil {
		pc.Close()
		return nil, nil, "could not decode hello result: " + err.Error()
	}
	helloResultData, err := types.HelloDataFromEntity(helloResult)
	if err != nil {
		pc.Close()
		return nil, nil, "could not decode hello result data: " + err.Error()
	}
	return pc, helloResultData.Nonce, ""
}

// sendConnectAndRead writes a connect-op envelope and reads one response frame,
// returning the observed outcome (noResponse on a bare close).
func sendConnectAndRead(ctx context.Context, pc *PeerClient, env entity.Envelope) connErrOutcome {
	if err := pc.writeEnvelope(ctx, env); err != nil {
		return connErrOutcome{warn: "could not send frame: " + err.Error()}
	}
	respBytes, err := pc.readFrame(ctx)
	if err != nil {
		return connErrOutcome{noResponse: true}
	}
	var respEnv entity.Envelope
	if err := ecf.Decode(respBytes, &respEnv); err != nil {
		return connErrOutcome{warn: "could not decode response envelope: " + err.Error()}
	}
	status, code, _, err := extractStatusAndCode(respEnv)
	if err != nil {
		return connErrOutcome{warn: "could not decode response status/code: " + err.Error()}
	}
	return connErrOutcome{status: status, code: code}
}

// buildAuthenticateEnvelope hand-assembles an authenticate envelope for the
// given fields, signing authData's content hash with signKP. Mirrors
// core/protocol.CreateAuthenticateExecute's shape (identity + signature +
// authenticate in the included set) so the ONLY thing a probe varies is the
// field it means to make hostile. corruptSig flips the first signature byte
// (an invalid but present signature).
func buildAuthenticateEnvelope(authData types.AuthenticateData, identity entity.Entity, signKP crypto.Keypair, corruptSig bool) (entity.Envelope, error) {
	authEnt, err := authData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sig := signKP.Sign(authEnt.ContentHash.Bytes())
	if corruptSig && len(sig) > 0 {
		sig[0] ^= 0xFF
	}
	sigData := types.SignatureData{
		Target: authEnt.ContentHash,
		Signer: identity.ContentHash,

		Signature: sig,
	}
	sigEnt, err := sigData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	authParamsRaw, err := ecf.Encode(authEnt)
	if err != nil {
		return entity.Envelope{}, err
	}
	authExecEnt, err := types.ExecuteData{
		RequestID: "connect-error-authenticate",
		URI:       connectURI,
		Operation: "authenticate",
		Params:    cbor.RawMessage(authParamsRaw),
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(authExecEnt, map[hash.Hash]entity.Entity{
		identity.ContentHash: identity,
		sigEnt.ContentHash:   sigEnt,
		authEnt.ContentHash:  authEnt,
	}), nil
}

// probeAuthenticateBadSignature — §4.7 row 7. A valid hello, then an
// authenticate whose signature does not verify → 401 authentication_failed.
// The signature is present but corrupted, so the responder reaches and fails
// the §4.6 step-2 verification rather than short-circuiting on an absent one.
func probeAuthenticateBadSignature(ctx context.Context, addr string) CheckResult {
	const name = "connect_authenticate_bad_signature"
	const desc = "an authenticate with an invalid (non-verifying) signature"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	identity, err := kp.IdentityEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "identity entity: "+err.Error())
	}
	authData := types.AuthenticateData{
		PeerID:    string(kp.PeerID()),
		PublicKey: kp.PublicKeyBytes(),
		KeyType:   crypto.KeyTypeStringEd25519,
		Nonce:     peerNonce,
	}
	env, err := buildAuthenticateEnvelope(authData, identity, kp, true /* corrupt the signature */)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build authenticate: "+err.Error())
	}
	return scoreConnErr(name, desc, 401, "authentication_failed", sendConnectAndRead(ctx, pc, env))
}

// probeAuthenticateIdentityMismatch — §4.7 row 8. A valid hello, then an
// authenticate that is SIGNED with `other` and PRESENTS `other`'s public_key,
// but CLAIMS `kp`'s peer_id. The claimed peer_id is a valid Ed25519-prefixed id,
// so the §4.6 step-0 key-type gate clears; the signature verifies against the
// presented public_key, so step 2 (signature verification) passes on its own
// terms; only the step-3 binding — `peer_id` derived from `public_key` — fails,
// because kp's id is not derived from other's key → 401 identity_mismatch.
//
// This input isolates step 3 under EITHER handshake ordering: a peer that runs
// the numbered steps (signature before the identity binding) passes step 2 and
// rejects at step 3, and a peer that runs the identity binding first rejects
// there — both land on identity_mismatch. The earlier form of this probe signed
// with `kp` while presenting `other`'s key, which fails step 2 under the numbered
// order (a signature by kp does not verify against other's key) and so
// discriminated CHECK ORDER — a freedom §4.6 pins only as "0 before 3" (rust
// 411bee4, py; ordering routed to arch, docs/validation/spec-issues/2026-09-01-c).
func probeAuthenticateIdentityMismatch(ctx context.Context, addr string) CheckResult {
	const name = "connect_authenticate_identity_mismatch"
	const desc = "an authenticate whose peer_id is not derived from its (validly-signed) public_key"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	other, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate second keypair: "+err.Error())
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	// The signer is `other`, so the identity entity that carries the signer must
	// be other's too — the signature verifies against the presented public_key
	// (other's) and step 2 passes on its own terms. The authenticate CLAIMS kp's
	// peer_id, which does not derive from other's key → the step-3 binding fails.
	otherIdentity, err := other.IdentityEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "identity entity: "+err.Error())
	}
	authData := types.AuthenticateData{
		PeerID:    string(kp.PeerID()),
		PublicKey: other.PublicKeyBytes(),
		KeyType:   crypto.KeyTypeStringEd25519,
		Nonce:     peerNonce,
	}
	env, err := buildAuthenticateEnvelope(authData, otherIdentity, other, false)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build authenticate: "+err.Error())
	}
	return scoreConnErr(name, desc, 401, "identity_mismatch", sendConnectAndRead(ctx, pc, env))
}

// probeSecondHelloAfterEstablished — §4.7 row 9. Complete a full valid handshake
// (hello + valid authenticate), then send a SECOND hello on the established
// connection → 409 connection_already_established. A second authenticate is NOT
// used: §4.6/RT-6 special-cases it to 401 invalid_nonce, which is a different row.
func probeSecondHelloAfterEstablished(ctx context.Context, addr string) CheckResult {
	const name = "connect_second_hello_after_established"
	const desc = "a second hello after the handshake has completed"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	// Complete the handshake with a VALID authenticate.
	authEnv, err := protocol.CreateAuthenticateExecute(kp, peerNonce)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build authenticate: "+err.Error())
	}
	authOut := sendConnectAndRead(ctx, pc, authEnv)
	if authOut.warn != "" {
		return warn(catConnectivity, name, catConnErrRef, "authenticate leg: "+authOut.warn)
	}
	if authOut.noResponse {
		return warn(catConnectivity, name, catConnErrRef, "authenticate leg got a bare close — cannot reach the established state this row needs")
	}
	if authOut.status != 200 {
		return warn(catConnectivity, name, catConnErrRef, fmt.Sprintf("handshake did not complete (authenticate %d %s) — cannot test the post-established path", authOut.status, authOut.code))
	}
	// Established. A second hello MUST be refused as already-established.
	secondHello, _, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build second hello: "+err.Error())
	}
	return scoreConnErr(name, desc, 409, "connection_already_established", sendConnectAndRead(ctx, pc, secondHello))
}

// probeIncompatibleProtocol — §4.7 row 1. A hello advertising ONLY a protocol
// version the responder does not speak (entity-core/99.0) → 400
// incompatible_protocol. §4.5 pins protocols as a non-empty intersection, so a
// peer that completes this handshake speaks no version in common (ruled
// 2026-09-01: the row is a live gap, not aspirational). No authenticate leg —
// the reject is at hello. A conformant peer that does not yet implement the
// check completes the hello at 200 and FAILs this row; that FAIL is the owed
// work (all three seats), not a probe artifact.
func probeIncompatibleProtocol(ctx context.Context, addr string) CheckResult {
	const name = "connect_incompatible_protocol"
	const desc = "a hello advertising only an unsupported protocol version"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	helloEnv, _, err := protocol.CreateHelloExecute(kp, []string{"entity-core/99.0"})
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build hello: "+err.Error())
	}
	return scoreConnErr(name, desc, 400, "incompatible_protocol", sendConnectAndRead(ctx, pc, helloEnv))
}

// probeUnknownConnectOperation — §4.7 / §6.5. A connect EXECUTE naming an
// operation that is not hello/authenticate/ping → 501 unsupported_operation
// (0.8.3.10, supersedes PD-1g's 400): a well-formed op this peer does not
// implement is unimplemented, distinct from the 409 state-conflict rows. No hello
// leg needed — the unknown-op reject is at the top of the connect branch, ahead of
// any sequence check.
func probeUnknownConnectOperation(ctx context.Context, addr string) CheckResult {
	const name = "connect_unknown_operation"
	const desc = "a connect EXECUTE naming an unknown operation"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: "connect-error-unknown-op",
		URI:       connectURI,
		Operation: "frobnicate",
		Params:    cbor.RawMessage(nil),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 501, "unsupported_operation", sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// probeUnknownConnectOperationEstablished — §4.7 row 10, the "in any state" arm.
// The pre-handshake probe above reaches row 10 only on a FRESH connection, and a
// conformance probe DIALS IN, so by construction every seat exercises row 10 in
// exactly one state and the "in any state" half of the clause goes untested across
// the whole cohort — no cross-impl run can catch a regression on the established
// side (routed by entity-core-py, ROUTING-2026-09-02-b, after they found their own
// established boundary answered an unknown op with 409 for the connection's STATE
// when the defect was the operation's NAME). go classifies correctly today
// (execute.go: the unknown-op switch runs AHEAD of the Completed/state branch), so
// this gates that ordering against regression rather than reporting a defect.
//
// Drive the established side: complete a full handshake, then send an unknown
// connect op → still 501 unsupported_operation. TEETH CONTROL, in-probe: a hello on
// the SAME established connection MUST return 409 connection_already_established
// (row 9). Two regressions this discriminates — (i) the unknown-op switch moved
// BELOW the state branch → the unknown op returns 409, scored directly as a FAIL;
// (ii) the whole established branch degenerates to answering everything with the
// state code → the control hello returns something other than 409, so the check
// WARNs (unattributable) rather than falsely PASSing, and
// connect_second_hello_after_established (row 9) owns that FAIL. A hostile-input
// check whose valid-input control is not asserted is a candidate false-pass
// (carry-the-teeth).
func probeUnknownConnectOperationEstablished(ctx context.Context, addr string) CheckResult {
	const name = "connect_unknown_operation_established"
	const desc = "an unknown connect operation on an ESTABLISHED connection"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	// Complete the handshake with a VALID authenticate → established.
	authEnv, err := protocol.CreateAuthenticateExecute(kp, peerNonce)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build authenticate: "+err.Error())
	}
	authOut := sendConnectAndRead(ctx, pc, authEnv)
	if authOut.warn != "" {
		return warn(catConnectivity, name, catConnErrRef, "authenticate leg: "+authOut.warn)
	}
	if authOut.noResponse {
		return warn(catConnectivity, name, catConnErrRef, "authenticate leg got a bare close — cannot reach the established state this row needs")
	}
	if authOut.status != 200 {
		return warn(catConnectivity, name, catConnErrRef, fmt.Sprintf("handshake did not complete (authenticate %d %s) — cannot test the established path", authOut.status, authOut.code))
	}
	// Input under test: an unknown connect op on the established connection.
	unknownEnt, err := types.ExecuteData{
		RequestID: "connect-error-unknown-op-established",
		URI:       connectURI,
		Operation: "frobnicate",
		Params:    cbor.RawMessage(nil),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	unknownOut := sendConnectAndRead(ctx, pc, entity.NewEnvelope(unknownEnt, nil))
	// Teeth control: a hello on the SAME established connection must discriminate
	// state from name — 409 connection_already_established. If it does not, the
	// established branch is degenerate and the unknown-op result is unattributable.
	secondHello, _, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build control hello: "+err.Error())
	}
	ctrl := sendConnectAndRead(ctx, pc, secondHello)
	if ctrl.warn != "" || ctrl.noResponse || ctrl.status != 409 || ctrl.code != "connection_already_established" {
		return warn(catConnectivity, name, catConnErrRef, fmt.Sprintf(
			"control did not hold — a hello on the established connection returned (%d %q), want (409 connection_already_established); the established branch does not discriminate operation-name from state, so the unknown-op result is unattributable. connect_second_hello_after_established (row 9) owns that FAIL.",
			ctrl.status, ctrl.code))
	}
	return scoreConnErr(name, desc, 501, "unsupported_operation", unknownOut)
}

// pingServedOnceEstablished completes a full handshake on a fresh connection and
// sends a §5.1 keepalive ping, reporting whether the peer answers 200. It is the
// APPLICABILITY control for the pre-hello-ping row: the "implemented op, forbidden
// state → 409" discrimination holds ONLY for a peer that implements ping; a peer
// that does not answers a pre-hello ping with an unknown-op 501 unsupported_operation
// and is conformant in doing so. keepalive_ping_pong is the §5.1/§12.1 conformance check
// for the pong shape, but it skips under --profile core, so it cannot back this row
// there — hence a self-contained control. Returns a warn on any setup failure.
func pingServedOnceEstablished(ctx context.Context, addr string) (served bool, warnMsg string) {
	kp, err := crypto.Generate()
	if err != nil {
		return false, "generate keypair: " + err.Error()
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return false, w
	}
	defer pc.Close()
	authEnv, err := protocol.CreateAuthenticateExecute(kp, peerNonce)
	if err != nil {
		return false, "build authenticate: " + err.Error()
	}
	authOut := sendConnectAndRead(ctx, pc, authEnv)
	if authOut.warn != "" {
		return false, "authenticate leg: " + authOut.warn
	}
	if authOut.noResponse || authOut.status != 200 {
		return false, fmt.Sprintf("handshake did not complete (authenticate %d %s)", authOut.status, authOut.code)
	}
	pingEnt, err := types.PingData{Timestamp: 1, Sequence: 1}.ToEntity()
	if err != nil {
		return false, "build ping params: " + err.Error()
	}
	pingParamsRaw, err := ecf.Encode(pingEnt)
	if err != nil {
		return false, "encode ping params: " + err.Error()
	}
	pingExec, err := types.ExecuteData{
		RequestID: "connect-ping-served-control",
		URI:       connectURI,
		Operation: "ping",
		Params:    cbor.RawMessage(pingParamsRaw),
	}.ToEntity()
	if err != nil {
		return false, "build ping execute: " + err.Error()
	}
	out := sendConnectAndRead(ctx, pc, entity.NewEnvelope(pingExec, nil))
	if out.warn != "" {
		return false, "ping control: " + out.warn
	}
	return out.status == 200, ""
}

// probeAbsentProtocols — §4.5 SA-PY-31 / FM-2e, folded into ENTITY-CORE-PROTOCOL
// 0.8.2.4. A hello whose protocols set is EMPTY (or absent) is a malformed
// request → 400 invalid_request, NOT incompatible_protocol: a peer that names no
// version has made no incompatible-VERSION claim (arch's row-10 argument, one row
// up). arch ruled reading 2 here (over the reading-1 go/py first shipped),
// because keystone's csharp/typescript peers already require the field and pass
// conformance. The probe sends an otherwise-valid hello — valid Ed25519 peer_id,
// default hash_formats/key_types — carrying only an empty protocols list, so the
// refusal is isolated to the empty-set guard (which sits ahead of the
// hash_formats/key_types checks in handleHello). A conformant peer that has not
// yet landed FM-2e completes the hello at 200 (reading 1) and FAILs this row;
// that FAIL is the owed work (rust + py), not a probe artifact.
func probeAbsentProtocols(ctx context.Context, addr string) CheckResult {
	const name = "connect_absent_protocols"
	const desc = "a hello carrying an empty protocols set"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	helloEnt, err := types.HelloData{
		PeerID:      string(kp.PeerID()),
		Nonce:       make([]byte, 32),
		Protocols:   []string{}, // the input under test
		HashFormats: protocol.DefaultAdvertisedHashFormats(),
		KeyTypes:    protocol.DefaultAdvertisedKeyTypes(),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build hello: "+err.Error())
	}
	paramsRaw, err := ecf.Encode(helloEnt)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not encode hello: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: "connect-error-absent-protocols",
		URI:       connectURI,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 400, "invalid_request", sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// probeHelloWrongLengthPeerID — PROPOSAL-POST-0.8.3.24 X-6 (check-set C-16). A
// hello whose peer_id is Base58(01 00 ‖ n B) with n ≠ 32: Ed25519's canonical
// hash_type with a wrong-length digest. decode_peer_id (§7.4) checks no form, so
// it DECODES — §4.7 step 4 (does not decode) does not fire. It is a
// peer-id-shaped value in a form §1.5 does not admit, which is step 7: 400
// unsupported_key_type. A peer that applies §1.2's content_hash length rule to a
// peer-id answers 400 invalid_request at step 4 (keystone's five, measured).
//
// Driven at four lengths — 1, 31, 33, 64 — on a fresh connection each, and the
// row passes only if all four do. The defect is the ABSENCE of a length check,
// so one length alone passes a peer that hardcodes `!= 33` (py's C-16 note,
// 2026-10-05). Until 2026-10-06 this row drove 33 only.
func probeHelloWrongLengthPeerID(ctx context.Context, addr string) CheckResult {
	const name = "connect_hello_wrong_length_peer_id_unsupported_key_type"
	var last CheckResult
	for _, n := range []int{1, 31, 33, 64} {
		last = probeHelloWrongLengthPeerIDAt(ctx, addr, name, n)
		if last.Severity != Pass {
			return last
		}
	}
	last.Message = "a hello whose peer_id is Base58(01 00 ‖ n B) for n = 1, 31, 33, 64 — decodes, wrong digest length — rejected with (400 unsupported_key_type) at every length (§4.7 step 7)"
	return last
}

func probeHelloWrongLengthPeerIDAt(ctx context.Context, addr, name string, n int) CheckResult {
	desc := fmt.Sprintf("a hello whose peer_id is Base58(01 00 ‖ %d B) — decodes, wrong digest length", n)
	pc, err := NewPeerClient(addr)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	badPeerID := rawPeerID([]byte{crypto.KeyTypeEd25519, crypto.HashTypeIdentity}, n, 0x44)
	if _, derr := crypto.PeerID(badPeerID).Decode(); derr != nil {
		return warn(catConnectivity, name, catConnErrRef, fmt.Sprintf("fixture: the %d-byte Ed25519 peer_id must decode: %v", n, derr))
	}
	helloEnt, err := types.HelloData{
		PeerID:      badPeerID,
		Nonce:       make([]byte, 32),
		Protocols:   []string{"entity-core/1.0"},
		HashFormats: protocol.DefaultAdvertisedHashFormats(),
		KeyTypes:    protocol.DefaultAdvertisedKeyTypes(),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build hello: "+err.Error())
	}
	paramsRaw, err := ecf.Encode(helloEnt)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not encode hello: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: fmt.Sprintf("connect-error-wrong-length-peer-id-%d", n),
		URI:       connectURI,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 400, "unsupported_key_type", sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// helloPeerIDShape is one peer_id value a hello probe sends, and the code §4.7
// assigns it.
type helloPeerIDShape struct {
	label, pid, code string
}

// probeHelloUndecodablePeerID — §4.7 step 4 (landed at 0.8.3.25): a hello
// whose `peer_id` is absent, or that decode_peer_id (§7.4) cannot decode — not
// Base58, a truncated varint, an empty digest — is structure, 400
// invalid_request. And key_type 0xFF, which DOES decode (§7.4 checks no form;
// arch's ruling on py SA-PY-73 q2), is step 7, 400 unsupported_key_type.
//
// Added 2026-10-06 because go answered 200 to every one of these: its step-7
// check ran only when the peer_id decoded, and nothing refused on the other
// branch. No probe in the set sent a peer_id that fails to decode, so the gate
// reported go clean. authenticate still refused the connection — nothing
// authenticated — but the hello was answered as if valid. Each shape runs on a
// fresh connection; the row passes only if every one does.
func probeHelloUndecodablePeerID(ctx context.Context, addr string) CheckResult {
	const name = "connect_hello_undecodable_peer_id_invalid_request"
	return probeHelloPeerIDShapes(ctx, addr, name, []helloPeerIDShape{
		{"absent", "", "invalid_request"},
		{"not Base58", "0OIl-not-base58", "invalid_request"},
		{"truncated varint (81)", rawPeerID([]byte{0x81}, 0, 0), "invalid_request"},
		{"empty digest (01 00)", rawPeerID([]byte{0x01, 0x00}, 0, 0), "invalid_request"},
		{"key_type 0xFF (FF 01 01 ‖ 32 B)", rawPeerID([]byte{0xFF, 0x01, 0x01}, 32, 0x44), "unsupported_key_type"},
		// A two-byte code whose second byte is above 0x01, and a minimal
		// three-byte one: §7.3's varint is not a uint8. These run only on the
		// nonce handshake; the session's own are
		// session_authenticate_wide_key_type_peer_id_400_unsupported.
		{"key_type 382 (FE 02 01 ‖ 32 B)", rawPeerID([]byte{0xFE, 0x02, 0x01}, 32, 0x44), "unsupported_key_type"},
		{"key_type 16384, three-byte varint (80 80 01 01 ‖ 32 B)", rawPeerID([]byte{0x80, 0x80, 0x01, 0x01}, 32, 0x44), "unsupported_key_type"},
	}, "a hello whose peer_id is absent, not Base58, a truncated varint or an empty digest → 400 invalid_request (§4.7 step 4); key_type 0xFF, 382 (FE 02) and 16384 (three bytes) → 400 unsupported_key_type (§4.7 step 7)")
}

// probeHelloNonMinimalVarintPeerID — PROPOSAL-POST-0.8.3.25 Y-2 / check-set
// K-9 (DRAFT, ruled by arch 2026-10-06): a varint has one encoding, at most nine
// bytes; anything else is malformed, so a peer_id carrying one does not decode →
// 400 invalid_request. Kept as its own row, apart from the landed one above, so a
// seat that has not yet built the draft is not scored red on landed text.
func probeHelloNonMinimalVarintPeerID(ctx context.Context, addr string) CheckResult {
	const name = "connect_hello_non_minimal_varint_peer_id_invalid_request"
	return probeHelloPeerIDShapes(ctx, addr, name, []helloPeerIDShape{
		{"key_type 81 00", rawPeerID([]byte{0x81, 0x00, 0x00}, 32, 0x44), "invalid_request"},
		{"hash_type 80 00", rawPeerID([]byte{0x01, 0x80, 0x00}, 32, 0x44), "invalid_request"},
		{"ten-byte key_type varint", rawPeerID([]byte{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00}, 32, 0x44), "invalid_request"},
		// The bound's other side: a minimal nine-byte varint decodes (§7.4
		// checks no form), so its code is step 7's, not step 4's.
		{"nine-byte minimal key_type varint", rawPeerID([]byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x01}, 32, 0x44), "unsupported_key_type"},
	}, "a hello whose peer_id carries a non-minimal or ten-byte varint → 400 invalid_request (§7.3 / Y-2, K-9); a minimal nine-byte one decodes → 400 unsupported_key_type (§4.7 step 7)")
}

func probeHelloPeerIDShapes(ctx context.Context, addr, name string, shapes []helloPeerIDShape, passMsg string) CheckResult {
	var last CheckResult
	for i, sh := range shapes {
		last = probeHelloPeerIDShape(ctx, addr, name, i, sh)
		if last.Severity != Pass {
			return last
		}
	}
	last.Message = passMsg
	return last
}

func probeHelloPeerIDShape(ctx context.Context, addr, name string, i int, sh helloPeerIDShape) CheckResult {
	desc := fmt.Sprintf("a hello whose peer_id is %s", sh.label)
	pc, err := NewPeerClient(addr)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	helloEnt, err := types.HelloData{
		PeerID:      sh.pid,
		Nonce:       make([]byte, 32),
		Protocols:   []string{"entity-core/1.0"},
		HashFormats: protocol.DefaultAdvertisedHashFormats(),
		KeyTypes:    protocol.DefaultAdvertisedKeyTypes(),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build hello: "+err.Error())
	}
	paramsRaw, err := ecf.Encode(helloEnt)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not encode hello: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: fmt.Sprintf("connect-error-peer-id-shape-%d", i),
		URI:       connectURI,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 400, sh.code, sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// probeSecondHelloMidHandshake — §4.7 out-of-order row (0.8.2.4). A valid hello
// (connection now mid-handshake, awaiting authenticate), then a SECOND hello on
// the same connection → 409 connection_sequence_error: an operation the responder
// implements, arriving in a state that forbids it. This is §4.7's own worked
// example ("a second hello after hello_done"). Distinct from
// connect_second_hello_after_established (row 9, post-completion → 409
// connection_already_established): this fires BEFORE authenticate. Unambiguous —
// hello is implemented by definition, so a non-conformant peer scores a re-issued
// nonce at 200 (routed as owed work, ROUTING-2026-09-02-f), never a different code.
func probeSecondHelloMidHandshake(ctx context.Context, addr string) CheckResult {
	const name = "connect_second_hello_mid_handshake"
	const desc = "a second hello mid-handshake (before authenticate)"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, _, w := helloLeg(ctx, addr, kp) // first hello -> awaiting_authenticate
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	secondHello, _, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build second hello: "+err.Error())
	}
	return scoreConnErr(name, desc, 409, "connection_sequence_error", sendConnectAndRead(ctx, pc, secondHello))
}

// probePingBeforeHello — §4.7 out-of-order row (0.8.2.4). A well-formed ping as
// the FIRST connect frame, before any hello → 409 connection_sequence_error: ping
// is an operation the responder implements, arriving in a state (pre-handshake)
// that forbids it. (go previously answered 403 connection_required, a code in no
// spec.) CAVEAT: this discriminates "implemented op, forbidden state" only for a
// peer that implements ping; a peer that does not would answer the unknown-op
// 501 unsupported_operation and look like a different failure — so a FAIL here is read
// alongside whether the peer serves ping at all (connect_second_hello_mid_handshake
// is the unambiguous sibling probe for this row). That caveat is now an ASSERTED
// control rather than prose: pingServedOnceEstablished runs first, and a peer that
// does not serve ping SKIPs this row (its 501 is conformant) instead of the 409
// assertion quietly failing a peer that never claimed to answer ping. So if §5.1
// keepalive ever leaves this peer, the control fails first (candidate discipline,
// entity-core-py ROUTING-2026-09-02-b).
func probePingBeforeHello(ctx context.Context, addr string) CheckResult {
	const name = "connect_ping_before_hello"
	const desc = "a ping sent before any hello (pre-handshake)"
	// Applicability control: the "implemented op, forbidden state → 409"
	// discrimination holds only for a peer that serves ping. If it does not, a
	// pre-hello ping is an unknown-op 501 unsupported_operation and this row does not apply.
	served, cw := pingServedOnceEstablished(ctx, addr)
	if cw != "" {
		return warn(catConnectivity, name, catConnErrRef, "ping-served control: "+cw)
	}
	if !served {
		return skip(catConnectivity, name, catConnErrRef,
			"peer does not serve §5.1 ping once established, so a pre-hello ping is an UNKNOWN operation to it → 501 unsupported_operation, not the 409 this row asserts; the 'implemented op, forbidden state' discrimination does not apply.")
	}
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	pingEnt, err := types.PingData{Timestamp: 1, Sequence: 1}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build ping params: "+err.Error())
	}
	pingParamsRaw, err := ecf.Encode(pingEnt)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "encode ping params: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: "connect-error-ping-prehello",
		URI:       connectURI,
		Operation: "ping",
		Params:    cbor.RawMessage(pingParamsRaw),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build ping execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 409, "connection_sequence_error", sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// probeAuthenticatePeerIDMismatchHello — §4.6 "MUST also verify
// authenticate.peer_id == hello.peer_id" → 401 identity_mismatch. A valid hello
// for kp, then a FULLY-VALID authenticate for `other` (peer_id, public_key and
// signature all internally consistent for other, correct nonce — steps 0–3 all
// pass on their own terms), but other's peer_id ≠ the hello's kp. Distinct from
// connect_authenticate_identity_mismatch (step 3, peer_id not derived from the
// presented key): a peer that binds the key to its own id but does NOT check the
// hello/authenticate equality PASSES that probe and completes THIS one at 200 —
// the cross-frame identity switch the "MUST also" clause exists to close.
func probeAuthenticatePeerIDMismatchHello(ctx context.Context, addr string) CheckResult {
	const name = "connect_authenticate_peer_id_mismatch_hello"
	const desc = "an authenticate whose (valid) peer_id differs from the hello's peer_id"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	other, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate second keypair: "+err.Error())
	}
	pc, peerNonce, w := helloLeg(ctx, addr, kp) // hello.peer_id = kp
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer pc.Close()
	// A fully-valid authenticate for `other`: its peer_id derives from its own
	// key and its signature verifies, so steps 0–3 pass — only the cross-frame
	// equality (other ≠ kp) fails.
	otherIdentity, err := other.IdentityEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "identity entity: "+err.Error())
	}
	authData := types.AuthenticateData{
		PeerID:    string(other.PeerID()),
		PublicKey: other.PublicKeyBytes(),
		KeyType:   crypto.KeyTypeStringEd25519,
		Nonce:     peerNonce,
	}
	env, err := buildAuthenticateEnvelope(authData, otherIdentity, other, false)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build authenticate: "+err.Error())
	}
	return scoreConnErr(name, desc, 401, "identity_mismatch", sendConnectAndRead(ctx, pc, env))
}

// probeExecuteBeforeEstablished — CE-1, RULED (arch ROUTING-2026-09-02-h;
// ENTITY-CORE-PROTOCOL 0.8.2.5 note under §4.7). A non-connect EXECUTE arriving
// before the handshake completes carries no verified signer, so §4.2's third
// pre-authorization rule + §5.2a's discriminator make it AUTH-class → 401
// authentication_failed. Ruled at 0.8.1 (F32 retired the blanket 403 this bullet
// once said); the 0.8.2.5 note restates it because §4.7 — the table an implementer
// reads for this surface — had no row and the rule lives in pre-authorization
// vocabulary. The note NAMES connection_required (go's old code) and handshake_failed
// (rust's) non-conformant. This probe measured the three-way divergence that surfaced
// the two-release-old gap; now that it is ruled it ASSERTS the pair.
//
// It is also check-set requirement C-14 (PROPOSAL-POST-0.8.3.24 X-3): the URI is
// RELATIVE, so a peer that applies validate_absolute_path before canonicalizing
// answers 400 invalid_path here. The pre-establishment address gate canonicalizes
// first (§1.4), and the relative own-namespace path is then the 401.
//
// The EXECUTE targets the responder's OWN namespace (peer-relative system/tree), so
// the only ground for refusal is the un-established connection — not a foreign
// peer_id (§1.4/§9.1, which is 400 invalid_request) and not a malformed request:
// the non-connect auth gate fires ahead of handler resolution. A conformant peer
// that has not yet landed the ruling FAILs here (rust still 400 handshake_failed, py
// still 403 capability_denied as of 2026-09-02) — that FAIL is the owed work
// (arch's relay -h §5/§6), not a probe artifact.
func probeExecuteBeforeEstablished(ctx context.Context, addr string) CheckResult {
	const name = "execute_before_established_refused"
	const desc = "a non-connect EXECUTE (system/tree:get) before the handshake completes"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	execEnt, err := types.ExecuteData{
		RequestID: "execute-before-established",
		URI:       "system/tree",
		Operation: "get",
		Params:    cbor.RawMessage(nil),
	}.ToEntity()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not build execute: "+err.Error())
	}
	return scoreConnErr(name, desc, 401, "authentication_failed", sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil)))
}

// coveredSignedExecute builds a SIGNED, COVERED non-connect EXECUTE for kp: it
// completes a full handshake on a separate connection, takes that connection's
// grant, and proves coverage with a control — the same request on the
// established connection must answer 200. The returned builder mints further
// envelopes (fresh request_ids) that carry the same signer and capability, so
// they can be replayed onto a connection that never completed the handshake.
//
// It exists because the unsigned probe above cannot see the defect C-9 names
// (ENTITY-CORE-PROTOCOL 0.8.3.24 §6.5, keystone I-1): a peer whose dispatch chain
// goes from the connect branch straight to verify_request refuses an UNSIGNED
// pre-handshake EXECUTE for having no signer, and SERVES a signed one. All five
// of keystone's generated peers passed the unsigned row while doing exactly that.
func coveredSignedExecute(ctx context.Context, addr string, kp crypto.Keypair) (build func(requestID string) (entity.Envelope, error), cleanup func(), warnMsg string) {
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return nil, nil, "could not create control client: " + err.Error()
	}
	if err := pc.Connect(ctx); err != nil {
		return nil, nil, "control connect failed: " + err.Error()
	}
	pc.PerformHandshake(ctx)
	if !pc.Connected() {
		pc.Close()
		return nil, nil, "control handshake did not complete"
	}
	params, resource, err := tree.CreateGetRequest("system/type/system/peer", "entity")
	if err != nil {
		pc.Close()
		return nil, nil, "build tree get: " + err.Error()
	}
	uri := fmt.Sprintf("entity://%s/system/tree", pc.RemotePeerID())
	build = func(requestID string) (entity.Envelope, error) {
		return pc.BuildAuthenticatedExecute(requestID, uri, "get", params, resource)
	}
	// Control: the request is covered on the established connection.
	ctrl, err := build("c9-control-established")
	if err != nil {
		pc.Close()
		return nil, nil, "build control execute: " + err.Error()
	}
	raw, err := pc.sendAndReadResponse(ctx, "c9-control-established", ctrl)
	if err != nil {
		pc.Close()
		return nil, nil, "control execute: " + err.Error()
	}
	var respEnv entity.Envelope
	if err := ecf.Decode(raw, &respEnv); err != nil {
		pc.Close()
		return nil, nil, "decode control response: " + err.Error()
	}
	resp, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		pc.Close()
		return nil, nil, "decode control execute_response: " + err.Error()
	}
	if resp.Status != 200 {
		pc.Close()
		return nil, nil, fmt.Sprintf("control: the request answered %d on an ESTABLISHED connection, so it is not a covered request and cannot discriminate the state gate", resp.Status)
	}
	return build, func() { pc.Close() }, ""
}

// probeSignedExecuteBeforeHello — C-9 arm 1 (0.8.3.24 §6.5 "Connection
// established?", §4.2 since 0.8.1). A signed, covered non-connect EXECUTE as the
// FIRST frame on a fresh connection, before any hello → 401 authentication_failed.
func probeSignedExecuteBeforeHello(ctx context.Context, addr string) CheckResult {
	const name = "execute_signed_covered_before_hello_refused"
	const desc = "a signed, covered non-connect EXECUTE before any hello"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	build, cleanup, w := coveredSignedExecute(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer cleanup()
	env, err := build("c9-signed-before-hello")
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build execute: "+err.Error())
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "could not create probe client: "+err.Error())
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return warn(catConnectivity, name, catConnErrRef, "probe connect failed: "+err.Error())
	}
	return scoreConnErr(name, desc, 401, "authentication_failed", sendConnectAndRead(ctx, pc, env))
}

// probeSignedExecuteAfterHelloOnly — C-9 arm 2. A valid hello, then the same
// signed, covered EXECUTE with no authenticate → 401 authentication_failed. The
// hello proves nothing about the caller's key; only authenticate does (§4.6).
func probeSignedExecuteAfterHelloOnly(ctx context.Context, addr string) CheckResult {
	const name = "execute_signed_covered_after_hello_without_authenticate_refused"
	const desc = "a signed, covered non-connect EXECUTE after hello, without authenticate"
	kp, err := crypto.Generate()
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "generate keypair: "+err.Error())
	}
	build, cleanup, w := coveredSignedExecute(ctx, addr, kp)
	if w != "" {
		return warn(catConnectivity, name, catConnErrRef, w)
	}
	defer cleanup()
	env, err := build("c9-signed-after-hello")
	if err != nil {
		return warn(catConnectivity, name, catConnErrRef, "build execute: "+err.Error())
	}
	pc, _, hw := helloLeg(ctx, addr, kp)
	if hw != "" {
		return warn(catConnectivity, name, catConnErrRef, hw)
	}
	defer pc.Close()
	return scoreConnErr(name, desc, 401, "authentication_failed", sendConnectAndRead(ctx, pc, env))
}

// probeInvalidPathBeforeEstablished — 0.8.3.24 P-5 (§4.7 address table, §6.5
// "Connection not established?" arm). A non-connect EXECUTE before the handshake
// whose handler path fails §5.4 validate_absolute_path → 400 invalid_path, ahead
// of the foreign-namespace row and the 401. Two shapes: the SHA-256-form spelling
// of a real Ed25519 key (a declared-form key_type in a non-canonical form, which
// passes a shape-only peer-id test and reads as "foreign"), and a first segment
// that is no peer-id at all (which four of keystone's five resolved to a 404). A
// control drives a CANONICAL foreign peer-id, which keeps the foreign row's 400
// invalid_request, so a peer answering invalid_path to everything does not pass.
func probeInvalidPathBeforeEstablished(ctx context.Context, addr string) []CheckResult {
	kp, err := crypto.Generate()
	if err != nil {
		return []CheckResult{warn(catConnectivity, "execute_invalid_path_before_established", catConnErrRef, "generate keypair: "+err.Error())}
	}
	other, err := crypto.Generate()
	if err != nil {
		return []CheckResult{warn(catConnectivity, "execute_invalid_path_before_established", catConnErrRef, "generate keypair: "+err.Error())}
	}
	sum := sha256.Sum256(other.PublicKey)
	sha256Form := crypto.Base58EncodeForTests(append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeSHA256}, sum[:]...))

	rows := []struct {
		name, desc, uri string
		status          uint
		code            string
	}{
		{"execute_noncanonical_peer_segment_before_established_invalid_path",
			"a pre-handshake EXECUTE rooted at the SHA-256-form spelling of an Ed25519 key",
			"entity://" + sha256Form + "/system/tree", 400, "invalid_path"},
		{"execute_non_peer_segment_before_established_invalid_path",
			"a pre-handshake EXECUTE whose absolute path's first segment is no peer-id",
			"/not-a-peer-id/system/tree", 400, "invalid_path"},
		{"execute_canonical_foreign_before_established_invalid_request",
			"control: a pre-handshake EXECUTE rooted at a CANONICAL foreign peer-id (the foreign row)",
			"entity://" + string(other.PeerID()) + "/system/tree", 400, "invalid_request"},
	}
	out := make([]CheckResult, 0, len(rows))
	for _, r := range rows {
		pc, err := NewPeerClientWithKeypair(addr, kp)
		if err != nil {
			out = append(out, warn(catConnectivity, r.name, catConnErrRef, "could not create probe client: "+err.Error()))
			continue
		}
		if err := pc.Connect(ctx); err != nil {
			pc.Close()
			out = append(out, warn(catConnectivity, r.name, catConnErrRef, "probe connect failed: "+err.Error()))
			continue
		}
		execEnt, err := types.ExecuteData{RequestID: "p5-" + r.name, URI: r.uri, Operation: "get"}.ToEntity()
		if err != nil {
			pc.Close()
			out = append(out, warn(catConnectivity, r.name, catConnErrRef, "build execute: "+err.Error()))
			continue
		}
		out = append(out, scoreConnErr(r.name, r.desc, r.status, r.code, sendConnectAndRead(ctx, pc, entity.NewEnvelope(execEnt, nil))))
		pc.Close()
	}
	return out
}

// runConnectErrorChecks drives the §4.7 rows this suite gates on the wire.
func runConnectErrorChecks(ctx context.Context, addr string) []CheckResult {
	out := []CheckResult{
		probeAuthenticateBadSignature(ctx, addr),
		probeAuthenticateIdentityMismatch(ctx, addr),
		probeSecondHelloAfterEstablished(ctx, addr),
		probeIncompatibleProtocol(ctx, addr),
		probeUnknownConnectOperation(ctx, addr),
		probeUnknownConnectOperationEstablished(ctx, addr),
		probeAbsentProtocols(ctx, addr),
		probeHelloWrongLengthPeerID(ctx, addr),
		probeHelloUndecodablePeerID(ctx, addr),
		probeHelloNonMinimalVarintPeerID(ctx, addr),
		probeSecondHelloMidHandshake(ctx, addr),
		probePingBeforeHello(ctx, addr),
		probeAuthenticatePeerIDMismatchHello(ctx, addr),
		probeExecuteBeforeEstablished(ctx, addr),
		probeSignedExecuteBeforeHello(ctx, addr),
		probeSignedExecuteAfterHelloOnly(ctx, addr),
	}
	return append(out, probeInvalidPathBeforeEstablished(ctx, addr)...)
}
