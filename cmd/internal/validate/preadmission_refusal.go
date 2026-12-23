package validate

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

const catPreadmissionRefusal = "preadmission_refusal"

// runPreadmissionRefusal drives CORE-PREADMISSION-REFUSAL-1 (ENTITY-CORE-PROTOCOL
// §4.11, 0.8.2.25; arch ROUTING-2026-09-14-e §5). §4.11 names a class of frame
// refused BEFORE it is admitted as a request. For every arm the peer MUST put a
// coded frame on the wire (a bare CLOSE and a silent DROP are two distinct
// non-conformances, scored by the same arm), and the code is the CAUSE's, not the
// class's:
//
//	(a1) whole-but-undecodable CBOR     -> 400 invalid_request   [survives: §4.9(c)]
//	(b)  root is a third entity type    -> 400 invalid_request   [survives]
//	(c)  oversize (length prefix > max) -> 413 payload_too_large [close is the peer's choice]
//	(d)  mis-keyed included entry       -> 400 hash_mismatch     [§1.8, F79]
//	(f)  (a1) on a MULTIPLEXED connection carrying an admitted in-flight request
//	     -> that request STILL gets its response (§4.9(c) — a framing refusal MUST
//	        NOT destroy unrelated admitted work). arch §5: "the one arm nothing else
//	        implies and it has never been driven anywhere."
//
// SA-PY-62 (py + rust converged, routed): §4.11 arm (a) bundles two frames with
// OPPOSITE dispositions — (a1) whole-but-undecodable, where a complete frame was
// consumed so the stream is synchronized and the peer CAN survive; and (a2) a
// genuinely truncated frame, where the sender declared a length and sent fewer
// bytes, leaving no next boundary so the close is FORCED. This oracle drives only
// (a1) — the satisfiable half — and asserts survival. It MUST NOT be "fixed" to
// send a truncated frame at the survival arms, or it scores a conformant peer red
// (go's own serve() forces the close on truncated). (a2) — truncated -> best-
// effort 400 then forced close — is OWED: PeerClient is envelope-level and cannot
// half-close a partial frame (the tapping-proxy / SHUT_WR limitation rust and py
// hit too). Pinned in-tree at core/peer.TestClassifyRecvError until arch splits
// the arm (SA-PY-62 ask) and the harness gains a raw half-close.
//
// Arm (e) (connect-auth -> coded 401) is covered by the `connectivity` category
// (it needs pre-handshake control this category does not set up) and is not
// duplicated here.
//
// Each arm runs on its OWN freshly-handshaked dedicated connection: (c) and (d)
// close the connection after the coded frame, (a)/(b)/(f) keep it, and isolating
// each removes any ordering coupling. Requires single-peer mode (newClient
// present); SKIP otherwise (a bad frame's refusal must not leak into the shared
// suite connection).
func runPreadmissionRefusal(ctx context.Context, newClient func() (*PeerClient, error)) []CheckResult {
	r := NewCheckRunner(catPreadmissionRefusal)

	r.Declare("preadmission_undecodable_cbor_invalid_request",
		"ENTITY-CORE-PROTOCOL §4.11 (0.8.2.25) arm (a1): a WHOLE frame whose payload will not decode into an Envelope (un-parseable / non-canonical CBOR — NOT a truncated frame; see SA-PY-62) MUST be refused 400 invalid_request with a coded frame, and the connection MUST survive (the frame was consumed whole so the stream is synchronized on the next boundary; §4.9(c) forbids destroying admitted in-flight work over one bad frame). A bare close / silent drop is the pre-0.8.2.25 non-conformance. Survival is asserted by a SECOND bad frame getting the same coded answer. The truncated half (a2) has the opposite disposition — a forced close — and is NOT driven here (PeerClient cannot half-close a partial frame).")
	r.Declare("preadmission_wrong_root_type_invalid_request",
		"ENTITY-CORE-PROTOCOL §3.3 / §4.11 (0.8.2.25) arm (b): a well-formed frame whose ROOT entity is neither EXECUTE nor EXECUTE_RESPONSE MUST be refused 400 invalid_request with a coded frame (the pre-0.8.2.25 corpus mandated a bare close here).")
	r.Declare("preadmission_oversize_payload_too_large",
		"ENTITY-CORE-PROTOCOL §4.10(a) / §4.11 (0.8.2.25) arm (c): a frame whose length prefix exceeds the configured maximum MUST be refused 413 payload_too_large with a coded frame BEFORE any close (0.8.2.25 removed the MAY-close-silently latitude — the over-size is detected at the length prefix with the connection intact). Detected at the prefix, so no request_id to correlate; a best-effort coded frame, then the peer MAY close.")
	r.Declare("preadmission_miskeyed_included_refused",
		"ENTITY-CORE-PROTOCOL §1.8 / §4.11 (0.8.2.25) arm (d): an otherwise-valid authenticated EXECUTE carrying a RESOLVED included entry (a granter identity / cap sig the authority decision looks up by hash) whose key no longer binds to its content hash — the §1.8 forgery vector at the framing boundary — MUST be REFUSED with a coded frame (a non-200; a bare close / silent drop is the pre-N4 non-conformance), a clean authenticated get returning 200 as the positive control so the refusal is attributable to the key binding. The mis-key targets a RESOLVED entry on purpose: §1.8 item 1 names two conformant mechanisms — (a) bind the key (map-wide at the receive boundary: go/rust, F79 ValidateAll) or (b) discard the key and address only by validated content_hash (py, whose `included` is a LIST). An UNREFERENCED mis-keyed entry is undetectable under (b) by construction, so §5.2a already rules a uniform verdict MUST NOT be required — testing it would score a conformant (b) peer non-conformant. A resolved-entry forgery is the AGREED property both mechanisms MUST refuse. The refusal CODE is a cross-impl-divergent slot (routed, ROUTING-2026-09-15-a) — recorded, NOT discriminated on. The exact go code (400 hash_mismatch, F79) is pinned in-tree at core/peer.TestServe_N4_DecodeBoundaryRefusalEmitsCodedFrameBeforeClose.")
	r.Declare("preadmission_multiplex_inflight_survives",
		"ENTITY-CORE-PROTOCOL §4.9(c) / §4.11 (0.8.2.25) arm (f) — arch §5, 'the one arm nothing else implies and it has never been driven anywhere': a framing refusal (arm a) injected on a MULTIPLEXED connection that is carrying an admitted in-flight request MUST NOT destroy that request — it still gets its response. A bare close on the bad frame destroys unrelated admitted work; this arm is what makes the difference between close and coded-frame-continue observable. The bad frame's empty-request_id coded response is dropped (a sacrificial waiter keeps bgWaiters>=2) so the in-flight request keeps its own id-matched routing; the survival of the in-flight 200 is the witness.")

	r.Declare("preadmission_stray_break_invalid_request_correlated",
		"PROPOSAL-POST-0.8.3.24 X-9 (C-18) / ENTITY-CBOR-ENCODING §9.2 + RFC 8949 §3 / ENTITY-CORE-PROTOCOL §4.11 — a frame whose `included` value is a break (0xff) outside any indefinite-length item is NOT well-formed: 400 invalid_request (not non_canonical_ecf), and since the frame's complete EXECUTE root precedes the malformation the request_id is available; since 0.8.3.27 the refusal MAY carry it (§4.11: 'a request_id the peer read MAY ride in it as information, and no caller matches on it alone'), and an id that rides is the one the peer read (arch -27-j K-27a-5).")
	r.Declare("preadmission_ai31_major0_invalid_request_correlated",
		"PROPOSAL-POST-0.8.3.24 X-9 (C-18) / ENTITY-CBOR-ENCODING §9.2 + RFC 8949 §3 / ENTITY-CORE-PROTOCOL §4.11 — additional-information 31 on major type 0 (0x1f) as the `included` value is NOT well-formed: 400 invalid_request; it MAY carry the request_id of the complete EXECUTE root that precedes it, and an id that rides is that one (§4.11 since 0.8.3.27; arch -27-j K-27a-5).")

	names := []string{
		"preadmission_stray_break_invalid_request_correlated",
		"preadmission_ai31_major0_invalid_request_correlated",
		"preadmission_undecodable_cbor_invalid_request",
		"preadmission_wrong_root_type_invalid_request",
		"preadmission_oversize_payload_too_large",
		"preadmission_miskeyed_included_refused",
		"preadmission_multiplex_inflight_survives",
	}

	if newClient == nil {
		skip := "preadmission_refusal needs a dedicated connection (single-peer mode / newClient): a refused bad frame must not leak into the shared suite connection"
		for _, name := range names {
			r.Run(name, func() CheckOutcome { return SkipCheck(skip) })
		}
		return r.Results()
	}

	// fresh returns a connected + handshaked dedicated client (and its closer), or
	// a non-empty error string. Each arm gets its own so the closing arms (c, d)
	// never affect the others.
	fresh := func() (*PeerClient, func(), string) { return preadmissionDedicated(ctx, newClient) }

	treeURIOf := preadmissionTreeURI
	frame := preadmissionFrame
	undecodableCBOR := preadmissionUndecodable

	// (a1) whole-but-undecodable CBOR -> 400 invalid_request, connection survives.
	r.Run("preadmission_undecodable_cbor_invalid_request", func() CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		raw, err := c.SendRawBytesSingleAwait(ctx, undecodableCBOR())
		if err != nil {
			return FailCheck("undecodable-CBOR frame got no coded response (a bare close / silent drop is the pre-0.8.2.25 non-conformance): " + err.Error())
		}
		st, code := decodeRawStatusCode(raw)
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("undecodable CBOR: got status=%d code=%q; want 400 invalid_request", st, code))
		}
		// Survival: a second bad frame is answered the same way (the framing arm
		// continues rather than closing). This is arm (a1) — the whole-frame half;
		// a truncated frame (a2) would force a close and is not driven (SA-PY-62).
		raw2, err2 := c.SendRawBytesSingleAwait(ctx, undecodableCBOR())
		if err2 != nil {
			return FailCheck("first bad frame answered 400 invalid_request but the connection did NOT survive a second (a close, not the §4.9(c) continue): " + err2.Error())
		}
		st2, code2 := decodeRawStatusCode(raw2)
		if st2 == 400 && code2 == "invalid_request" {
			return PassCheck("whole-but-undecodable CBOR -> 400 invalid_request coded frame, and the connection survives a second bad frame (§4.11 arm a1 + §4.9(c) continue, not a bare close)")
		}
		return FailCheck(fmt.Sprintf("second bad frame not 400 invalid_request: status=%d code=%q", st2, code2))
	})

	// (b) wrong root type -> 400 invalid_request. A valid third-typed envelope.
	r.Run("preadmission_wrong_root_type_invalid_request", func() CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		payload, err := ecf.Encode(map[string]string{"k": "v"})
		if err != nil {
			return FailCheck("encode payload: " + err.Error())
		}
		third, err := entity.NewEntity("system/validate/preadmission", cbor.RawMessage(payload))
		if err != nil {
			return FailCheck("build third-type root: " + err.Error())
		}
		encoded, err := ecf.Encode(entity.NewEnvelope(third, nil))
		if err != nil {
			return FailCheck("encode third-type envelope: " + err.Error())
		}
		raw, err := c.SendRawBytesSingleAwait(ctx, frame(encoded))
		if err != nil {
			return FailCheck("wrong-root-type frame got no coded response (a bare close is the pre-0.8.2.25 non-conformance): " + err.Error())
		}
		st, code := decodeRawStatusCode(raw)
		if st == 400 && code == "invalid_request" {
			return PassCheck("wrong root type -> 400 invalid_request coded frame (§3.3 / §4.11)")
		}
		return FailCheck(fmt.Sprintf("wrong root type: got status=%d code=%q; want 400 invalid_request", st, code))
	})

	// (c) oversize -> 413. A bare 4-byte length prefix over the max: the peer
	// rejects at the prefix with the connection intact and nothing spent. CLOSES.
	r.Run("preadmission_oversize_payload_too_large", func() CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		prefix := make([]byte, 4)
		binary.BigEndian.PutUint32(prefix, uint32(wire.MaxFrameSize)+1)
		raw, err := c.SendRawBytesSingleAwait(ctx, prefix)
		if err != nil {
			return FailCheck("oversize frame got no coded response (a silent close is the non-conformance 0.8.2.25 removed): " + err.Error())
		}
		st, code := decodeRawStatusCode(raw)
		if st == 413 && code == "payload_too_large" {
			return PassCheck("oversize length prefix -> 413 payload_too_large coded frame before close (§4.10(a) / §4.11)")
		}
		return FailCheck(fmt.Sprintf("oversize: got status=%d code=%q; want 413 payload_too_large", st, code))
	})

	// (d) mis-keyed included -> refused with a coded frame. Valid EXECUTE root (so
	// the request_id correlates), one included entry filed under the wrong key. The
	// refusal CODE is cross-impl-divergent (go/rust 400 hash_mismatch; py 401
	// authentication_failed) and is RECORDED, not asserted — a wire check must not
	// discriminate on an unruled slot (the standing "deceptive-green wearing a
	// conformance badge" rule; the go↔py drive on 2026-09-15 is what exposed it).
	r.Run("preadmission_miskeyed_included_refused", func() CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		params, resource, perr := buildSimpleGetParams()
		if perr != nil {
			return FailCheck("build get params: " + perr.Error())
		}
		// Positive control: the SAME authenticated tree:get with NO mis-keyed entry
		// MUST succeed (200). Without it, the forgery arm's refusal is unattributable
		// — a peer that refuses the mis-keyed frame for an UNRELATED reason (an
		// unauthenticated root -> 401 auth) reads identically to one enforcing the
		// §1.8 key binding (K1 carry-the-teeth; the go↔py drive on 2026-09-15 showed
		// an unauthenticated-root construction scored py's auth arm, not its binding).
		ctrlEnv, _, cErr := c.SendExecute(ctx, treeURIOf(c), "get", params, resource)
		if cErr != nil {
			return SkipCheck("positive control (clean authenticated tree:get) errored, so a mis-keyed refusal is unattributable: " + cErr.Error())
		}
		if cst, _, _, cde := extractStatusAndCode(ctrlEnv); cde != nil || cst != 200 {
			return SkipCheck(fmt.Sprintf("positive control (clean authenticated tree:get) did not return 200 (status=%d) — a mis-keyed refusal would be unattributable to the key binding", cst))
		}
		// The forgery: the identical authenticated EXECUTE, plus ONE extra included
		// entry filed under the wrong key. The root's own author/cap binding stays
		// valid, so the ONLY defect is the mis-key — every conformant peer must refuse
		// on the §1.8 key binding, not on authentication.
		reqID := c.NextRequestID()
		env, err := c.BuildAuthenticatedExecute(reqID, treeURIOf(c), "get", params, resource)
		if err != nil {
			return FailCheck("build authenticated execute: " + err.Error())
		}
		otherRaw, err := ecf.Encode("x")
		if err != nil {
			return FailCheck("encode other: " + err.Error())
		}
		other, err := entity.NewEntity("test/x", cbor.RawMessage(otherRaw))
		if err != nil {
			return FailCheck("build other: " + err.Error())
		}
		// History until 0.8.3.27, which withdrew mechanism (b) (SA-PY-95) — the
		// unreferenced row now exists. The mis-key targets a RESOLVED included entry (a granter identity / cap sig
		// the server looks up by hash during chain verification), NOT an unreferenced
		// one. This is deliberate: §1.8 item 1 names TWO conformant mechanisms —
		// (a) bind the key (reject a mis-keyed entry map-wide at the receive boundary:
		// go/rust, F79 ValidateAll) and (b) discard the key (drop wire keys, address
		// only by validated content_hash: py, whose `included` is a LIST with no key
		// to mis-key). An UNREFERENCED mis-keyed entry is undetectable under (b) BY
		// CONSTRUCTION (there is no key), so §5.2a already rules a uniform verdict MUST
		// NOT be required across the three resolution-integrity rows — testing the
		// unreferenced case would score a conformant (b) peer non-conformant (AP-2).
		// A mis-key on a RESOLVED entry is the AGREED forgery both mechanisms MUST
		// refuse (the wrong entity resolves for the authority decision).
		// (formalization ROUTING-2026-09-16-a corrected go's earlier "enforcement-point"
		// framing to this mechanism framing; only a one-sentence §1.8 note for the
		// unreferenced case remains owed by arch.)
		//
		// The target is chosen by ROLE — the capability token the root presents —
		// never by position in the map. Resolvedness is a property of the RECEIVING
		// peer's verification graph, and env.Included is the PROBER's superset (it
		// also carries every authenticate-response entity). This check used to pick
		// min(hash bytes) over the whole map, which under fresh keypairs landed on an
		// entry a mechanism-(b) peer never resolves about 2 runs in 5 — an
		// unreferenced mis-key, which this arm exists not to test. py measured it
		// as 2 FAIL / 3 PASS on an unchanged peer (ROUTING-2026-10-05-a-entity-core-go-
		// py-built-all-of-0-8-3-24-gate-green-and-your-miskeyed-check-is-a-coin §2).
		// The presented capability is resolved by every mechanism: no peer can
		// authorize the request without it.
		target := c.capEntity.ContentHash
		if _, ok := env.Included[target]; !ok {
			return FailCheck("harness: the presented capability token is not in the envelope's included map — the resolved-entry forgery cannot be built (BuildAuthenticatedExecute changed shape?)")
		}
		env.Included[target] = other // key stays `target`, value now hashes elsewhere
		respEnv, _, err := c.SendRawEnvelope(env)
		if err != nil {
			// §4.11 / N4: the refusal is a coded frame. A bare close refuses the
			// forgery but is the separate non-conformance the arm names.
			return FailCheck("mis-keyed included: no coded refusal (a bare close or silent drop; §4.11, N4): " + err.Error())
		}
		st, code, _, derr := extractStatusAndCode(respEnv)
		if derr != nil {
			return FailCheck("extract response: " + derr.Error())
		}
		// 0.8.3.27 (SA-PY-95) withdrew §1.8's mechanism (b): every key is bound
		// at the receive boundary, so the code is no longer mechanism-divergent.
		if st != 400 || code != "hash_mismatch" {
			return FailCheck(fmt.Sprintf("mis-keyed included on a RESOLVED entry answered %d/%q, want 400 hash_mismatch (§1.8, §5.2a, 0.8.3.27)", st, code))
		}
		return PassCheck("mis-keyed included (on a RESOLVED entry) refused 400 hash_mismatch with a coded frame, the clean control having returned 200 (§1.8, §4.11 arm (4a)); the unreferenced case is session_fold_unreferenced_miskeyed_entry_400")
	})

	// (f) multiplex: a framing refusal MUST NOT destroy an admitted in-flight
	// request on the same connection (§4.9(c)). arch §5 — never driven before.
	r.Run("preadmission_multiplex_inflight_survives", func() CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		params, resource, perr := buildSimpleGetParams()
		if perr != nil {
			return FailCheck("build get params: " + perr.Error())
		}
		reqID := c.NextRequestID()
		env, err := c.BuildAuthenticatedExecute(reqID, treeURIOf(c), "get", params, resource)
		if err != nil {
			return FailCheck("build in-flight execute: " + err.Error())
		}
		// A sacrificial waiter so the bad frame's empty-request_id 400 is DROPPED
		// (bgWaiters>=2) rather than misrouted to the in-flight request's waiter by
		// the single-in-flight fallback.
		sink := c.ReservePreadmissionSink()
		defer sink()
		await, cleanup, aerr := c.SendEnvelopeAwaitable(ctx, reqID, env)
		if aerr != nil {
			return FailCheck("send in-flight execute: " + aerr.Error())
		}
		defer cleanup()
		// Inject a framing refusal while the request is admitted and in flight.
		if werr := c.writeRawBytes(ctx, undecodableCBOR()); werr != nil {
			return FailCheck("inject bad frame: " + werr.Error())
		}
		raw, rerr := await()
		if rerr != nil {
			return FailCheck("the admitted in-flight request did NOT survive the framing refusal — a bare close destroyed unrelated admitted work (§4.9(c) violated): " + rerr.Error())
		}
		var respEnv entity.Envelope
		if err := ecf.Decode(raw, &respEnv); err != nil {
			return FailCheck("decode in-flight response: " + err.Error())
		}
		st, code, _, derr := extractStatusAndCode(respEnv)
		if derr != nil {
			return FailCheck("extract in-flight response: " + derr.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("in-flight request survived the bad frame but did not return 200: status=%d code=%q", st, code))
		}
		// The DISCRIMINATOR. A bare close still drains already-dispatched work via
		// serve()'s deferred wg.Wait, so the in-flight 200 above passes even under a
		// bare close — it does NOT tell continue from drain-then-close. What only a
		// §4.11 CONTINUE gives is a connection that keeps serving NEW requests after
		// the bad frame: send a fresh tree:get on the SAME connection and require
		// 200. A bare-close peer has closed by now → this send fails.
		aEnv, _, nerr := c.SendExecute(ctx, treeURIOf(c), "get", params, resource)
		if nerr != nil {
			return FailCheck("a NEW request after the framing refusal failed — the connection did not keep serving (a bare close, not the §4.11 continue): " + nerr.Error())
		}
		nst, ncode, _, nde := extractStatusAndCode(aEnv)
		if nde == nil && nst == 200 {
			return PassCheck("multiplex: the admitted in-flight tree:get survived the framing refusal (200) AND a NEW request on the same connection after it also returned 200 — the connection kept serving, distinguishing §4.11 continue from drain-then-close (§4.9(c); arch §5 arm (f))")
		}
		return FailCheck(fmt.Sprintf("new request after the bad frame did not return 200: status=%d code=%q", nst, ncode))
	})

	// C-18 (X-9). The frame is the envelope map {root, included} written by hand:
	// a complete, well-formed EXECUTE root first, then `included` whose value is
	// the malformation. Only the malformation is wrong, and the request_id is in
	// bytes the receiver has already read whole, so it may ride (§4.11). The
	// code is §9.2's well-formedness line; non_canonical_ecf is the misclassified
	// answer (go's own pre-63aff76 order), and any other refusal is wrong too.
	notWellFormed := func(label string, bad []byte) CheckOutcome {
		c, done, se := fresh()
		if se != "" {
			return FailCheck(se)
		}
		defer done()
		reqID := "c18-" + c.NextRequestID()
		root, err := types.ExecuteData{RequestID: reqID, URI: treeURIOf(c), Operation: "get"}.ToEntity()
		if err != nil {
			return FailCheck("build root: " + err.Error())
		}
		rootBytes, err := ecf.Encode(root)
		if err != nil {
			return FailCheck("encode root: " + err.Error())
		}
		payload := []byte{0xa2, 0x64, 'r', 'o', 'o', 't'}
		payload = append(payload, rootBytes...)
		payload = append(payload, 0x68, 'i', 'n', 'c', 'l', 'u', 'd', 'e', 'd')
		payload = append(payload, bad...)
		if ecf.Wellformed(payload) == nil {
			return FailCheck(fmt.Sprintf("fixture: the %s frame must not be well-formed", label))
		}
		raw, err := c.SendRawBytesAwaitID(ctx, reqID, frame(payload))
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: no coded response (a bare close / silent drop is a §4.11 non-conformance): %v", label, err))
		}
		var env entity.Envelope
		if derr := ecf.Decode(raw, &env); derr != nil {
			return FailCheck(fmt.Sprintf("%s: the response does not decode as an envelope: %v", label, derr))
		}
		st, code, data, xerr := extractStatusAndCode(env)
		if xerr != nil {
			return FailCheck(fmt.Sprintf("%s: the response is not an EXECUTE_RESPONSE: %v", label, xerr))
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("%s: got %d %q; want 400 invalid_request — RFC 8949 §3 makes it not well-formed, and §9.2 sends not-well-formed to invalid_request (non_canonical_ecf is for well-formed bytes that are not ECF)", label, st, code))
		}
		// §4.11 since 0.8.3.27: "a request_id the peer read MAY ride in it as
		// information, and no caller matches on it alone". So an id is not
		// required; one that rides must be the id the peer read (arch -27-j
		// K-27a-5). The row ids keep their names so they stay comparable
		// across seats.
		switch data.RequestID {
		case reqID:
			return PassCheck(fmt.Sprintf("%s: 400 invalid_request, carrying the request_id it read (%q; §4.11's MAY)", label, reqID))
		case "":
			return PassCheck(fmt.Sprintf("%s: 400 invalid_request, carrying no request_id (§4.11 makes the id a MAY)", label))
		}
		return FailCheck(fmt.Sprintf("%s: refused 400 invalid_request carrying request_id %q, which is not the id of the frame it refuses (%q); §4.11 lets a refusal carry the id the peer read, never another", label, data.RequestID, reqID))
	}
	r.Run("preadmission_stray_break_invalid_request_correlated", func() CheckOutcome {
		return notWellFormed("stray break (0xff)", []byte{0xff})
	})
	r.Run("preadmission_ai31_major0_invalid_request_correlated", func() CheckOutcome {
		return notWellFormed("ai 31 on major type 0 (0x1f)", []byte{0x1f})
	})

	return r.Results()
}

// decodeRawStatusCode decodes a raw response frame into an EXECUTE_RESPONSE and
// returns (status, code). Returns (0, "") on any decode miss — the caller treats
// that as a failed refusal.
func decodeRawStatusCode(raw []byte) (uint, string) {
	var env entity.Envelope
	if err := ecf.Decode(raw, &env); err != nil {
		return 0, ""
	}
	st, code, _, _ := extractStatusAndCode(env)
	return st, code
}

// preadmissionDedicated returns a connected and handshaked dedicated client
// and its closer, or a non-empty error string. A refused frame may close the
// connection it arrives on, so every pre-admission arm runs on its own.
func preadmissionDedicated(ctx context.Context, newClient func() (*PeerClient, error)) (*PeerClient, func(), string) {
	c, err := newClient()
	if err != nil {
		return nil, func() {}, "new dedicated client: " + err.Error()
	}
	if cErr := c.Connect(ctx); cErr != nil {
		c.Close()
		return nil, func() {}, "connect dedicated client: " + cErr.Error()
	}
	if _, ok := runConnectivity(ctx, c); !ok {
		c.Close()
		return nil, func() {}, "handshake on dedicated client failed"
	}
	return c, func() { c.Close() }, ""
}

func preadmissionTreeURI(c *PeerClient) string {
	return fmt.Sprintf("entity://%s/system/tree", c.RemotePeerID())
}

// preadmissionFrame wraps a payload in the 4-byte big-endian length prefix,
// producing a complete on-wire frame the peer reads whole.
func preadmissionFrame(payload []byte) []byte {
	b := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(b[:4], uint32(len(payload)))
	copy(b[4:], payload)
	return b
}

// preadmissionUndecodable is {0xA1, 0x00}, framed: CBOR opens a 1-pair map
// (0xA1) with a first key (0x00) and no value. A complete frame, undecodable
// as an Envelope.
func preadmissionUndecodable() []byte { return preadmissionFrame([]byte{0xA1, 0x00}) }
