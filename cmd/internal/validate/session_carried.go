package validate

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// The carried-request rows drive carried-request proposal DRAFT 2 §3 (§9's
// list) on whichever binding the run dials. A carried request is one whose
// author is not the session's peer, or any authored request on a binding that
// is not secure. It runs under its own capability, and must carry an expiry
// its author signed. They replace S-12's session_not_session_author_401.
//
// Two raw sessions play the parts: the author A, which holds its own grant
// from the target (renew), and the carrier B, on whose session A's request
// travels. Every request here is encoded without the validator's
// ExecuteDefaults, which stamp expires_at over plain, so an absent expires_at
// is absent on the wire.

const carriedRef = "carried-request proposal DRAFT 2 (2026-10-15)"

// carriedRef3 cites the rows DRAFT 3 added (entity-core-protocol 22bdf3b).
const carriedRef3 = "carried-request proposal DRAFT 3 (2026-10-15)"

// carriedRef4 cites the rows DRAFT 4 changed (entity-core-protocol 3793616).
const carriedRef4 = "carried-request proposal DRAFT 4 (2026-10-15)"

func declareSessionCarried(r *CheckRunner) {
	r.Declare("session_carried_request_executes", carriedRef+" §3, §9: a request authored by a third party, sent on a session, with a valid signature, audience, its own capability and expires_at → it executes")
	r.Declare("session_carried_request_replay_executes_again", carriedRef+" §3 *Not provided*, §9: the same carried request presented again within its expiry, without once, executes again — the core does not claim to stop it")
	r.Declare("session_carried_request_without_expires_at_400", carriedRef+" §3 (§4.2a replaced), §9: a carried request with no expires_at → 400 invalid_request")
	r.Declare("session_carried_request_expired_403", carriedRef+" §3, §9: a carried request at or past expires_at + S → 403 request_expired")
	r.Declare("session_carried_request_never_lent_the_carriers_authority", carriedRef+" §3 (M-2), §9: a carried request presenting the carrier's grant rather than one issued to its author is refused — the carrier's authority is never lent")
	r.Declare("session_own_request_without_expires_at", carriedRef+" §3, §9: a request on its author's own session with no expires_at executes over a secure binding, and is 400 invalid_request over one that is not (plain)")
	r.Declare("session_own_request_expired_403", carriedRef+" §3: a request on its author's own session past expires_at + S → 403 request_expired, on every binding")
	r.Declare("session_response_signed_names_its_request", carriedRef+" §3a, §9: every response is signed by its responder, verifying under the identity key of the peer the request was sent to, and carries request = the content hash of the EXECUTE it answers — on every binding")
	r.Declare("session_refusal_signed_names_its_request", carriedRef+" §3a, §9: a refusal is a response, signed and naming its request like any other (here 403 request_expired)")
	r.Declare("session_carried_response_signed_names_its_request", carriedRef+" §3a: the response to a carried request is signed by the session's peer, its audience, and names the carried request, so its author can verify it after the carrier forwards it")
	r.Declare("session_once_without_expires_at_400", carriedRef+" §6 item 1, §9: once with no expires_at → 400 invalid_request")
	r.Declare("session_once_at_most_once", carriedRef+" §6 items 2–3, §9: at a peer whose hello declares once_max_ms the first once request executes and the same (author, request_id) again — on the same session and on another — is 409 duplicate_request_id; at a peer that does not declare it, once is refused 501 once_unsupported and never executed")
	r.Declare("session_once_past_longest_lifetime_400", carriedRef+" §6 item 4: a once request whose expires_at is further ahead than the declared once_max_ms → 400 invalid_request (a peer that does not offer once answers 501 at the once step instead, since nothing earlier refuses this request)")
	r.Declare("session_order_expired_bad_signature_401", carriedRef3+" §3 order, §9 (F110): an expired request whose signature does not verify → 401 — a request both forged and expired is a forgery first")
	r.Declare("session_order_expired_outside_capability_403_request_expired", carriedRef3+" §3 order, §9 (F110): an expired, validly signed request outside its capability → 403 request_expired — the deadline comes after the signature and before the chain")
	r.Declare("session_order_once_outside_capability_403_not_501", carriedRef3+" §3 order, §9 (F110): a once request outside its capability → 401/403 from the capability, never 501 once_unsupported (nor 409/503) — the once step is last, after check_permission")
	r.Declare("session_root_not_an_execute_named_by_its_hash", carriedRef4+" §3a, §9 (F117): an EXECUTE root that is an entity but does not type as an EXECUTE (an integer operation) → a 400 signed by the responder, carrying its request_id and naming the root by the hash recomputed over the bytes received")
	r.Declare("session_unhashable_root_refused_with_request_id", carriedRef4+" §3a, §9 (F117): a root whose hash cannot be computed (no type) but whose request_id is readable → a 400 signed by the responder, carrying that request_id and no request")
	r.Declare("session_authenticate_response_signed_names_its_request", carriedRef+" §3a: the authenticate response is a response too — signed by the responder whose session proof the initiator just verified, naming the authenticate")
}

// expectSigned sends env on rs and holds the answer to §3a: signed by the
// responder whose hello identified it, naming env. wantSt 0 accepts any status.
func expectSigned(rs *rawSession, responder entity.Entity, env entity.Envelope, wantSt uint) CheckOutcome {
	if err := rs.sendFrame(env); err != nil {
		return FailCheck(err.Error())
	}
	_ = rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := rs.readEnvelope()
	if err != nil {
		return FailCheck("no answer: " + err.Error())
	}
	st, code, _, err := extractStatusAndCode(resp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if wantSt != 0 && st != wantSt {
		return FailCheck(fmt.Sprintf("answered %d/%q, want %d — the row needs that answer to hold it to §3a", st, code, wantSt))
	}
	if err := protocol.VerifyResponse(resp, responder, env.Root.ContentHash, true); err != nil {
		return FailCheck(fmt.Sprintf("the %d/%q response: %v", st, code, err))
	}
	return PassCheck(fmt.Sprintf("%d %s: signed by the responder, naming its request", st, code))
}

// carriedParty is one end the rows drive: its key, identity and the grant the
// target issued it, with the entities that grant's chain needs.
type carriedParty struct {
	rs       *rawSession
	kp       crypto.Keypair
	id       entity.Entity
	token    entity.Entity
	included map[hash.Hash]entity.Entity
	peer     crypto.PeerID
	hello    protocol.SessionHello
}

func newCarriedParty(addr string) (*carriedParty, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	return newCarriedPartyAs(addr, kp)
}

// newCarriedPartyAs is newCarriedParty authenticating as kp.
func newCarriedPartyAs(addr string, kp crypto.Keypair) (*carriedParty, error) {
	rs, err := dialRawSession(addr)
	if err != nil {
		return nil, err
	}
	sh, err := rs.helloAndProof()
	if err != nil {
		rs.close()
		return nil, err
	}
	if st, code, err := rs.authenticate(kp, sh.PeerID, nil); err != nil || st != 200 {
		rs.close()
		return nil, fmt.Errorf("authenticate answered %d/%q, %v", st, code, err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		rs.close()
		return nil, err
	}
	env, err := renewEnvelope(sh.PeerID)
	if err == nil {
		err = rs.sendFrame(env)
	}
	if err != nil {
		rs.close()
		return nil, err
	}
	_ = rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := rs.readEnvelope()
	if err != nil {
		rs.close()
		return nil, fmt.Errorf("renew: %w", err)
	}
	st, code, rd, err := extractStatusAndCode(resp)
	var ge entity.Entity
	var g types.CapabilityGrantData
	if err != nil || st != 200 || ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil {
		rs.close()
		return nil, fmt.Errorf("renew answered %d/%q (%v): no grant to author under", st, code, err)
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		rs.close()
		return nil, fmt.Errorf("renew's grant names a token its response does not carry")
	}
	return &carriedParty{rs: rs, kp: kp, id: id, token: tok, included: resp.Included, peer: sh.PeerID, hello: sh}, nil
}

// request is a tree:get A authors under cap (its own grant unless another is
// given), naming the target as audience, with expiresAt (nil: absent).
func (a *carriedParty) request(cap entity.Entity, capIncluded map[hash.Hash]entity.Entity, expiresAt *uint64) (entity.Envelope, error) {
	return a.requestWith(cap, capIncluded, func(d *types.ExecuteData) { d.ExpiresAt = expiresAt })
}

// requestWith is request with the EXECUTE's fields set by mutate.
func (a *carriedParty) requestWith(cap entity.Entity, capIncluded map[hash.Hash]entity.Entity, mutate func(*types.ExecuteData)) (entity.Envelope, error) {
	params, res, err := buildSimpleGetParams()
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	d := types.ExecuteData{
		RequestID: protocol.NewRequestID(), URI: "entity://" + string(a.peer) + "/system/tree", Operation: "get",
		Params: cbor.RawMessage(raw), Resource: res, Author: a.id.ContentHash, Capability: cap.ContentHash,
		Audience: string(a.peer),
	}
	mutate(&d)
	body, err := ecf.Encode(d)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(exec.ContentHash, a.kp, a.id)
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range capIncluded {
		inc[h] = e
	}
	inc[a.id.ContentHash] = a.id
	inc[cap.ContentHash] = cap
	inc[sig.ContentHash] = sig
	return entity.NewEnvelope(exec, inc), nil
}

// send writes env on rs and returns the answer's status and code.
func sendCarried(rs *rawSession, env entity.Envelope) (uint, string, error) {
	// Each exchange gets its own deadline, write included: a row that waits
	// out a peer's quiet period outlives the deadline the dial set.
	_ = rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := rs.sendFrame(env); err != nil {
		return 0, "", err
	}
	resp, err := rs.readEnvelope()
	if err != nil {
		return 0, "", fmt.Errorf("no answer: %w", err)
	}
	st, code, _, err := extractStatusAndCode(resp)
	return st, code, err
}

func runSessionCarried(r *CheckRunner, addr string) {
	now := capability.FreshnessNow()
	ahead := now + protocol.DefaultRequestLifetimeMs
	past := now - 2*capability.MaxSkewMs
	var a, b *carriedParty
	var setupErr error
	if a, setupErr = newCarriedParty(addr); setupErr == nil {
		defer a.rs.close()
		if b, setupErr = newCarriedParty(addr); setupErr == nil {
			defer b.rs.close()
		}
	}
	fixture := func() (CheckOutcome, bool) {
		if setupErr != nil {
			return FailCheck("could not set up the author and the carrier: " + setupErr.Error()), false
		}
		return CheckOutcome{}, true
	}
	expect := func(rs *rawSession, env entity.Envelope, wantSt uint, wantCode string) CheckOutcome {
		st, code, err := sendCarried(rs, env)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != wantSt || (wantCode != "" && code != wantCode) {
			return FailCheck(fmt.Sprintf("answered %d/%q, want %d/%q", st, code, wantSt, wantCode))
		}
		return PassCheck(fmt.Sprintf("%d %s", st, code))
	}

	var carried entity.Envelope
	r.Run("session_carried_request_executes", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		var err error
		if carried, err = a.request(a.token, a.included, &ahead); err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, carried, 200, "")
	})
	r.Run("session_carried_request_replay_executes_again", func() CheckOutcome {
		if out, ok := r.Require("session_carried_request_executes"); !ok {
			return out
		}
		return expect(b.rs, carried, 200, "")
	})
	r.Run("session_carried_request_without_expires_at_400", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := a.request(a.token, a.included, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 400, "invalid_request")
	})
	r.Run("session_carried_request_expired_403", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := a.request(a.token, a.included, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 403, "request_expired")
	})
	r.Run("session_carried_request_never_lent_the_carriers_authority", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := a.request(b.token, b.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := sendCarried(b.rs, env)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 401 && st != 403 || code == "request_expired" {
			return FailCheck(fmt.Sprintf("a carried request under the carrier's own grant answered %d/%q, want a 401/403 refusal from the capability check", st, code))
		}
		return PassCheck(fmt.Sprintf("refused %d %s", st, code))
	})
	r.Run("session_own_request_without_expires_at", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if session.Secure(Channel) {
			return expect(b.rs, env, 200, "")
		}
		return expect(b.rs, env, 400, "invalid_request")
	})
	r.Run("session_own_request_expired_403", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 403, "request_expired")
	})
	r.Run("session_response_signed_names_its_request", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expectSigned(b.rs, b.hello.Identity, env, 200)
	})
	r.Run("session_refusal_signed_names_its_request", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expectSigned(b.rs, b.hello.Identity, env, 403)
	})
	r.Run("session_carried_response_signed_names_its_request", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := a.request(a.token, a.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expectSigned(b.rs, b.hello.Identity, env, 200)
	})
	yes := true
	onceReq := func(p *carriedParty, rid string, exp uint64) (entity.Envelope, error) {
		return p.requestWith(p.token, p.included, func(d *types.ExecuteData) {
			d.Once, d.ExpiresAt = &yes, &exp
			if rid != "" {
				d.RequestID = rid
			}
		})
	}
	r.Run("session_once_without_expires_at_400", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.requestWith(b.token, b.included, func(d *types.ExecuteData) { d.Once = &yes })
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 400, "invalid_request")
	})
	r.Run("session_once_at_most_once", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		decl := b.hello.Hello.OnceMaxMs
		exp := capability.FreshnessNow() + 3_000
		if decl != nil && *decl < 3_000 {
			exp = capability.FreshnessNow() + *decl/2
		}
		first, err := onceReq(b, "", exp)
		if err != nil {
			return FailCheck(err.Error())
		}
		if decl == nil {
			return expect(b.rs, first, 501, "once_unsupported")
		}
		// §6 item 5: a peer whose record does not survive a restart refuses
		// once for its declared lifetime plus S after it starts. Both are in
		// its hello, so that is the longest this row waits, and no longer.
		var skew uint64
		if b.hello.Hello.SkewMs != nil {
			skew = *b.hello.Hello.SkewMs
		}
		deadline := time.Now().Add(time.Duration(*decl+skew)*time.Millisecond + 2*time.Second)
		for {
			st, code, err := sendCarried(b.rs, first)
			if err != nil {
				return FailCheck(err.Error())
			}
			if st == 200 {
				break
			}
			if st != 503 || code != "once_record_full" || time.Now().After(deadline) {
				return FailCheck(fmt.Sprintf("the first once request answered %d/%q (declared once_max_ms %d, skew_ms %d)", st, code, *decl, skew))
			}
			time.Sleep(time.Second)
			exp = capability.FreshnessNow() + 3_000
			if *decl < 3_000 {
				exp = capability.FreshnessNow() + *decl/2
			}
			if first, err = onceReq(b, "", exp); err != nil {
				return FailCheck(err.Error())
			}
		}
		fd, _ := types.ExecuteDataFromEntity(first.Root)
		if st, code, err := sendCarried(b.rs, first); err != nil || st != 409 || code != "duplicate_request_id" {
			return FailCheck(fmt.Sprintf("the same once request again, same session: %d/%q %v, want 409 duplicate_request_id", st, code, err))
		}
		// The same (author, request_id) re-signed — new bytes, same key —
		// from the author's own second session.
		b2, err := newCarriedPartyAs(addr, b.kp)
		if err != nil {
			return FailCheck("a second session as the same author: " + err.Error())
		}
		defer b2.rs.close()
		again, err := onceReq(b2, fd.RequestID, *fd.ExpiresAt)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st, code, err := sendCarried(b2.rs, again); err != nil || st != 409 || code != "duplicate_request_id" {
			return FailCheck(fmt.Sprintf("the same (author, request_id) on another session: %d/%q %v, want 409 duplicate_request_id", st, code, err))
		}
		return PassCheck("200, then 409 duplicate_request_id on the same session and on another")
	})
	r.Run("session_once_past_longest_lifetime_400", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		decl := b.hello.Hello.OnceMaxMs
		if decl == nil {
			env, err := onceReq(b, "", capability.FreshnessNow()+3_000)
			if err != nil {
				return FailCheck(err.Error())
			}
			return expect(b.rs, env, 501, "once_unsupported")
		}
		env, err := onceReq(b, "", capability.FreshnessNow()+*decl+60_000)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 400, "invalid_request")
	})
	// F110: the three order rows. The carrier's grant is "outside its
	// capability" for the author: it was issued to someone else, so the
	// chain step refuses it (session_carried_request_never_lent_the_carriers_authority).
	r.Run("session_order_expired_bad_signature_401", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		if env, err = withForgedSignature(env, b.id); err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 401, "")
	})
	r.Run("session_order_expired_outside_capability_403_request_expired", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := a.request(b.token, b.included, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expect(b.rs, env, 403, "request_expired")
	})
	r.Run("session_order_once_outside_capability_403_not_501", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		exp := capability.FreshnessNow() + 3_000
		if d := b.hello.Hello.OnceMaxMs; d != nil && *d < 3_000 {
			exp = capability.FreshnessNow() + *d/2
		}
		env, err := a.requestWith(b.token, b.included, func(d *types.ExecuteData) { d.Once, d.ExpiresAt = &yes, &exp })
		if err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := sendCarried(b.rs, env)
		if err != nil {
			return FailCheck(err.Error())
		}
		if (st != 401 && st != 403) || code == "request_expired" {
			return FailCheck(fmt.Sprintf("a once request outside its capability answered %d/%q, want a 401/403 from the capability: the once step (501, 409, 503) comes last", st, code))
		}
		return PassCheck(fmt.Sprintf("refused %d %s by the capability, before the once step", st, code))
	})
	// refusalOf sends one raw §1.6 frame and reads the answer to it.
	refusalOf := func(frame []byte) (entity.Envelope, uint, string, types.ExecuteResponseData, error) {
		_ = b.rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := b.rs.sendData(frame); err != nil {
			return entity.Envelope{}, 0, "", types.ExecuteResponseData{}, err
		}
		resp, err := b.rs.readEnvelope()
		if err != nil {
			return entity.Envelope{}, 0, "", types.ExecuteResponseData{}, fmt.Errorf("no answer — a silent drop leaves the caller to wait out its deadline: %w", err)
		}
		st, code, rd, err := extractStatusAndCode(resp)
		return resp, st, code, rd, err
	}
	frameOf := func(envelope any) ([]byte, error) {
		body, err := ecf.Encode(envelope)
		if err != nil {
			return nil, err
		}
		var f bytes.Buffer
		if err := wire.WriteFrame(&f, body); err != nil {
			return nil, err
		}
		return f.Bytes(), nil
	}
	r.Run("session_root_not_an_execute_named_by_its_hash", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		rid := protocol.NewRequestID()
		// An EXECUTE root whose operation is an integer: canonical ECF, a
		// valid entity anyone can hash, and no EXECUTE.
		body, err := ecf.Encode(map[string]any{"request_id": rid, "uri": "entity://" + string(b.peer) + "/system/tree", "operation": 5})
		if err != nil {
			return FailCheck(err.Error())
		}
		root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
		if err != nil {
			return FailCheck(err.Error())
		}
		frame, err := frameOf(entity.NewEnvelope(root, nil))
		if err != nil {
			return FailCheck(err.Error())
		}
		resp, st, code, rd, err := refusalOf(frame)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 400 || rd.RequestID != rid {
			return FailCheck(fmt.Sprintf("answered %d/%q with request_id %q, want 400 carrying %q", st, code, rd.RequestID, rid))
		}
		if rd.Request.IsZero() {
			return FailCheck("the refusal names no request: a root whose hash can be computed is named by that hash, whatever it is refused for (§3a, F117 — F114's request_id-only reading is withdrawn)")
		}
		if err := protocol.VerifyResponse(resp, b.hello.Identity, root.ContentHash, true); err != nil {
			return FailCheck(fmt.Sprintf("the refusal is not signed by the responder naming the root's recomputed hash %s: %v", root.ContentHash, err))
		}
		return PassCheck(fmt.Sprintf("400 %s, request_id %q, request = the root's hash, signed by the responder", code, rid))
	})
	r.Run("session_unhashable_root_refused_with_request_id", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		// A root with data and no type: {type, data} is the hash's input, so
		// nobody can compute this root's hash, and its request_id is
		// readable. Driven twice — with no content_hash, and with one that
		// cannot bind — because a responder that checks the carried hash
		// before it reads the id answers the second differently.
		var dropped []string
		var passed []string
		for _, shape := range []struct {
			name        string
			contentHash bool
		}{{"no content_hash", false}, {"a content_hash that cannot bind", true}} {
			rid := protocol.NewRequestID()
			body, err := ecf.Encode(map[string]any{"request_id": rid, "uri": "entity://" + string(b.peer) + "/system/tree", "operation": "get"})
			if err != nil {
				return FailCheck(err.Error())
			}
			root := map[string]any{"data": cbor.RawMessage(body)}
			if shape.contentHash {
				typed, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
				if err != nil {
					return FailCheck(err.Error())
				}
				root["content_hash"] = typed.ContentHash
			}
			frame, err := frameOf(map[string]any{"root": root})
			if err != nil {
				return FailCheck(err.Error())
			}
			resp, st, code, rd, err := refusalOf(frame)
			if err != nil {
				return FailCheck(shape.name + ": " + err.Error())
			}
			if st < 400 || st >= 500 {
				return FailCheck(fmt.Sprintf("%s: answered %d/%q, want a 400 pre-admission refusal", shape.name, st, code))
			}
			if !rd.Request.IsZero() {
				return FailCheck(fmt.Sprintf("%s: the refusal names request %s — a root with no type has no hash anyone can compute, so it can name none (§3a, F117)", shape.name, rd.Request))
			}
			if err := protocol.VerifyResponse(resp, b.hello.Identity, hash.Hash{}, true); !errors.Is(err, protocol.ErrResponseIDOnly) {
				return FailCheck(fmt.Sprintf("%s: the refusal is not signed by the responder: %v", shape.name, err))
			}
			switch rd.RequestID {
			case rid:
				passed = append(passed, fmt.Sprintf("%s → %d %s, request_id, no request, signed", shape.name, st, code))
			case "":
				dropped = append(dropped, fmt.Sprintf("%s → %d %s carrying no request_id", shape.name, st, code))
			default:
				return FailCheck(fmt.Sprintf("%s: answered with request_id %q, want %q", shape.name, rd.RequestID, rid))
			}
		}
		if len(dropped) > 0 {
			// DRAFT 4 names the id-only arm for a root "whose request_id was
			// read"; whether a responder MUST read it is not ruled, so an
			// uncorrelated refusal is a warning, not a failure, until it is.
			return WarnCheck(fmt.Sprintf("the request_id was readable and the refusal did not carry it, so the caller waits out its deadline: %s (§3a, F117; whether the read is required is open)", strings.Join(dropped, "; ")))
		}
		return PassCheck(strings.Join(passed, "; "))
	})
	r.Run("session_authenticate_response_signed_names_its_request", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		sh, err := rs.helloAndProof()
		if err != nil {
			return FailCheck(err.Error())
		}
		kp, _ := crypto.Generate()
		auth, err := protocol.CreateSessionAuthenticate(kp, sh.PeerID, rs.ch.Name, rs.binding[:],
			protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		return expectSigned(rs, sh.Identity, auth, 200)
	})
}

// withForgedSignature replaces env's signature over its root with one made
// by a fresh key and filed under author: the signer field names the author,
// and the signature does not verify under the author's key. It does not go
// through signEntity, which would record the fresh key as the author's.
func withForgedSignature(env entity.Envelope, author entity.Entity) (entity.Envelope, error) {
	forger, err := crypto.Generate()
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := types.SignatureData{
		Target: env.Root.ContentHash, Signer: author.ContentHash,
		Algorithm: crypto.KeyTypeString(forger.KeyType), Signature: forger.Sign(env.Root.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == env.Root.ContentHash {
				continue
			}
		}
		inc[h] = e
	}
	inc[sig.ContentHash] = sig
	return entity.NewEnvelope(env.Root, inc), nil
}
