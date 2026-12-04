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

// carriedRef6 cites the rows DRAFT 6 changed (entity-core-protocol 6e7c528):
// request names the envelope.
const carriedRef6 = "carried-request proposal DRAFT 6 (2026-10-16)"

// carriedRef7 cites the rows DRAFT 7 changed (entity-core-protocol 96de1da):
// the wire wrapper is closed.
const carriedRef7 = "carried-request proposal DRAFT 7 (2026-10-16)"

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
	r.Declare("session_preadmission_refusal_names_only_an_established_envelope", carriedRef6+" §3a, §9 (F114, F117–F119): an integer-operation root, every hash bound → a 400 signed by the responder naming the envelope; a root failing its hash, a mis-keyed entry (hash_mismatch), no type, a non-text type, no content_hash (invalid_request), a reserved format on the content_hash or on an included key (unsupported_content_hash_format), a non-canonical envelope (non_canonical_ecf) → each a signed 400 naming nothing")
	r.Declare("session_wrapper_closed_extra_keys_name_nothing", carriedRef7+" §3.1, §9 (F121): an honest request with a text or an integer key added to the envelope map, a key added to the root's entity map or to an included entity's map, or written {root, included: {}} → each a signed 400 invalid_request naming nothing; a responder whose decode drops the extra key names the honest request")
	r.Declare("session_broken_copy_refusal_names_the_copy", carriedRef6+" §9 (F120): a copy of R with its author's signature altered, or the signature over its capability removed, written ahead of R → the copy is refused and its refusal names the copy, and R's 200 names R; a caller matching on the root's hash, which the copy shares, cannot tell them apart")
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
	if err := protocol.VerifyResponse(resp, responder, protocol.RequestName(env)); err != nil {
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
	// noName sends frame and holds its answer to a refusal of an envelope the
	// responder could not establish: 400 with code, signed, naming nothing.
	noName := func(shape string, frame []byte, wantCode string) string {
		resp, st, code, rd, err := refusalOf(frame)
		if err != nil {
			return shape + ": " + err.Error()
		}
		if st != 400 || code != wantCode {
			return fmt.Sprintf("%s: answered %d/%q, want 400 %q (the landed code)", shape, st, code, wantCode)
		}
		if !rd.Request.IsZero() {
			return fmt.Sprintf("%s: the refusal names request %s — this envelope can be made from an honest request by anyone on the path, so it names nothing (DRAFT 6 §3a)", shape, rd.Request)
		}
		// With no request, VerifyResponse reaches ErrResponseRequest only
		// after a responder signature verified: anything else is unsigned or
		// signed by someone else.
		if err := protocol.VerifyResponse(resp, b.hello.Identity, hash.Hash{}); !errors.Is(err, protocol.ErrResponseRequest) {
			return fmt.Sprintf("%s: the refusal is not signed by the responder: %v", shape, err)
		}
		return ""
	}
	// The F114–F119 row (DRAFT 6 §9): one shape whose envelope the responder
	// can establish, named; every other one, each makeable from an honest
	// request by anyone on the path, names nothing — and its code is the
	// landed text's.
	r.Run("session_preadmission_refusal_names_only_an_established_envelope", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		uri := "entity://" + string(b.peer) + "/system/tree"
		body := func(rid string, op any) cbor.RawMessage {
			raw, _ := ecf.Encode(map[string]any{"request_id": rid, "uri": uri, "operation": op})
			return raw
		}
		var passed []string
		// Named: an integer operation. Canonical, every hash bound, not an
		// EXECUTE — and an included entry beside it, so a responder naming
		// the root (DRAFT 3-5) is told apart from one naming the envelope.
		rid := protocol.NewRequestID()
		intOp, err := entity.NewEntity(types.TypeExecute, body(rid, 5))
		if err != nil {
			return FailCheck(err.Error())
		}
		beside, _ := entity.NewEntity("test/beside", cbor.RawMessage{0x80})
		named := entity.NewEnvelope(intOp, nil)
		named.Include(beside)
		frame, err := frameOf(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		resp, st, code, rd, err := refusalOf(frame)
		if err != nil {
			return FailCheck("an integer operation: " + err.Error())
		}
		if st != 400 {
			return FailCheck(fmt.Sprintf("an integer operation: answered %d/%q, want a 400", st, code))
		}
		if rd.Request == intOp.ContentHash {
			return FailCheck("an integer operation: the refusal names the root's hash — DRAFT 6 names the envelope (§3a, F120)")
		}
		if err := protocol.VerifyResponse(resp, b.hello.Identity, protocol.RequestName(named)); err != nil {
			return FailCheck(fmt.Sprintf("an integer operation: the refusal is not signed by the responder naming the envelope %s: %v", protocol.RequestName(named), err))
		}
		passed = append(passed, fmt.Sprintf("an integer operation → 400 %s, named", code))

		good, err := entity.NewEntity(types.TypeExecute, body(protocol.NewRequestID(), "get"))
		if err != nil {
			return FailCheck(err.Error())
		}
		other, _ := entity.NewEntity("test/other", cbor.RawMessage{0xa0})
		broken := good.ContentHash
		broken.Digest[0] ^= 0xff
		// 0x02 is Reserved in §1.2 with a 64-byte digest: correctly sized, so it is
		// the format refusal, not step 1's mis-sized hash.
		reserved := append([]byte{0x02}, make([]byte, 64)...)
		// DRAFT 7 §1 (the width ruling): a reserved code at the wrong width
		// is still a code this peer does not run; a hash with no digest, or
		// a format varint that is not minimal (core §7.3, 0.8.3.26), does not
		// decode, so it is malformed.
		reserved33 := append([]byte{0x02}, make([]byte, 32)...)
		nonMinimal := append([]byte{0x80, 0x00}, make([]byte, 32)...)
		rootOf := func(m map[string]any) map[string]any { return map[string]any{"root": m} }
		for _, shape := range []struct {
			name  string
			frame any
			code  string
		}{
			{"a root failing its hash", rootOf(map[string]any{"type": good.Type, "data": good.Data, "content_hash": broken}), "hash_mismatch"},
			{"a mis-keyed included entry", entity.Envelope{Root: good, Included: map[hash.Hash]entity.Entity{beside.ContentHash: other}}, "hash_mismatch"},
			{"a root with no type", rootOf(map[string]any{"data": good.Data, "content_hash": good.ContentHash}), "invalid_request"},
			{"a root whose type is not text", rootOf(map[string]any{"type": 5, "data": good.Data, "content_hash": good.ContentHash}), "invalid_request"},
			{"a root with no content_hash", rootOf(map[string]any{"type": good.Type, "data": good.Data}), "invalid_request"},
			{"a content_hash under a reserved format code", rootOf(map[string]any{"type": good.Type, "data": good.Data, "content_hash": reserved}), "unsupported_content_hash_format"},
			{"a reserved format code at 33 bytes", rootOf(map[string]any{"type": good.Type, "data": good.Data, "content_hash": reserved33}), "unsupported_content_hash_format"},
			// DRAFT 6 §3's row is "a content_hash OR KEY under a format you do
			// not run". Until 2026-10-16 only the content_hash half was driven,
			// and py answered the key half hash_mismatch: a key in a format the
			// responder cannot read equals no hash it computes, which is true
			// and the wrong question — nothing is mis-filed (entity-core-py
			// ROUTING-2026-10-16-a-...-arm-f-was-driven-for-one-cause-of-five
			// §8.1; rust's gate an_included_key_under_an_unrun_format_is_the_unsupported_code).
			{"an included key under a reserved format code", map[string]any{"root": map[string]any{"type": good.Type, "data": good.Data, "content_hash": good.ContentHash}, "included": map[any]any{cbor.ByteString(reserved): map[string]any{"type": beside.Type, "data": beside.Data, "content_hash": beside.ContentHash}}}, "unsupported_content_hash_format"},
			{"a content_hash that is the format byte alone", rootOf(map[string]any{"type": good.Type, "data": good.Data, "content_hash": []byte{0x00}}), "invalid_request"},
			{"a format code as a non-minimal varint (0x80 0x00)", rootOf(map[string]any{"type": good.Type, "data": good.Data, "content_hash": nonMinimal}), "invalid_request"},
		} {
			frame, err := frameOf(shape.frame)
			if err != nil {
				return FailCheck(err.Error())
			}
			if failed := noName(shape.name, frame, shape.code); failed != "" {
				return FailCheck(failed)
			}
			passed = append(passed, shape.name+" → 400 "+shape.code+", no name")
		}
		// An envelope that is not canonical: the wrapper's keys out of ECF
		// order ("included" sorts after "root"). included carries one entry,
		// so key order is the frame's only fault: until DRAFT 7 it was
		// written {} here, which is now a second fault (keystone K-29 §5).
		rootBytes, err := ecf.Encode(good)
		if err != nil {
			return FailCheck(err.Error())
		}
		incBytes, err := ecf.Encode(map[hash.Hash]entity.Entity{beside.ContentHash: beside})
		if err != nil {
			return FailCheck(err.Error())
		}
		nc := append(append([]byte{0xa2, 0x68}, "included"...), incBytes...)
		nc = append(append(append(nc, 0x64), "root"...), rootBytes...)
		var f bytes.Buffer
		if err := wire.WriteFrame(&f, nc); err != nil {
			return FailCheck(err.Error())
		}
		if failed := noName("an envelope that is not canonical", f.Bytes(), "non_canonical_ecf"); failed != "" {
			return FailCheck(failed)
		}
		passed = append(passed, "an envelope that is not canonical → 400 non_canonical_ecf, no name")
		return PassCheck(strings.Join(passed, "; "))
	})
	// F121 (DRAFT 7 §3.1, §9), the closed wrapper. Each shape is an honest
	// request with bytes added outside every hash, so it has the honest
	// request's name: a responder that decodes it by dropping the key runs it
	// and names the honest request, and anyone on the path made it. Each is
	// refused with no name. ④, {root, included: {}}, is the same defect:
	// {root} has that name too. Plant: a responder whose decode drops unknown
	// keys turns ① to ③ red (200, named); one that admits an empty included
	// turns ④ red.
	r.Run("session_wrapper_closed_extra_keys_name_nothing", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		uri := "entity://" + string(b.peer) + "/system/tree"
		raw, err := ecf.Encode(map[string]any{"request_id": protocol.NewRequestID(), "uri": uri, "operation": "get"})
		if err != nil {
			return FailCheck(err.Error())
		}
		good, err := entity.NewEntity(types.TypeExecute, raw)
		if err != nil {
			return FailCheck(err.Error())
		}
		beside, _ := entity.NewEntity("test/beside", cbor.RawMessage{0x80})
		ent := func(e entity.Entity, extra bool) map[string]any {
			m := map[string]any{"type": e.Type, "data": e.Data, "content_hash": e.ContentHash}
			if extra {
				m["x"] = 1
			}
			return m
		}
		var passed []string
		for _, shape := range []struct {
			name  string
			frame any
		}{
			{"① a text key added to the envelope map", map[any]any{"root": ent(good, false), "x": 1}},
			{"① an integer key added to the envelope map", map[any]any{"root": ent(good, false), 7: 1}},
			{"② a key added to the root's entity map", map[string]any{"root": ent(good, true)}},
			{"③ a key added to an included entity's map", map[string]any{"root": ent(good, false), "included": map[any]any{beside.ContentHash: ent(beside, true)}}},
			{"④ {root, included: {}}", map[string]any{"root": ent(good, false), "included": map[any]any{}}},
		} {
			frame, err := frameOf(shape.frame)
			if err != nil {
				return FailCheck(err.Error())
			}
			if failed := noName(shape.name, frame, "invalid_request"); failed != "" {
				return FailCheck(failed + " (DRAFT 7 §3.1, F121)")
			}
			passed = append(passed, shape.name+" → 400 invalid_request, no name")
		}
		return PassCheck(strings.Join(passed, "; "))
	})
	// F120 (DRAFT 6 §9), the broken copy: a copy of R written onto the
	// session ahead of R. The copy is another envelope, so its refusal names
	// the copy and a caller discards it; R's own answer names R. The row's
	// test is the caller's: a caller matching on the root's hash — the plant —
	// cannot hold it, since the copy shares R's root.
	r.Run("session_broken_copy_refusal_names_the_copy", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		var passed []string
		for _, shape := range []struct {
			name string
			copy func(entity.Envelope) (entity.Envelope, error)
		}{
			{"the author's signature altered", func(r entity.Envelope) (entity.Envelope, error) { return withForgedSignature(r, b.id) }},
			{"the signature over its capability removed", withoutChainSignature},
		} {
			r, err := b.request(b.token, b.included, &ahead)
			if err != nil {
				return FailCheck(err.Error())
			}
			cp, err := shape.copy(r)
			if err != nil {
				return FailCheck(shape.name + ": " + err.Error())
			}
			if cp.Root.ContentHash != r.Root.ContentHash || protocol.RequestName(cp) == protocol.RequestName(r) {
				return FailCheck(shape.name + ": the copy must share R's root and not R's name")
			}
			_ = b.rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := b.rs.sendFrame(cp); err != nil {
				return FailCheck(err.Error())
			}
			if err := b.rs.sendFrame(r); err != nil {
				return FailCheck(err.Error())
			}
			// Two answers under one request_id, in either order: told apart
			// only by request.
			var copyAnswer, rAnswer *entity.Envelope
			for k := 0; k < 2; k++ {
				resp, err := b.rs.readEnvelope()
				if err != nil {
					return FailCheck(fmt.Sprintf("%s: answer %d of 2: %v", shape.name, k+1, err))
				}
				switch {
				case protocol.VerifyResponse(resp, b.hello.Identity, protocol.RequestName(r)) == nil:
					rAnswer = &resp
				case protocol.VerifyResponse(resp, b.hello.Identity, protocol.RequestName(cp)) == nil:
					copyAnswer = &resp
				default:
					st, code, rd, _ := extractStatusAndCode(resp)
					return FailCheck(fmt.Sprintf("%s: a %d/%q naming %s is neither R's (%s) nor the copy's (%s); a root-named answer (%s) is DRAFT 3-5's name, which the copy shares (F120)",
						shape.name, st, code, rd.Request, protocol.RequestName(r), protocol.RequestName(cp), r.Root.ContentHash))
				}
			}
			if copyAnswer == nil || rAnswer == nil {
				return FailCheck(shape.name + ": two answers named the same envelope")
			}
			cst, ccode, _, _ := extractStatusAndCode(*copyAnswer)
			rst, rcode, _, _ := extractStatusAndCode(*rAnswer)
			if rst != 200 || cst < 400 {
				return FailCheck(fmt.Sprintf("%s: the copy answered %d/%q and R %d/%q, want R 200 and the copy refused", shape.name, cst, ccode, rst, rcode))
			}
			passed = append(passed, fmt.Sprintf("%s: the copy's %d %s names the copy, R's 200 names R", shape.name, cst, ccode))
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

// withoutChainSignature is env with the signature over the capability it
// presents removed from included: a capability-chain signature.
func withoutChainSignature(env entity.Envelope) (entity.Envelope, error) {
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, err
	}
	out := entity.Envelope{Root: env.Root, Included: map[hash.Hash]entity.Entity{}}
	removed := false
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == ed.Capability {
				removed = true
				continue
			}
		}
		out.Included[h] = e
	}
	if !removed {
		return entity.Envelope{}, fmt.Errorf("the request carries no signature over its capability to remove")
	}
	return out, nil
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
