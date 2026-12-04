package validate

import (
	"bytes"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The post-0.8.3.29 rows: one per ruling of PROPOSAL-POST-0.8.3.29-A-
// SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-
// SEGMENT (DRAFT 1, arch -18-d G-L-2). Every refused input is driven beside an
// admitted one from just outside the refused set (GUIDE-CONFORMANCE §2.4a,
// the mirror shape, F165): a refusal rule that names its causes exactly is
// only half-tested by its refusals, and all three reference builds refused
// more than F157 allows while every refusal row passed.
//
// "Admitted" is read as: not 400 invalid_path, and the same answer as a
// control path that differs only in the character or spelling under test.
// The rows do not pin what scope answers; they pin that admission let it.

// post29T is the readable path the rows get, as amendment rows do.
const post29T = "system/type/system/peer"

func declareSessionPost08329(r *CheckRunner) {
	r.Declare("session_post29_d15_scheme_is_not_a_segment", "ENTITY-CORE-PROTOCOL §5.4, §6.5 (post-0.8.3.29 DRAFT 1 D-15): resource admission tests the normalized entry — entity://{p}/x answers exactly as /{p}/x under the same grant, for the peer asked and for another peer; entity://{p}//x and entity:///x → 400 invalid_path")
	r.Declare("session_post29_d16_control_characters", "ENTITY-CORE-PROTOCOL §1.4, §6.5 (post-0.8.3.29 DRAFT 1 D-16): a resource entry carrying U+0001 or U+007F → 400 invalid_path at admission, in scope and under a child whose operations exclude get (control: 403); one carrying U+0085 or SPACE is admitted, answering as the control entry /ab does — a different path, normally unbound, never equivalent to it (§1.4: every other UTF-8 character is valid in a segment)")
	r.Declare("session_post29_f164_first_segment_not_tested", "ENTITY-CORE-PROTOCOL §6.5 (post-0.8.3.29 DRAFT 1 F164; 0.8.3.29 F157's admitted half): admission does not test the first segment — exclude [\"/*/secret\"] → 200 beside exclude [\"/a//secret\"] → 400 invalid_path; targets [\"/not-a-peer-id/x\"] → 403 capability_denied by scope (DRAFT 3 F171), never 400 invalid_path, beside targets [\"//x\"] → 400 invalid_path")
	r.Declare("session_post29_f160_session_proof_any_candidate", "ENTITY-CORE-PROTOCOL §4.6 step 2, §5.2 (post-0.8.3.29 DRAFT 1 F160): any signature over the session-proof by the initiator's identity that verifies suffices — an authenticate carrying planted signatures over the proof under that signer, forged, ground to sort before the honest one and then after it, establishes (control: the honest authenticate establishes; the forged ones alone → 401)")
}

func runSessionPost08329(r *CheckRunner, addr string) {
	party := func() (*carriedParty, CheckOutcome, bool) {
		a, err := newCarriedParty(addr)
		if err != nil {
			return nil, FailCheck("could not establish a session to drive the row: " + err.Error()), false
		}
		return a, CheckOutcome{}, true
	}
	undriven := func(err error) CheckOutcome {
		return FailCheck(err.Error() + " — the control failed, so the row is not driven")
	}
	// answer sends the get with resource res and reads its answer.
	answer := func(a *carriedParty, res map[string]any) (uint, string, error) {
		env, err := a.ownWith("resource", res)
		if err != nil {
			return 0, "", err
		}
		_, st, code, err := exchange(a.rs, env)
		return st, code, err
	}
	targets := func(p string) map[string]any { return map[string]any{"targets": []string{p}} }

	r.Run("session_post29_d15_scheme_is_not_a_segment", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		p := string(a.peer)
		if err := expectAnswerOwn(a, targets(post29T), 200, "", "the get, peer-relative"); err != nil {
			return undriven(err)
		}
		// One address, two spellings: same answer, for the peer asked and
		// for another (the harness's own id stands in for one).
		for _, x := range []string{p, string(a.kp.PeerID())} {
			absSt, absCode, err := answer(a, targets("/"+x+"/"+post29T))
			if err != nil {
				return FailCheck(err.Error())
			}
			uriSt, uriCode, err := answer(a, targets("entity://"+x+"/"+post29T))
			if err != nil {
				return FailCheck(err.Error())
			}
			if uriSt == 400 && uriCode == "invalid_path" {
				return FailCheck(fmt.Sprintf("entity://%s/%s: 400 invalid_path — the scheme's // is not an empty segment; admission tests the entry after normalize (D-15)", x, post29T))
			}
			if uriSt != absSt || uriCode != absCode {
				return FailCheck(fmt.Sprintf("entity://%s/%s answered %d/%q and /%s/%s answered %d/%q — one address, two spellings, two answers (D-15 rule 3)", x, post29T, uriSt, uriCode, x, post29T, absSt, absCode))
			}
		}
		for _, bad := range []string{"entity://" + p + "//" + post29T, "entity:///" + post29T} {
			env, err := a.ownWith("resource", targets(bad))
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_path", "targets ["+bad+"]"); err != nil {
				return FailCheck(err.Error() + " — the empty segment survives normalize (D-15)")
			}
		}
		return PassCheck("entity://{p}/x answers as /{p}/x for the peer asked and another; entity://{p}//x and entity:///x → 400 invalid_path")
	})

	r.Run("session_post29_d16_control_characters", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		ctlSt, ctlCode, err := answer(a, targets(post29T+"/ab"))
		if err != nil {
			return FailCheck(err.Error())
		}
		if ctlSt == 400 && ctlCode == "invalid_path" {
			return undriven(fmt.Errorf("the control %s/ab answered 400 invalid_path", post29T))
		}
		for _, pair := range []struct{ refused, admitted, name string }{
			{post29T + "/a\x01b", post29T + "/a\u0085b", "U+0001 beside U+0085"},
			{post29T + "/a\x7fb", post29T + "/a b", "U+007F beside SPACE"},
		} {
			env, err := a.ownWith("resource", targets(pair.refused))
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_path", pair.name+", the refused entry"); err != nil {
				return FailCheck(err.Error() + " — §1.4's path rules refuse C0 and DEL (D-16)")
			}
			st, code, err := answer(a, targets(pair.admitted))
			if err != nil {
				return FailCheck(err.Error())
			}
			if st != ctlSt || code != ctlCode {
				return FailCheck(fmt.Sprintf("%s, the admitted entry %q: answered %d/%q, and the same path without it %d/%q — C1 and SPACE are not in the refused set (D-16)", pair.name, pair.admitted, st, code, ctlSt, ctlCode))
			}
		}
		// At admission, not later: under a child whose operations exclude
		// get, scope answers 403 (the control), so a 400 here is admission's
		// — a refusal at storage or in the handler is never reached.
		leaf, inc, err := a.child(narrowedOps, false)
		if err != nil {
			return FailCheck("the narrowed child: " + err.Error())
		}
		underChild := func(target string) (entity.Envelope, error) {
			exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
			env, err := a.request(leaf, inc, &exp)
			if err == nil {
				env, err = withRootMember(env, "resource", targets(target))
			}
			if err != nil {
				return entity.Envelope{}, err
			}
			return a.resign(env)
		}
		env, err := underChild(post29T + "/ab")
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, env, 403, "capability_denied", "the control path under a child whose operations exclude get"); err != nil {
			return undriven(err)
		}
		for _, bad := range []string{post29T + "/a\x01b", post29T + "/a\x7fb"} {
			if env, err = underChild(bad); err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_path", fmt.Sprintf("targets [%q] under the same child", bad)); err != nil {
				return FailCheck(err.Error() + " — the refusal is at admission, ahead of scope (D-16 rule 3, F128); a 403 means it is only refused later")
			}
		}
		return PassCheck(fmt.Sprintf("U+0001, U+007F → 400 invalid_path, in scope and out of it (control 403); U+0085, SPACE answer as the control (%d/%q)", ctlSt, ctlCode))
	})

	r.Run("session_post29_f164_first_segment_not_tested", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		if err := expectAnswerOwn(a, map[string]any{"targets": []string{post29T}, "exclude": []string{"/*/secret"}}, 200, "", `exclude ["/*/secret"]`); err != nil {
			return FailCheck(err.Error() + " — an exclude may be a pattern; admission does not test the first segment (F164, F157)")
		}
		if err := expectAnswerOwn(a, map[string]any{"targets": []string{post29T}, "exclude": []string{"/a//secret"}}, 400, "invalid_path", `exclude ["/a//secret"]`); err != nil {
			return FailCheck(err.Error() + " — an empty segment is refused at admission")
		}
		// DRAFT 3 (F171): "answered by scope" is check_resource_scope's
		// validation of every concrete target (§5.2), so the answer is
		// (403, capability_denied) — the status alone does not discriminate.
		if err := expectAnswerOwn(a, targets("/not-a-peer-id/x"), 403, "capability_denied", `targets ["/not-a-peer-id/x"]`); err != nil {
			return FailCheck(err.Error() + " — admission does not call validate_absolute_path; check_resource_scope validates every concrete target, so a first segment that is not a peer-id is 403 capability_denied (F164, F171)")
		}
		if err := expectAnswerOwn(a, targets("//x"), 400, "invalid_path", `targets ["//x"]`); err != nil {
			return FailCheck(err.Error())
		}
		return PassCheck(`exclude ["/*/secret"] 200 beside ["/a//secret"] 400; targets ["/not-a-peer-id/x"] 403 capability_denied by scope beside ["//x"] 400 invalid_path`)
	})

	r.Run("session_post29_f160_session_proof_any_candidate", func() CheckOutcome {
		if st, code, err := preEstablishment(addr, func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error) {
			return authenticateExec(rs, kp, remote, "", nil)
		}); err != nil || st != 200 {
			return undriven(fmt.Errorf("the honest authenticate: answered %d/%q (%v), want 200", st, code, err))
		}
		// withDecoys runs one authenticate with planted decoys. A grind that
		// cannot reach the order it needs is the oracle failing to build its
		// own fixture, never a finding about the peer (keystone G-K40-2), so
		// the whole envelope is rebuilt in a fresh session, whose hashes are
		// new, and only a fixture that fails every time is reported — as
		// unmeasured.
		withDecoys := func(first, dropHonest bool) (uint, string, error) {
			var err error
			for attempt := 0; attempt < 4; attempt++ {
				var st uint
				var code string
				st, code, err = preEstablishment(addr, func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error) {
					env, err := authenticateExec(rs, kp, remote, "", nil)
					if err != nil {
						return env, err
					}
					return plantProofDecoys(env, first, dropHonest)
				})
				if !errors.Is(err, errProofDecoyGrind) {
					return st, code, err
				}
			}
			return 0, "", err
		}
		for _, first := range []bool{true, false} {
			order := "after"
			if first {
				order = "before"
			}
			st, code, err := withDecoys(first, false)
			if errors.Is(err, errOracleFixture) {
				return SkipCheck(fmt.Sprintf("unmeasured: the oracle could not build its fixture (planted signatures sorting %s the honest one) in four fresh sessions: %v — the peer is not scored", order, err))
			}
			if err != nil {
				return FailCheck(fmt.Sprintf("planted signatures sorting %s the honest one: %v", order, err))
			}
			if st != 200 {
				return FailCheck(fmt.Sprintf("planted forged signatures over the proof, by the initiator's identity, sorting %s the honest one: answered %d/%q, want 200 — any candidate that verifies satisfies step 2 (F160)", order, st, code))
			}
		}
		st, code, err := withDecoys(true, true)
		if errors.Is(err, errOracleFixture) {
			return SkipCheck(fmt.Sprintf("unmeasured: the oracle could not build its fixture (the forged signatures alone) in four fresh sessions: %v — the peer is not scored", err))
		}
		if err != nil {
			return FailCheck("the forged signatures alone: " + err.Error())
		}
		if st != 401 {
			return FailCheck(fmt.Sprintf("the forged signatures alone, the honest one removed: answered %d/%q, want 401 — a candidate that does not verify satisfies nothing", st, code))
		}
		return PassCheck("forged signatures over the proof sorting before and after the honest one: established; alone: 401")
	})
}

// expectAnswerOwn sends a's get with resource res and checks its answer.
func expectAnswerOwn(a *carriedParty, res map[string]any, st uint, code, what string) error {
	env, err := a.ownWith("resource", res)
	if err != nil {
		return err
	}
	return expectAnswer(a.rs, env, st, code, what)
}

// errProofDecoyGrind is plantProofDecoys failing to build its fixture.
var errProofDecoyGrind = fmt.Errorf("%w: no forged signature ground", errOracleFixture)

// plantProofDecoys adds forged signatures over env's session-proof under the
// honest signer, ground until one sorts before every included entry (first)
// or after every one (!first) of its own width in ECF map order — which for
// keys of one width is byte order. With dropHonest the honest signature is removed.
func plantProofDecoys(env entity.Envelope, first, dropHonest bool) (entity.Envelope, error) {
	var proof hash.Hash
	var honest entity.Entity
	for _, e := range env.Included {
		if e.Type == types.TypeSessionProof {
			proof = e.ContentHash
		}
	}
	for _, e := range env.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == proof {
			honest = e
		}
	}
	if proof.IsZero() || honest.Type == "" {
		return env, fmt.Errorf("%w: the authenticate carries no proof, or no signature over it", errOracleFixture)
	}
	sd, _ := types.SignatureDataFromEntity(honest)
	// ECF orders map keys length-first, so only a key of the decoy's own width
	// competes with it. Under a SHA-384 run the system/peer stays at the
	// SHA-256 floor (§4.5a item 1a) and always sorts before every 49-byte key:
	// requiring the decoy to beat it made the fixture unbuildable. The honest
	// signature is always the decoy's width, so beating every same-width key
	// is still "before / after the honest one".
	beats := func(h hash.Hash) bool {
		for k := range env.Included {
			if len(k.Bytes()) != len(h.Bytes()) {
				continue
			}
			c := bytes.Compare(h.Bytes(), k.Bytes())
			if (first && c >= 0) || (!first && c <= 0) {
				return false
			}
		}
		return true
	}
	inc := map[hash.Hash]entity.Entity{}
	for k, v := range env.Included {
		inc[k] = v
	}
	planted := 0
	for i := 0; i < 1<<14 && planted < 2; i++ {
		d, err := randomSignature(proof, sd.Signer)
		if err != nil {
			return env, err
		}
		if planted == 0 && !beats(d.ContentHash) {
			continue
		}
		inc[d.ContentHash] = d
		planted++
	}
	if planted == 0 {
		return env, fmt.Errorf("%w to sort %v among %d included keys", errProofDecoyGrind, map[bool]string{true: "first", false: "last"}[first], len(env.Included))
	}
	if dropHonest {
		delete(inc, honest.ContentHash)
	}
	return entity.Envelope{Root: env.Root, Included: inc}, nil
}
