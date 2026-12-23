package validate

import (
	"bytes"
	"crypto/rand"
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
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// The amendment rows: one per ruling of PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-
// CORRECTED-WHERE-IT-CONTRADICTS-ITSELF (DRAFT 2, arch -18-a G-I-3; DRAFT 3's
// D-10–D-14 and keystone's G-K32-1/G-K32-2 in d2 and d7, arch -18-b G-J-3), on
// keystone's amend-probe inputs (-17-a §4, -18-a §2), which split the second
// build where the rest of the check set sees nothing. Every row runs on sessions of its
// own, and every row opens with a control: a probe whose control answered
// something else asks nothing, and the row says so rather than passing.
//
// Not driven, and why: D-3 (no stack here offers early data); D-8's drain arm
// (a client cannot make the responder begin its own close — go's own unit
// test TestADrainRefusalThatReadNoRequestIDCarriesTheEmptyString holds it);
// D-6's sender half (the peer under test sends this harness no connect
// operation — go's TestExecuteSendsAConnectOperationBare holds go's).

// amendRepeat is how many times the order-dependent rows (D-4, D-5) send
// each input: a map-order implementation was measured answering one of them
// two ways within 16 runs.
const amendRepeat = 16

// amendBadTarget is a resource target with a LEADING "../": it is a string,
// so it passes member types, and it canonicalizes to NEVER_MATCH (§5.4), so
// resource admission refuses it 400 invalid_path. An interior "../" does not.
const amendBadTarget = "../system/tree"

func declareSessionAmend28(r *CheckRunner) {
	r.Declare("session_amend_d1_authenticate_member_types", "ENTITY-CORE-PROTOCOL §4.7 step 1a (0.8.3.29 D-1): an authenticate is identified by uri and operation; a mistyped audience is 400 invalid_request at member types — on a second authenticate (control: 409) and before establishment (control: establishes), refused as §4.7 refuses an authenticate")
	r.Declare("session_amend_d2_member_types_depth", "ENTITY-CORE-PROTOCOL §5.2, §1.8 (0.8.3.29 D-2): member types types every member through the types §3.2 names — params = {} → 400; params whose content_hash does not bind → 400, never 500; resource {targets: 5} → 400 invalid_request; resource {exclude: []} with no targets key → 400 invalid_request, never 403 (G-K32-2) (control: the same get, 200)")
	r.Declare("session_amend_d4_cause_major", "ENTITY-CORE-PROTOCOL §4.11 (0.8.3.29 D-4): receive-boundary causes are cause-major — an entry failing the entity test and a mis-keyed entry, the first sorting first and then last, are each 400 invalid_request on every run (controls: each alone, invalid_request and hash_mismatch)")
	r.Declare("session_amend_d5_any_author_signature_suffices", "ENTITY-CORE-PROTOCOL §5.2 (0.8.3.29 D-5): any signature over the root by the author that verifies suffices, and other signatures over the root are ignored — an extra one forged by the author, forged by another signer, or valid by another signer, sorting first and last, is 200 on every run (control: the honest request, 200)")
	r.Declare("session_amend_d6_connect_operation_is_bare", "ENTITY-CORE-PROTOCOL §4.7 step 4, §4.2a (0.8.3.29 D-6): renew carrying author, author with its signature, or capability → 400 invalid_request (control: bare renew, 200)")
	r.Declare("session_amend_d7_once_on_connect", "ENTITY-CORE-PROTOCOL §4.7 step 4, §2.10 (0.8.3.29 D-7; 0.8.3.40 once leaves the core): once: true on a connect EXECUTE is an unknown member — on an unimplemented connect operation → 501 unsupported_operation (control: 501 without once); on a second authenticate → 409; on renew → served 200, not refused; the first two with author and expires_at added → still 501 and 409, the members judged after them (G-K32-1)")
	r.Declare("session_amend_d8_refusal_reads_no_request_id", "ENTITY-CORE-PROTOCOL §3.3, §4.11 (0.8.3.29 D-8): a refusal that read no request_id carries request_id present and the empty string — an EXECUTE with no request_id, and one whose request_id is not text, each with a mis-keyed entry → 400 hash_mismatch, request_id \"\" (control: the same frame with a request_id, 400 hash_mismatch)")
	r.Declare("session_amend_d9_extension_member_not_core_typed", "ENTITY-CORE-PROTOCOL §2.10, §5.2 (0.8.3.29 D-9), as core PROPOSAL-POST-0.8.4-C Am. 9 §15 row 66 rules it: core member types judges only §3.2's members — a member no extension defines, under a signature that does not verify → 401, never a member-types 400; deliver_token has been a §3.2 member since 0.8.4.11, so deliver_token: 5 under the same forged signature → 400 invalid_request at member types (control: the forged request with neither, 401)")
	r.Declare("session_amend_d10_absent_resource_checked_on_its_prefix", "ENTITY-CORE-PROTOCOL §6.3 item 2 (0.8.3.29 D-10): a get with no resource is checked on its prefix, the root — it answers what targets: [\"\"] answers: under a child narrowed to one subtree both are 403 capability_denied, never a 200 listing; under the session grant both are 200, the same listing (CORE-RESOURCE-TWO-EMPTIES-1 arm (a) unchanged)")
	r.Declare("session_amend_d11_stated_minimums_member_types", "ENTITY-CORE-PROTOCOL §3.2, §5.2 (0.8.3.29 D-11): the minimums §3.2 states are member types — resource {targets: []} → 400 invalid_request; request_id: \"\" → 400 invalid_request; targets: [P], exclude: [P] is still 400 path_required (control: the get, 200)")
	r.Declare("session_amend_d12_malformed_hash_wins", "ENTITY-CORE-PROTOCOL §4.11 (0.8.3.29 D-12): inside the hash-format cause a malformed hash wins — an included key of a format nobody runs beside a SHA-256 key of the wrong width, sorting either way, is 400 invalid_request on every run (control: the unsupported key alone, 400 unsupported_content_hash_format)")
	r.Declare("session_amend_d13_connect_carries_no_authoring_member", "ENTITY-CORE-PROTOCOL §4.7 step 4, §4.2a (0.8.3.29 D-13): renew carrying audience alone, or expires_at alone → 400 invalid_request; an unimplemented connect operation carrying audience → 501 first (control: bare renew, 200)")
	r.Declare("session_amend_d14_exclude_admitted", "ENTITY-CORE-PROTOCOL §6.5, §5.4 (0.8.3.29 D-14): resource admission admits exclude as well as targets — an exclude entry with a leading ../ is 400 invalid_path, in scope (control: an admissible exclude, 200) and under a child whose operations exclude get (control: 403), never path_required")
	r.Declare("session_amend_f128_resource_admission_first", "ENTITY-CORE-PROTOCOL §5.2, §6.5 (0.8.3.29 F128; CORE-TREE-PATH-FLEX-1): resource admission precedes handler resolution and scope — a ../ target under a child whose operations exclude get (control: 403 capability_denied) and at a path with no handler (control: 404 handler_not_found) → 400 invalid_path, one answer")
	r.Declare("session_amend_f135_zero_grantee_401", "ENTITY-CORE-PROTOCOL §3.9, §5.2, §5.5 (0.8.3.29 F135): a child capability whose grantee is the all-zero hash is not a well-formed grantee → 401 (control: the same child granted to the author, 200)")
	r.Declare("session_amend_f159_any_link_signature_suffices", "ENTITY-CORE-PROTOCOL §5.5 (0.8.3.29 F159): any signature over a chain link by its granter that verifies suffices, and other signatures over it are ignored — under a one-link child, an extra signature over the link or over the root, forged by that link's granter or valid by another signer, sorting first and last, is 200 on every run (control: the same child, 200)")
	r.Declare("session_zero_authenticate_grant_token_establishes", "ENTITY-CORE-PROTOCOL §4.7, §9.1 (\"an opaque system/hash … is refused only where something resolves it\"; arch ROUTING-2026-11-29-i CSF-14): an authenticate whose grant is {token: ZERO_HASH, 0x00‖0x00×32} establishes and confers nothing — nothing at authenticate resolves grant.token (control: the same authenticate with no grant establishes)")
	r.Declare("session_malformed_authenticate_grant_token_400", "ENTITY-CORE-PROTOCOL §4.7 step 1a / step 4 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 3 P5 (a hash in params is judged where its operation reads it, and named) with PROPOSAL-POST-0.8.3.41-A DRAFT 1 Z1 (no byte string but 0x00‖0x00×32 is the zero hash): an authenticate whose grant is {token: h''} → 400 invalid_request naming the authenticate by request, not established")
}

// exchange writes env on rs and reads the next frame, under its own deadline.
func exchange(rs *rawSession, env entity.Envelope) (entity.Envelope, uint, string, error) {
	var b bytes.Buffer
	if err := wire.WriteEnvelope(&b, env); err != nil {
		return entity.Envelope{}, 0, "", err
	}
	return exchangeFrame(rs, b.Bytes())
}

// exchangeFrame is exchange for a frame already encoded.
func exchangeFrame(rs *rawSession, frame []byte) (entity.Envelope, uint, string, error) {
	_ = rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := rs.sendData(frame); err != nil {
		return entity.Envelope{}, 0, "", err
	}
	resp, err := rs.readEnvelope()
	if err != nil {
		return entity.Envelope{}, 0, "", fmt.Errorf("no answer: %w", err)
	}
	st, code, _, err := extractStatusAndCode(resp)
	return resp, st, code, err
}

// expectAnswer reports, as an error, an answer that is not (st, code); an
// empty code accepts any.
func expectAnswer(rs *rawSession, env entity.Envelope, st uint, code, what string) error {
	_, gotSt, gotCode, err := exchange(rs, env)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if gotSt != st || (code != "" && gotCode != code) {
		return fmt.Errorf("%s: answered %d/%q, want %d/%q", what, gotSt, gotCode, st, code)
	}
	return nil
}

// withRootMember is env with one member of its root's data set to v (or
// deleted, for v == nil) — any shape, which go's own struct would never
// write. The root's signatures are left as they were, so they no longer
// match it; resign re-signs.
func withRootMember(env entity.Envelope, member string, v any) (entity.Envelope, error) {
	var m map[string]any
	if err := ecf.Decode(env.Root.Data, &m); err != nil {
		return entity.Envelope{}, err
	}
	if v == nil {
		delete(m, member)
	} else {
		m[member] = v
	}
	raw, err := ecf.Encode(m)
	if err != nil {
		return entity.Envelope{}, err
	}
	root, err := entity.NewEntity(env.Root.Type, cbor.RawMessage(raw))
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range env.Included {
		inc[h] = e
	}
	return entity.Envelope{Root: root, Included: inc}, nil
}

// resign replaces every signature over env's old root with a's own over its
// root: an honest request whose members are whatever the caller set. A
// signature over the old root is the one whose target nothing in the envelope
// is — a chain signature's target is a token the envelope carries.
func (a *carriedParty) resign(env entity.Envelope) (entity.Envelope, error) {
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil {
				if _, carried := env.Included[sd.Target]; !carried {
					continue
				}
			}
		}
		inc[h] = e
	}
	sig, err := signEntity(env.Root.ContentHash, a.kp, a.id)
	if err != nil {
		return entity.Envelope{}, err
	}
	inc[sig.ContentHash] = sig
	return entity.Envelope{Root: env.Root, Included: inc}, nil
}

// ownWith is a's honest get under its own grant, live, with one member set
// to v and signed again.
func (a *carriedParty) ownWith(member string, v any) (entity.Envelope, error) {
	exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
	env, err := a.request(a.token, a.included, &exp)
	if err != nil {
		return entity.Envelope{}, err
	}
	if member == "" {
		return env, nil
	}
	if env, err = withRootMember(env, member, v); err != nil {
		return entity.Envelope{}, err
	}
	return a.resign(env)
}

// child is a one-link delegation of a's grant by a: grants rewritten by
// edit, granted to grantee (a itself when zero; written as the all-zero hash
// when zeroGrantee), expiring at expiresAt (the parent's when nil). Every
// relative resource pattern is written absolute under the target, so the
// child means the same thing in whichever frame a peer reads a delegated
// link's patterns (keystone amend-probe's absolutize: the frame is not yet
// traced to the text, -18-a K-31-2).
func (a *carriedParty) child(edit func([]types.GrantEntry) []types.GrantEntry, zeroGrantee bool) (entity.Entity, map[hash.Hash]entity.Entity, error) {
	top, err := types.CapabilityTokenDataFromEntity(a.token)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	grants := make([]types.GrantEntry, 0, len(top.Grants))
	for _, g := range top.Grants {
		abs := func(ps []string) []string {
			out := make([]string, len(ps))
			for i, p := range ps {
				if !strings.HasPrefix(p, "/") {
					p = "/" + string(a.peer) + "/" + p
				}
				out[i] = p
			}
			return out
		}
		g.Resources = types.CapabilityScope{Include: abs(g.Resources.Include), Exclude: abs(g.Resources.Exclude)}
		grants = append(grants, g)
	}
	if edit != nil {
		grants = edit(grants)
	}
	p := a.token.ContentHash
	td := types.CapabilityTokenData{
		Grants: grants, Granter: types.SingleSigGranter(a.id.ContentHash), Grantee: a.id.ContentHash,
		Parent: &p, CreatedAt: uint64(time.Now().UnixMilli()) - 2000, ExpiresAt: top.ExpiresAt,
	}
	link, err := td.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	if zeroGrantee {
		var m map[string]any
		if err := ecf.Decode(link.Data, &m); err != nil {
			return entity.Entity{}, nil, err
		}
		m["grantee"] = cbor.ByteString(make([]byte, 33))
		raw, err := ecf.Encode(m)
		if err != nil {
			return entity.Entity{}, nil, err
		}
		if link, err = entity.NewEntity(link.Type, cbor.RawMessage(raw)); err != nil {
			return entity.Entity{}, nil, err
		}
	}
	sig, err := signEntity(link.ContentHash, a.kp, a.id)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range a.included {
		inc[h] = e
	}
	inc[link.ContentHash], inc[sig.ContentHash] = link, sig
	return link, inc, nil
}

// narrowedOps keeps a grant's catch-all entries with their operations
// narrowed to one that no handler implements: a get under it is out of scope.
func narrowedOps(gs []types.GrantEntry) []types.GrantEntry {
	var out []types.GrantEntry
	for _, g := range gs {
		for _, h := range g.Handlers.Include {
			if h == "*" {
				g.Operations = types.CapabilityScope{Include: []string{"amend-no-such-operation"}}
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// amendNarrowedPath is the one subtree, under the target, that
// narrowedResources leaves a child.
const amendNarrowedPath = "amend-probe/only/"

// narrowedResources keeps a grant's catch-all entries with their resources
// narrowed to one subtree of peer, written absolute as child writes every
// pattern, operations untouched: the root is outside it.
func narrowedResources(peer crypto.PeerID) func([]types.GrantEntry) []types.GrantEntry {
	return func(gs []types.GrantEntry) []types.GrantEntry {
		var out []types.GrantEntry
		for _, g := range gs {
			for _, h := range g.Handlers.Include {
				if h == "*" {
					g.Resources = types.CapabilityScope{Include: []string{"/" + string(peer) + "/" + amendNarrowedPath + "*"}}
					out = append(out, g)
					break
				}
			}
		}
		return out
	}
}

// connectExec is a connect EXECUTE on system/protocol/connect, bare.
func connectExec(op string) (entity.Envelope, error) {
	p, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(p)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "system/protocol/connect",
		Operation: op, Params: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, nil), nil
}

// authenticateExec is rs's own session authenticate as kp, its root's member
// set to v when member is not empty.
func authenticateExec(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID, member string, v any) (entity.Envelope, error) {
	env, err := protocol.CreateSessionAuthenticate(kp, remote, rs.ch.Name, rs.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
	if err != nil || member == "" {
		return env, err
	}
	return withRootMember(env, member, v)
}

// preEstablishment dials a fresh session and sends its first authenticate,
// built by build, and returns its answer (200: established).
func preEstablishment(addr string, build func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error)) (uint, string, error) {
	rs, err := dialRawSession(addr)
	if err != nil {
		return 0, "", err
	}
	defer rs.close()
	sh, err := rs.helloAndProof()
	if err != nil {
		return 0, "", err
	}
	kp, err := crypto.Generate()
	if err != nil {
		return 0, "", err
	}
	return rs.authenticate(kp, sh.PeerID, func(map[hash.Hash]entity.Entity, *types.SessionAuthenticateData) (entity.Envelope, error) {
		return build(rs, kp, sh.PeerID)
	})
}

// randomSignature is a system/signature over target filed under signer whose
// bytes are random: it verifies under no key.
func randomSignature(target, signer hash.Hash) (entity.Entity, error) {
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	return types.SignatureData{Target: target, Signer: signer, Signature: b}.ToEntity()
}

func runSessionAmend28(r *CheckRunner, addr string) {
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

	r.Run("session_amend_d1_authenticate_member_types", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		second, err := authenticateExec(a.rs, a.kp, a.peer, "", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, second, 409, "", "a second, well-typed authenticate"); err != nil {
			return undriven(err)
		}
		if second, err = authenticateExec(a.rs, a.kp, a.peer, "audience", uint64(1)); err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, second, 400, "invalid_request", "a second authenticate, audience: 1"); err != nil {
			return FailCheck(err.Error() + " — member types (step 1a) precede the established-state 409")
		}
		if st, code, err := preEstablishment(addr, func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error) {
			return authenticateExec(rs, kp, remote, "", nil)
		}); err != nil || st != 200 {
			return undriven(fmt.Errorf("a well-typed authenticate before establishment: answered %d/%q (%v), want 200", st, code, err))
		}
		st, code, err := preEstablishment(addr, func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error) {
			return authenticateExec(rs, kp, remote, "audience", uint64(1))
		})
		if err != nil {
			return FailCheck(fmt.Sprintf("an authenticate before establishment, audience: 1: %v — ending the session with no frame reads it as \"anything else\"; uri and operation identify it", err))
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("an authenticate before establishment, audience: 1: answered %d/%q, want 400 invalid_request (200 means the member was never judged)", st, code))
		}
		return PassCheck("audience: 1 is 400 invalid_request on a second authenticate (control 409) and before establishment (control established)")
	})

	r.Run("session_amend_d2_member_types_depth", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		control, err := a.ownWith("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 200, "", "the get"); err != nil {
			return undriven(err)
		}
		falseHash := cbor.ByteString(append([]byte{0x00}, bytes.Repeat([]byte{0xab}, 32)...))
		for _, c := range []struct {
			what   string
			member string
			v      any
		}{
			{"params = {}", "params", map[string]any{}},
			{"params whose content_hash does not bind", "params", map[string]any{"type": "primitive/any", "data": map[string]any{}, "content_hash": falseHash}},
			{"resource {targets: 5}", "resource", map[string]any{"targets": uint64(5)}},
			// G-K32-2: targets is required (§3.2, NTS §9.4a: no optional).
			{"resource {exclude: []}, no targets key", "resource", map[string]any{"exclude": []string{}}},
		} {
			env, err := a.ownWith(c.member, c.v)
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_request", c.what); err != nil {
				return FailCheck(err.Error() + " — member types types every member through its declared types (a 500 is the wrong class for a caller's bytes; a 403 or 200 means a later step read the malformed value)")
			}
		}
		return PassCheck("params = {}, a params whose hash does not bind, resource {targets: 5}, and resource with no targets key: each 400 invalid_request (control 200)")
	})

	r.Run("session_amend_d4_cause_major", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		key := func(b byte) cbor.ByteString {
			return cbor.ByteString(append([]byte{0x00}, bytes.Repeat([]byte{b}, 32)...))
		}
		notEntity := map[string]any{"type": uint64(5), "data": map[string]any{}, "content_hash": key(0x11)}
		strayRaw, _ := ecf.Encode(map[string]any{"n": uint64(1)})
		stray, err := entity.NewEntity("test/stray", cbor.RawMessage(strayRaw))
		if err != nil {
			return FailCheck(err.Error())
		}
		frame := func(extra map[any]any) ([]byte, error) {
			env, err := a.ownWith("", nil)
			if err != nil {
				return nil, err
			}
			inc := map[any]any{}
			for h, e := range env.Included {
				inc[cbor.ByteString(h.Bytes())] = e
			}
			for k, v := range extra {
				inc[k] = v
			}
			body, err := ecf.Encode(map[string]any{"root": env.Root, "included": inc})
			if err != nil {
				return nil, err
			}
			var b bytes.Buffer
			if err := wire.WriteFrame(&b, body); err != nil {
				return nil, err
			}
			return b.Bytes(), nil
		}
		rows := []struct {
			what    string
			extra   map[any]any
			code    string
			control bool
		}{
			{"the not-entity entry alone", map[any]any{key(0x01): notEntity}, "invalid_request", true},
			{"the mis-keyed entry alone", map[any]any{key(0x80): stray}, "hash_mismatch", true},
			{"both, the not-entity entry sorting first", map[any]any{key(0x01): notEntity, key(0x80): stray}, "invalid_request", false},
			{"both, the not-entity entry sorting last", map[any]any{key(0xfe): notEntity, key(0x80): stray}, "invalid_request", false},
		}
		for _, row := range rows {
			for i := 0; i < amendRepeat; i++ {
				f, err := frame(row.extra)
				if err != nil {
					return FailCheck(err.Error())
				}
				_, st, code, err := exchangeFrame(a.rs, f)
				if err == nil && (st != 400 || code != row.code) {
					err = fmt.Errorf("answered %d/%q, want 400/%q", st, code, row.code)
				}
				if err != nil {
					err = fmt.Errorf("%s, run %d of %d: %w", row.what, i+1, amendRepeat, err)
					if row.control {
						return undriven(err)
					}
					return FailCheck(err.Error() + " — the entity test runs over every entity before any key binding (cause-major), whatever the order")
				}
			}
		}
		return PassCheck(fmt.Sprintf("both causes, either order: 400 invalid_request on every one of %d runs each (controls: invalid_request, hash_mismatch)", amendRepeat))
	})

	r.Run("session_amend_d5_any_author_signature_suffices", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		other, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		otherID, err := other.IdentityEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		control, err := a.ownWith("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 200, "", "the honest get"); err != nil {
			return undriven(err)
		}
		own := func(env entity.Envelope) hash.Hash {
			for h, e := range env.Included {
				if e.Type != types.TypeSignature {
					continue
				}
				if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == env.Root.ContentHash {
					return h
				}
			}
			return hash.Hash{}
		}
		build := func(kind string, first bool) (entity.Envelope, error) {
			for tries := 0; tries < 4096; tries++ {
				env, err := a.ownWith("", nil)
				if err != nil {
					return entity.Envelope{}, err
				}
				var extra entity.Entity
				switch kind {
				case "forged by the author":
					extra, err = randomSignature(env.Root.ContentHash, a.id.ContentHash)
				case "forged by another signer":
					extra, err = randomSignature(env.Root.ContentHash, otherID.ContentHash)
				case "valid by another signer":
					extra, err = types.SignatureData{Target: env.Root.ContentHash, Signer: otherID.ContentHash,
						Signature: other.Sign(env.Root.ContentHash.Bytes())}.ToEntity()
				}
				if err != nil {
					return entity.Envelope{}, err
				}
				real := own(env)
				if (bytes.Compare(extra.ContentHash.Bytes(), real.Bytes()) < 0) != first {
					continue
				}
				env.Included[extra.ContentHash] = extra
				if kind != "forged by the author" {
					env.Included[otherID.ContentHash] = otherID
				}
				return env, nil
			}
			return entity.Envelope{}, fmt.Errorf("%w: could not grind the order", errOracleFixture)
		}
		for _, kind := range []string{"forged by the author", "forged by another signer", "valid by another signer"} {
			for _, first := range []bool{true, false} {
				pos := map[bool]string{true: "first", false: "last"}[first]
				for i := 0; i < amendRepeat; i++ {
					env, err := build(kind, first)
					if err != nil {
						return fixtureOutcome("session_amend_d5_any_author_signature_suffices", err)
					}
					if err := expectAnswer(a.rs, env, 200, "", fmt.Sprintf("an extra signature over the root %s, sorting %s, run %d of %d", kind, pos, i+1, amendRepeat)); err != nil {
						return FailCheck(err.Error() + " — any verifying signature by the author suffices; a 401 lets anyone on the path deny an honest request")
					}
				}
			}
		}
		return PassCheck(fmt.Sprintf("an extra signature over the root (forged by the author, forged or valid by another signer; first and last): 200 on every one of %d runs each", amendRepeat))
	})

	r.Run("session_amend_d6_connect_operation_is_bare", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		// The control is the session's bare renew. Each refusal below is that
		// renew with one authoring member added, so the member is its only
		// defect.
		if _, st, code, err := a.rs.renew(); err != nil || st != 200 {
			return undriven(fmt.Errorf("a bare renew: answered %d/%q (%v), want 200", st, code, err))
		}
		control, err := a.rs.bareRenew()
		if err != nil {
			return FailCheck(err.Error())
		}
		withAuthor, err := withRootMember(control, "author", cbor.ByteString(a.id.ContentHash.Bytes()))
		if err != nil {
			return FailCheck(err.Error())
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		signed, err := withRootMember(withAuthor, "audience", string(a.peer))
		if err == nil {
			signed, err = withRootMember(signed, "expires_at", exp)
		}
		if err == nil {
			signed.Included[a.id.ContentHash] = a.id
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		withCap, err := withRootMember(control, "capability", cbor.ByteString(a.token.ContentHash.Bytes()))
		if err != nil {
			return FailCheck(err.Error())
		}
		for h, e := range a.included {
			withCap.Included[h] = e
		}
		withCap.Included[a.token.ContentHash] = a.token
		for _, c := range []struct {
			what string
			env  entity.Envelope
			sign bool
		}{
			{"renew with author, unsigned", withAuthor, false},
			{"renew with author, audience, expires_at and its signature", signed, true},
			{"renew with the session's capability and its chain", withCap, false},
		} {
			// Each refusal gets its own request_id: they share a session.
			env, err := withRootMember(c.env, "request_id", protocol.NewRequestID())
			if err == nil && c.sign {
				env, err = a.resign(env)
			}
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_request", c.what); err != nil {
				return FailCheck(err.Error() + " — a connect operation is the session's own; served, an authored renew is answered as the carrier's")
			}
		}
		return PassCheck("renew with author, with author signed, with capability: each 400 invalid_request (control: bare renew 200)")
	})

	r.Run("session_amend_d7_once_on_connect", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		control, err := connectExec("amend-frobnicate")
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 501, "", "an unimplemented connect operation"); err != nil {
			return undriven(err)
		}
		unimpl, err := connectExec("amend-frobnicate")
		if err == nil {
			unimpl, err = withRootMember(unimpl, "once", true)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, unimpl, 501, "unsupported_operation", "once: true on an unimplemented connect operation"); err != nil {
			return FailCheck(err.Error() + " — operation-existence comes first at §4.7 step 4")
		}
		second, err := authenticateExec(a.rs, a.kp, a.peer, "once", true)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, second, 409, "", "once: true on a second authenticate"); err != nil {
			return FailCheck(err.Error() + " — the established-state 409 precedes once at step 4")
		}
		renew, err := a.rs.bareRenew()
		if err == nil {
			renew, err = withRootMember(renew, "once", true)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		// 0.8.3.40: once is no longer a core member. On a connect EXECUTE it
		// is unknown and ignored (§2.10), so renew is served; until then
		// step 4 refused it 400 (D-7).
		if _, st, code, err := a.rs.renewExchange(renew); err != nil || st != 200 {
			if err == nil {
				err = fmt.Errorf("once: true on renew: answered %d/%q, want 200", st, code)
			}
			return FailCheck(err.Error() + " — since 0.8.3.40 once is an unknown member, ignored; a 400 is the withdrawn D-7 refusal")
		}
		// G-K32-1: the same two with author and expires_at added, as keystone
		// sends them. Step 4 judges them, and it follows 501 and 409.
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		authored := func(env entity.Envelope) (entity.Envelope, error) {
			env, err := withRootMember(env, "author", cbor.ByteString(a.id.ContentHash.Bytes()))
			if err == nil {
				env, err = withRootMember(env, "expires_at", exp)
			}
			return env, err
		}
		if unimpl, err = authored(unimpl); err == nil {
			unimpl, err = withRootMember(unimpl, "request_id", protocol.NewRequestID())
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, unimpl, 501, "unsupported_operation", "once: true, author and expires_at on an unimplemented connect operation"); err != nil {
			return FailCheck(err.Error() + " — §6.5's connect branch precedes the address gate; author is judged at step 4, after 501")
		}
		if second, err = authored(second); err == nil {
			second, err = withRootMember(second, "request_id", protocol.NewRequestID())
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, second, 409, "", "once: true, author and expires_at on a second authenticate"); err != nil {
			return FailCheck(err.Error() + " — the established-state 409 precedes step 4")
		}
		return PassCheck("once: true — unimplemented connect operation 501, second authenticate 409, renew served 200 (once ignored); with author and expires_at added, still 501 and 409")
	})

	r.Run("session_amend_d8_refusal_reads_no_request_id", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		strayRaw, _ := ecf.Encode("d8")
		stray, err := entity.NewEntity("test/stray", cbor.RawMessage(strayRaw))
		if err != nil {
			return FailCheck(err.Error())
		}
		misKey := cbor.ByteString(append([]byte{0x00}, bytes.Repeat([]byte{0x80}, 32)...))
		try := func(what string, rid any) (string, error) {
			env, err := a.ownWith("request_id", rid)
			if err != nil {
				return "", err
			}
			inc := map[any]any{misKey: stray}
			for h, e := range env.Included {
				inc[cbor.ByteString(h.Bytes())] = e
			}
			body, err := ecf.Encode(map[string]any{"root": env.Root, "included": inc})
			if err != nil {
				return "", err
			}
			var b bytes.Buffer
			if err := wire.WriteFrame(&b, body); err != nil {
				return "", err
			}
			resp, st, code, err := exchangeFrame(a.rs, b.Bytes())
			if err != nil {
				return "", fmt.Errorf("%s: %w", what, err)
			}
			if st != 400 || code != "hash_mismatch" {
				return "", fmt.Errorf("%s: answered %d/%q, want 400 hash_mismatch", what, st, code)
			}
			var m map[string]any
			if err := ecf.Decode(resp.Root.Data, &m); err != nil {
				return "", fmt.Errorf("%s: the refusal's data does not decode: %w", what, err)
			}
			v, present := m["request_id"]
			if !present {
				return "", fmt.Errorf("%s: the refusal carries no request_id (§3.3: it is a required string)", what)
			}
			s, isText := v.(string)
			if !isText {
				return "", fmt.Errorf("%s: the refusal's request_id is %#v, not a string", what, v)
			}
			return s, nil
		}
		if _, err := try("with a request_id", protocol.NewRequestID()); err != nil {
			return undriven(err)
		}
		for _, c := range []struct {
			what string
			rid  any
		}{{"with no request_id", nil}, {"with request_id: 7", uint64(7)}} {
			got, err := try(c.what, c.rid)
			if err != nil {
				return FailCheck(err.Error())
			}
			if got != "" {
				return FailCheck(fmt.Sprintf("%s: the refusal carries request_id %q, want \"\"", c.what, got))
			}
		}
		return PassCheck("no request_id, and request_id: 7: each refused 400 hash_mismatch carrying request_id \"\"")
	})

	r.Run("session_amend_d9_extension_member_not_core_typed", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		forged := func(member string, v any) (entity.Envelope, error) {
			env, err := a.ownWith(member, v)
			if err != nil {
				return entity.Envelope{}, err
			}
			return withForgedSignature(env, a.id)
		}
		control, err := forged("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 401, "", "the get, signature forged"); err != nil {
			return undriven(err)
		}
		env, err := forged("x_amend_unknown_member", uint64(5))
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, env, 401, "", "x_amend_unknown_member: 5, signature forged"); err != nil {
			return FailCheck(err.Error() + " — a member §3.2 does not declare is the extension's to judge, after the order; never a core member-types 400")
		}
		env, err = forged("deliver_token", uint64(5))
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, env, 400, "invalid_request", "deliver_token: 5, signature forged"); err != nil {
			return FailCheck(err.Error() + " — deliver_token is a §3.2 member (0.8.4.11), judged at member types ahead of the signature (-C Am. 9 row 66)")
		}
		return PassCheck("an undefined member under a forged signature: 401; deliver_token: 5 under the same: 400 invalid_request at member types (control 401)")
	})

	r.Run("session_amend_d10_absent_resource_checked_on_its_prefix", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		root := map[string]any{"targets": []string{""}}
		// listing is the answer's status and code, and on a 200 its count.
		listing := func(env entity.Envelope, what string) (uint, string, uint64, error) {
			resp, st, code, err := exchange(a.rs, env)
			if err != nil || st != 200 {
				return st, code, 0, err
			}
			_, _, rd, err := extractStatusAndCode(resp)
			var res entity.Entity
			var l types.ListingData
			if err == nil {
				err = ecf.Decode(rd.Result, &res)
			}
			if err == nil {
				err = ecf.Decode(res.Data, &l)
			}
			if err != nil {
				return st, code, 0, fmt.Errorf("%s: the 200 is not a listing: %w", what, err)
			}
			return st, code, l.Count, nil
		}
		named, err := a.ownWith("resource", root)
		if err != nil {
			return FailCheck(err.Error())
		}
		nst, ncode, ncount, err := listing(named, "targets: [\"\"] under the session grant")
		if err != nil || nst != 200 {
			return undriven(fmt.Errorf("targets: [\"\"] under the session grant: answered %d/%q (%v), want 200", nst, ncode, err))
		}
		absent, err := a.ownWith("resource", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		ast, acode, acount, err := listing(absent, "no resource under the session grant")
		if err != nil {
			return FailCheck(err.Error())
		}
		if ast != 200 || acount != ncount {
			return FailCheck(fmt.Sprintf("no resource under the session grant: answered %d/%q count %d, want 200 count %d — a grant that covers the root named covers it absent", ast, acode, acount, ncount))
		}
		leaf, inc, err := a.child(narrowedResources(a.peer), false)
		if err != nil {
			return FailCheck("the narrowed child: " + err.Error())
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		underChild := func(v any) (entity.Envelope, error) {
			env, err := a.request(leaf, inc, &exp)
			if err == nil {
				env, err = withRootMember(env, "resource", v)
			}
			if err != nil {
				return entity.Envelope{}, err
			}
			return a.resign(env)
		}
		inScope, err := underChild(map[string]any{"targets": []string{"/" + string(a.peer) + "/" + amendNarrowedPath + "x"}})
		if err != nil {
			return FailCheck(err.Error())
		}
		if _, st, code, err := exchange(a.rs, inScope); err != nil || st == 403 || st >= 500 {
			return undriven(fmt.Errorf("a get inside the narrowed child's subtree: answered %d/%q (%v), want a non-authority answer", st, code, err))
		}
		if named, err = underChild(root); err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, named, 403, "capability_denied", "targets: [\"\"] under a child narrowed to "+amendNarrowedPath+"*"); err != nil {
			return undriven(err)
		}
		if absent, err = underChild(nil); err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, absent, 403, "capability_denied", "no resource under the same child"); err != nil {
			return FailCheck(err.Error() + " — the absent case is checked on its prefix, the root, as naming it is; a 200 listing answers one intent two ways")
		}
		return PassCheck(fmt.Sprintf("no resource answers as targets: [\"\"]: 200 count %d under the session grant, 403 capability_denied under a narrowed child", ncount))
	})

	r.Run("session_amend_d11_stated_minimums_member_types", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		control, err := a.ownWith("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 200, "", "the get"); err != nil {
			return undriven(err)
		}
		P := "/" + string(a.peer) + "/system/type/system/peer"
		self, err := a.ownWith("resource", map[string]any{"targets": []string{P}, "exclude": []string{P}})
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, self, 400, "path_required", "targets: [P], exclude: [P]"); err != nil {
			return FailCheck(err.Error() + " — the self-excluded resource is well-typed and stays §3.3's path_required")
		}
		for _, c := range []struct {
			what   string
			member string
			v      any
		}{
			{"resource {targets: []}", "resource", map[string]any{"targets": []string{}}},
			{"request_id: \"\"", "request_id", ""},
		} {
			env, err := a.ownWith(c.member, c.v)
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_request", c.what); err != nil {
				return FailCheck(err.Error() + " — a minimum §3.2 states is member types; over an empty list the scope check evaluates nothing")
			}
		}
		return PassCheck("targets: [] and request_id: \"\": each 400 invalid_request; targets: [P], exclude: [P] still 400 path_required (control 200)")
	})

	r.Run("session_amend_d12_malformed_hash_wins", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		strayRaw, _ := ecf.Encode(map[string]any{"n": uint64(12)})
		stray, err := entity.NewEntity("test/stray", cbor.RawMessage(strayRaw))
		if err != nil {
			return FailCheck(err.Error())
		}
		// 0x7e is a one-byte format code nobody runs; 0x00 is SHA-256, which
		// every peer runs, here at the wrong width. Keys sort by their
		// encoding, so the shorter sorts first.
		unsupported := cbor.ByteString(append([]byte{0x7e}, make([]byte, 5)...))
		long := cbor.ByteString(append([]byte{0x00}, make([]byte, 7)...))
		short := cbor.ByteString([]byte{0x00, 0x01})
		frame := func(keys ...cbor.ByteString) ([]byte, error) {
			env, err := a.ownWith("", nil)
			if err != nil {
				return nil, err
			}
			inc := map[any]any{}
			for h, e := range env.Included {
				inc[cbor.ByteString(h.Bytes())] = e
			}
			for _, k := range keys {
				inc[k] = stray
			}
			body, err := ecf.Encode(map[string]any{"root": env.Root, "included": inc})
			if err != nil {
				return nil, err
			}
			var b bytes.Buffer
			if err := wire.WriteFrame(&b, body); err != nil {
				return nil, err
			}
			return b.Bytes(), nil
		}
		rows := []struct {
			what    string
			keys    []cbor.ByteString
			code    string
			control bool
		}{
			{"the unsupported key alone", []cbor.ByteString{unsupported}, "unsupported_content_hash_format", true},
			{"both, the unsupported key sorting first", []cbor.ByteString{unsupported, long}, "invalid_request", false},
			{"both, the malformed key sorting first", []cbor.ByteString{unsupported, short}, "invalid_request", false},
		}
		for _, row := range rows {
			for i := 0; i < amendRepeat; i++ {
				f, err := frame(row.keys...)
				if err != nil {
					return FailCheck(err.Error())
				}
				_, st, code, err := exchangeFrame(a.rs, f)
				if err == nil && (st != 400 || code != row.code) {
					err = fmt.Errorf("answered %d/%q, want 400/%q", st, code, row.code)
				}
				if err != nil {
					err = fmt.Errorf("%s, run %d of %d: %w", row.what, i+1, amendRepeat, err)
					if row.control {
						return undriven(err)
					}
					return FailCheck(err.Error() + " — a malformed hash is malformed at every peer, whatever formats it runs, so it wins whatever the order")
				}
			}
		}
		return PassCheck(fmt.Sprintf("an unsupported and a malformed hash, either order: 400 invalid_request on every one of %d runs each (control: unsupported_content_hash_format)", amendRepeat))
	})

	r.Run("session_amend_d13_connect_carries_no_authoring_member", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		if _, st, code, err := a.rs.renew(); err != nil || st != 200 {
			return undriven(fmt.Errorf("a bare renew: answered %d/%q (%v), want 200", st, code, err))
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		for _, c := range []struct {
			what   string
			op     string
			member string
			v      any
			st     uint
			code   string
		}{
			{"an unimplemented connect operation carrying audience", "amend-frobnicate", "audience", string(a.peer), 501, "unsupported_operation"},
			{"renew carrying audience alone", "renew", "audience", string(a.peer), 400, "invalid_request"},
			{"renew carrying expires_at alone", "renew", "expires_at", exp, 400, "invalid_request"},
		} {
			// A renew here is the session's bare one plus the member, so the
			// member is its only defect.
			var env entity.Envelope
			var err error
			if c.op == "renew" {
				env, err = a.rs.bareRenew()
			} else {
				env, err = connectExec(c.op)
			}
			if err == nil {
				env, err = withRootMember(env, c.member, c.v)
			}
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, c.st, c.code, c.what); err != nil {
				return FailCheck(err.Error() + " — each of author, capability, audience and expires_at binds a request to an author; on a connect operation nobody signed it")
			}
		}
		return PassCheck("audience alone and expires_at alone on renew: each 400 invalid_request; on an unimplemented connect operation, 501 first (control: bare renew 200)")
	})

	r.Run("session_amend_d14_exclude_admitted", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		T := "system/type/system/peer"
		okRes := map[string]any{"targets": []string{T}, "exclude": []string{T + "/amend-none"}}
		badRes := map[string]any{"targets": []string{T}, "exclude": []string{amendBadTarget}}
		good, err := a.ownWith("resource", okRes)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, good, 200, "", "the get with an admissible exclude"); err != nil {
			return undriven(err)
		}
		bad, err := a.ownWith("resource", badRes)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, bad, 400, "invalid_path", "the same get, exclude "+amendBadTarget); err != nil {
			return FailCheck(err.Error() + " — admission admits every path the caller writes in resource; path_required tells a caller who supplied a resource to supply one")
		}
		leaf, inc, err := a.child(narrowedOps, false)
		if err != nil {
			return FailCheck("the narrowed child: " + err.Error())
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		underChild := func(v any) (entity.Envelope, error) {
			env, err := a.request(leaf, inc, &exp)
			if err == nil {
				env, err = withRootMember(env, "resource", v)
			}
			if err != nil {
				return entity.Envelope{}, err
			}
			return a.resign(env)
		}
		scope, err := underChild(okRes)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, scope, 403, "capability_denied", "an admissible exclude under a child whose operations exclude get"); err != nil {
			return undriven(err)
		}
		if bad, err = underChild(badRes); err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, bad, 400, "invalid_path", "the same child, exclude "+amendBadTarget); err != nil {
			return FailCheck(err.Error() + " — admission precedes scope, for exclude as for targets")
		}
		return PassCheck("exclude " + amendBadTarget + ": 400 invalid_path in scope (control 200) and out of scope (control 403)")
	})

	r.Run("session_amend_f128_resource_admission_first", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		badTargets := map[string]any{"targets": []string{amendBadTarget}}
		bad, err := a.ownWith("resource", badTargets)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, bad, 400, "invalid_path", "the get with target "+amendBadTarget); err != nil {
			return undriven(err)
		}
		leaf, inc, err := a.child(narrowedOps, false)
		if err != nil {
			return FailCheck("the narrowed child: " + err.Error())
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		underChild := func(member string, v any) (entity.Envelope, error) {
			env, err := a.request(leaf, inc, &exp)
			if err != nil || member == "" {
				return env, err
			}
			if env, err = withRootMember(env, member, v); err != nil {
				return entity.Envelope{}, err
			}
			return a.resign(env)
		}
		scope, err := underChild("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, scope, 403, "capability_denied", "the get under a child whose operations exclude it"); err != nil {
			return undriven(err)
		}
		if bad, err = underChild("resource", badTargets); err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, bad, 400, "invalid_path", "the same child, target "+amendBadTarget); err != nil {
			return FailCheck(err.Error() + " — resource admission precedes scope")
		}
		noHandler := "entity://" + string(a.peer) + "/amend-probe/no-handler"
		nh, err := a.ownWith("uri", noHandler)
		if err != nil {
			return FailCheck(err.Error())
		}
		// A peer that registers a catch-all has no unregistered path (§3.3
		// total-handler exception, 0.8.2.8): the control lands in a handler and
		// answers a domain 404 or a 501. The arm is then unconstructible, not
		// failed — admission is still driven at that path, and the row says the
		// handler-resolution half was not distinguished (py's P-1, rust's R-18-3).
		_, nhSt, nhCode, err := exchange(a.rs, nh)
		if err != nil {
			return undriven(fmt.Errorf("a get at a path with no handler: %w", err))
		}
		totalHandler := false
		switch {
		case nhSt == 404 && nhCode == "handler_not_found":
		case (nhSt == 404 && nhCode != "") || nhSt == 501:
			totalHandler = true
		default:
			return undriven(fmt.Errorf("a get at a path with no handler: answered %d/%q, want 404/handler_not_found", nhSt, nhCode))
		}
		nh, err = withRootMember(nh, "resource", badTargets)
		if err == nil {
			nh, err = withRootMember(nh, "request_id", protocol.NewRequestID())
		}
		if err == nil {
			nh, err = a.resign(nh)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, nh, 400, "invalid_path", "the same path, target "+amendBadTarget); err != nil {
			return FailCheck(err.Error() + " — resource admission precedes handler resolution (CORE-TREE-PATH-FLEX-1: one answer)")
		}
		if totalHandler {
			return PassCheck(fmt.Sprintf("target %s: 400 invalid_path out of scope (control 403); the no-handler control answered %d/%q — the peer registers a catch-all (§3.3 total-handler exception, 0.8.2.8), so admission was driven at that path but not told apart from handler resolution", amendBadTarget, nhSt, nhCode))
		}
		return PassCheck("target " + amendBadTarget + ": 400 invalid_path out of scope (control 403) and with no handler (control 404)")
	})

	r.Run("session_amend_f135_zero_grantee_401", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		for _, zero := range []bool{false, true} {
			leaf, inc, err := a.child(nil, zero)
			if err != nil {
				return FailCheck(err.Error())
			}
			env, err := a.request(leaf, inc, &exp)
			if err != nil {
				return FailCheck(err.Error())
			}
			if !zero {
				if err := expectAnswer(a.rs, env, 200, "", "the get under a child granted to the author"); err != nil {
					return undriven(err)
				}
				continue
			}
			_, st, code, err := exchange(a.rs, env)
			if err != nil {
				return FailCheck("the get under a child granted to the zero hash: " + err.Error())
			}
			if st != 401 {
				return FailCheck(fmt.Sprintf("the get under a child granted to the zero hash: answered %d/%q, want 401 — the zero hash is never a valid content hash (§3.9), so it is no well-formed grantee", st, code))
			}
			return PassCheck(fmt.Sprintf("a child granted to the zero hash: 401 %s (control 200)", code))
		}
		return FailCheck("unreachable")
	})

	r.Run("session_amend_f159_any_link_signature_suffices", func() CheckOutcome {
		a, out, ok := party()
		if !ok {
			return out
		}
		defer a.rs.close()
		top, err := types.CapabilityTokenDataFromEntity(a.token)
		if err != nil {
			return FailCheck(err.Error())
		}
		rootGranter, single := top.Granter.SingleHash()
		if !single {
			return FailCheck("the session grant's granter is not a single identity, so the root arm is not driven")
		}
		exp := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		leaf, inc, err := a.child(nil, false)
		if err != nil {
			return FailCheck(err.Error())
		}
		control, err := a.request(leaf, inc, &exp)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 200, "", "the get under a one-link child"); err != nil {
			return undriven(err)
		}
		// signedBy is the hash of the signature in inc over target by signer.
		signedBy := func(inc map[hash.Hash]entity.Entity, target, signer hash.Hash) (hash.Hash, bool) {
			for h, e := range inc {
				if e.Type != types.TypeSignature {
					continue
				}
				if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == target && sd.Signer == signer {
					return h, true
				}
			}
			return hash.Hash{}, false
		}
		build := func(overRoot bool, kind string, first bool) (entity.Envelope, error) {
			// Over the link, the real signature is fresh on every try, so the
			// order is a coin flip. Over the root it is the session's, fixed
			// for the row: a root signature whose hash sits near either end
			// leaves one order rare, and 4096 tries failed about one run in
			// two thousand (py's gate, 2026-12-01). Grind longer there, on
			// one child: only the extra signature needs to vary.
			budget := 4096
			var leaf entity.Entity
			var inc map[hash.Hash]entity.Entity
			if overRoot {
				budget = 1 << 18
			}
			for tries := 0; tries < budget; tries++ {
				if !overRoot || tries == 0 {
					var err error
					if leaf, inc, err = a.child(nil, false); err != nil {
						return entity.Envelope{}, err
					}
				}
				target, granter := leaf.ContentHash, a.id.ContentHash
				if overRoot {
					target, granter = a.token.ContentHash, rootGranter
				}
				real, ok := signedBy(inc, target, granter)
				if !ok {
					return entity.Envelope{}, fmt.Errorf("the chain carries no signature over %s by its granter", target)
				}
				var extra, otherID entity.Entity
				var err error
				switch kind {
				case "forged by its granter":
					extra, err = randomSignature(target, granter)
				case "valid by another signer":
					// A fresh other signer per try: a valid ed25519 signature
					// is deterministic, and the root's own never changes, so
					// one signer would give one hash and one order.
					other, gerr := crypto.Generate()
					if gerr != nil {
						return entity.Envelope{}, gerr
					}
					if otherID, err = other.IdentityEntity(); err == nil {
						extra, err = types.SignatureData{Target: target, Signer: otherID.ContentHash,
							Signature: other.Sign(target.Bytes())}.ToEntity()
					}
				}
				if err != nil {
					return entity.Envelope{}, err
				}
				if (bytes.Compare(extra.ContentHash.Bytes(), real.Bytes()) < 0) != first {
					continue
				}
				inc[extra.ContentHash] = extra
				if kind == "valid by another signer" {
					inc[otherID.ContentHash] = otherID
				}
				return a.request(leaf, inc, &exp)
			}
			grind := fmt.Errorf("%w: could not grind the order", errOracleFixture)
			return entity.Envelope{}, fmt.Errorf("%w (%d tries, over the root %v, %s, first %v)", grind, budget, overRoot, kind, first)
		}
		for _, overRoot := range []bool{false, true} {
			where := map[bool]string{false: "the link", true: "the root"}[overRoot]
			for _, kind := range []string{"forged by its granter", "valid by another signer"} {
				for _, first := range []bool{true, false} {
					pos := map[bool]string{true: "first", false: "last"}[first]
					for i := 0; i < amendRepeat; i++ {
						env, err := build(overRoot, kind, first)
						if err != nil {
							return fixtureOutcome("session_amend_f159_any_link_signature_suffices", err)
						}
						if err := expectAnswer(a.rs, env, 200, "", fmt.Sprintf("an extra signature over %s %s, sorting %s, run %d of %d", where, kind, pos, i+1, amendRepeat)); err != nil {
							return FailCheck(err.Error() + " — any verifying signature by a link's granter suffices; a refusal lets anyone who can add to included deny an honest chain")
						}
					}
				}
			}
		}
		return PassCheck(fmt.Sprintf("an extra signature over the link or the root (forged by its granter, valid by another signer; first and last): 200 on every one of %d runs each (control 200)", amendRepeat))
	})

	// withGrantToken authenticates with grant {token: tok}, or with no grant
	// for tok == nil.
	// grantTokenAuth builds an authenticate whose grant is {token: tok}, or
	// with no grant for tok == nil.
	grantTokenAuth := func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID, tok []byte) (entity.Envelope, error) {
		{
			if tok == nil {
				return authenticateExec(rs, kp, remote, "", nil)
			}
			ad := map[string]any{
				"peer_id": string(kp.PeerID()), "public_key": kp.PublicKeyBytes(), "key_type": crypto.KeyTypeString(kp.KeyType),
				"protocols": []string{"entity-core/1.0"}, "timestamp": uint64(time.Now().UnixMilli()),
				"hash_formats": protocol.DefaultAdvertisedHashFormats(), "key_types": protocol.DefaultAdvertisedKeyTypes(),
				"grant": map[string]any{"token": cbor.ByteString(tok)},
			}
			raw, err := ecf.Encode(ad)
			if err != nil {
				return entity.Envelope{}, err
			}
			params, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeAuthenticate, cbor.RawMessage(raw))
			if err != nil {
				return entity.Envelope{}, err
			}
			return sessionAuthEnvelopeDeclaring(remote, params, params.ContentHash, types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], kp)
		}
	}
	withGrantToken := func(tok []byte) (uint, string, error) {
		return preEstablishment(addr, func(rs *rawSession, kp crypto.Keypair, remote crypto.PeerID) (entity.Envelope, error) {
			return grantTokenAuth(rs, kp, remote, tok)
		})
	}
	r.Run("session_zero_authenticate_grant_token_establishes", func() CheckOutcome {
		if st, code, err := withGrantToken(nil); err != nil || st != 200 {
			return undriven(fmt.Errorf("an authenticate with no grant: answered %d/%q (%v), want 200", st, code, err))
		}
		st, code, err := withGrantToken(make([]byte, hash.ZeroHashWireSize))
		if err != nil {
			return FailCheck("grant {token: ZERO_HASH}: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("grant {token: ZERO_HASH}: answered %d/%q, want 200 — nothing at authenticate resolves grant.token, so a well-formed hash naming nothing is refused nowhere (§9.1, CSF-14); a 400 over-refuses", st, code))
		}
		return PassCheck("grant {token: ZERO_HASH}: established (control: no grant establishes)")
	})
	r.Run("session_malformed_authenticate_grant_token_400", func() CheckOutcome {
		if st, code, err := withGrantToken(nil); err != nil || st != 200 {
			return undriven(fmt.Errorf("an authenticate with no grant: answered %d/%q (%v), want 200", st, code, err))
		}
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck("grant {token: h''}: " + err.Error())
		}
		defer rs.close()
		sh, err := rs.helloAndProof()
		if err != nil {
			return FailCheck("grant {token: h''}: " + err.Error())
		}
		kp, _ := crypto.Generate()
		auth, err := grantTokenAuth(rs, kp, sh.PeerID, []byte{})
		if err == nil {
			err = rs.sendFrame(auth)
		}
		var resp entity.Envelope
		if err == nil {
			resp, err = rs.readEnvelope()
		}
		var (
			st   uint
			code string
			rd   types.ExecuteResponseData
		)
		if err == nil {
			st, code, rd, err = extractStatusAndCode(resp)
		}
		if err != nil {
			return FailCheck("grant {token: h''}: " + err.Error())
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("grant {token: h''}: answered %d/%q, want 400 invalid_request — an empty byte string is not a system/hash that decodes, and under -41-A Z1 it is not the zero hash", st, code))
		}
		if want := protocol.RequestName(auth); rd.Request != want {
			what := "not the authenticate's envelope name"
			if rd.Request == (hash.Hash{}) {
				what = "nothing"
			}
			return FailCheck(fmt.Sprintf("grant {token: h''}: 400 invalid_request naming %s, %s; want it named by request = the authenticate's envelope name (core PROPOSAL-POST-0.8.3.42-A DRAFT 3 P5: a hash in params is judged where its operation reads it, §4.7 step 1a or 4, and named)", rd.Request, what))
		}
		return PassCheck("grant {token: h''}: 400 invalid_request naming the authenticate (control: no grant establishes)")
	})
}
