package validate

import (
	"bytes"
	"fmt"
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

// The 0.8.3.27 rows drive the placements the fold made (arch -16-d §3 G-H-2,
// carried proposal §9's DRAFT 8 rows, keystone -16-d §6) on whichever binding
// the run dials. F127 (a response's signature is the one over its root) is
// held by session_response_signed_names_its_request: VerifyResponse counts
// only a signature whose target is the response root. The sender row ({root}
// for an EXECUTE with no included entries) is go's encoder gate,
// TestDecodeFrameClosedWrapper; a peer under test originates no EXECUTE to
// this harness, so it has no wire row here.

// deepChainLinks is past the §4.10(b) default of 64 with room to spare, so a
// peer configured somewhat higher is still driven; one configured higher still
// is reported as not driven by the row's control, never as a pass.
const deepChainLinks = 200

func declareSessionFold27(r *CheckRunner) {
	r.Declare("session_fold_deadline_before_chain_depth", "ENTITY-CORE-PROTOCOL §5.2 (0.8.3.27) order (F123): a request whose chain exceeds the depth bound answers 400 chain_depth_exceeded while live, and 403 request_expired once expired — the deadline comes before every chain refusal, whatever its status")
	r.Declare("session_once_is_an_unknown_member", "ENTITY-CORE-PROTOCOL §2.10, §3.2 (0.8.3.40: once leaves the core): once: true on an authored EXECUTE is an unknown member and ignored — the request executes, and the same envelope again executes again; never 501 once_unsupported, never 409 duplicate_request_id")
	r.Declare("session_fold_response_never_answered", "ENTITY-CORE-PROTOCOL §3.3 (0.8.3.27), §4.11 (F125): a response frame that fails the receive boundary, and one that fails §3.3's tests, are discarded and nothing is written back — the next frame the peer sends answers the request that follows them")
	r.Declare("session_fold_member_types_before_signature", "ENTITY-CORE-PROTOCOL §5.2 (0.8.3.27) order (F126): an EXECUTE whose deliver_to, audience or uri does not have its declared type, under a signature that does not verify → 400 invalid_request naming the envelope, never 401")
	r.Declare("session_fold_unreferenced_miskeyed_entry_400", "ENTITY-CORE-PROTOCOL §1.8 (0.8.3.27), §5.2a (SA-PY-95: mechanism (b) withdrawn): an honest request carrying an extra included entry, referenced by nothing, whose key does not bind it → 400 hash_mismatch naming nothing")
	r.Declare("session_fold_authenticate_grant_is_a_record", "ENTITY-CORE-PROTOCOL §3.8 (0.8.3.27), §4.7 step 4, NTS §2.8 (keystone G-K30-2): an authenticate whose grant is the record {token} establishes; one whose grant is written as an entity envelope → 400 invalid_request")
}

// deepChain is a chain of n self-delegations by a under a.token: each link
// granted by a to a, carrying the token's grants and expiry, the last one the
// leaf a presents.
func (a *carriedParty) deepChain(n int) (entity.Entity, map[hash.Hash]entity.Entity, error) {
	top, err := types.CapabilityTokenDataFromEntity(a.token)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range a.included {
		inc[h] = e
	}
	parent := a.token
	now := uint64(time.Now().UnixMilli())
	for i := 0; i < n; i++ {
		p := parent.ContentHash
		td := types.CapabilityTokenData{
			Grants: top.Grants, Granter: types.SingleSigGranter(a.id.ContentHash), Grantee: a.id.ContentHash,
			Parent: &p, CreatedAt: now - 2000, ExpiresAt: top.ExpiresAt,
		}
		link, err := td.ToEntity()
		if err != nil {
			return entity.Entity{}, nil, err
		}
		sig, err := signEntity(link.ContentHash, a.kp, a.id)
		if err != nil {
			return entity.Entity{}, nil, err
		}
		inc[link.ContentHash], inc[sig.ContentHash] = link, sig
		parent = link
	}
	return parent, inc, nil
}

// reshaped is env with its root's data member set to v, re-signed by a key
// that is not the author's: a request no step after member types could pass.
func reshaped(env entity.Envelope, author entity.Entity, member string, v any) (entity.Envelope, error) {
	var m map[string]any
	if err := ecf.Decode(env.Root.Data, &m); err != nil {
		return entity.Envelope{}, err
	}
	m[member] = v
	raw, err := ecf.Encode(m)
	if err != nil {
		return entity.Envelope{}, err
	}
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(raw))
	if err != nil {
		return entity.Envelope{}, err
	}
	return withForgedSignature(entity.NewEnvelope(root, env.Included), author)
}

func runSessionFold27(r *CheckRunner, addr string) {
	ahead := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
	past := capability.FreshnessNow() - 2*capability.MaxSkewMs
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
	answer := func(rs *rawSession, env entity.Envelope) (entity.Envelope, uint, string, error) {
		_ = rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := rs.sendFrame(env); err != nil {
			return entity.Envelope{}, 0, "", err
		}
		resp, err := rs.readEnvelope()
		if err != nil {
			return entity.Envelope{}, 0, "", fmt.Errorf("no answer: %w", err)
		}
		st, code, _, err := extractStatusAndCode(resp)
		return resp, st, code, err
	}
	want := func(rs *rawSession, env entity.Envelope, wantSt uint, wantCode, what string) error {
		_, st, code, err := answer(rs, env)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if st != wantSt || (wantCode != "" && code != wantCode) {
			return fmt.Errorf("%s: answered %d/%q, want %d/%q", what, st, code, wantSt, wantCode)
		}
		return nil
	}

	r.Run("session_fold_deadline_before_chain_depth", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		leaf, inc, err := a.deepChain(deepChainLinks)
		if err != nil {
			return FailCheck("build the chain: " + err.Error())
		}
		// The control: the same chain, live, must reach the depth refusal,
		// or the expired request below proves nothing about the order.
		live, err := a.request(leaf, inc, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := want(a.rs, live, 400, "chain_depth_exceeded", fmt.Sprintf("a live request under a %d-link chain", deepChainLinks)); err != nil {
			return FailCheck(err.Error() + " — the control did not reach the depth bound, so the order is not driven")
		}
		expired, err := a.request(leaf, inc, &past)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := want(a.rs, expired, 403, "request_expired", "the same chain, expired"); err != nil {
			return FailCheck(err.Error())
		}
		return PassCheck("live: 400 chain_depth_exceeded; expired: 403 request_expired — the deadline precedes the chain")
	})
	r.Run("session_once_is_an_unknown_member", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.ownWith("once", true)
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, what := range []string{"once: true", "the same envelope again"} {
			if err := want(b.rs, env, 200, "", what); err != nil {
				return FailCheck(err.Error() + " — once is not a core member since 0.8.3.40: a 501 once_unsupported or a 409 is the withdrawn §4.2b")
			}
		}
		return PassCheck("200, then 200 again: once: true is ignored")
	})
	r.Run("session_fold_response_never_answered", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		// Its own session: if the peer does answer, those answers must not
		// reach the rows after this one.
		c, err := newCarriedPartyAs(addr, b.kp)
		if err != nil {
			return FailCheck("a session of its own: " + err.Error())
		}
		defer c.rs.close()
		rootEnt, err := types.ExecuteResponseData{RequestID: protocol.NewRequestID(), Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		rootMap := map[string]any{"type": rootEnt.Type, "data": rootEnt.Data, "content_hash": rootEnt.ContentHash}
		misKeyed, err := ecf.Encode(map[string]any{"root": rootMap, "included": map[any]any{cbor.ByteString(make([]byte, 33)): rootMap}})
		if err != nil {
			return FailCheck(err.Error())
		}
		var f bytes.Buffer
		if err := wire.WriteFrame(&f, misKeyed); err != nil {
			return FailCheck(err.Error())
		}
		_ = c.rs.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := c.rs.sendData(f.Bytes()); err != nil {
			return FailCheck(err.Error())
		}
		// Well-formed and bound, but signed by no one and naming nothing.
		if err := c.rs.sendFrame(entity.NewEnvelope(rootEnt, nil)); err != nil {
			return FailCheck(err.Error())
		}
		// The control (keystone G-K30-3): a reader that sees nothing would
		// pass "nothing came back", so the follow-up's own answer must be
		// the next frame read, through the same reader.
		follow, err := c.request(c.token, c.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		resp, st, code, err := answer(c.rs, follow)
		if err != nil {
			return FailCheck("the follow-up: " + err.Error())
		}
		if err := protocol.VerifyResponse(resp, c.hello.Identity, protocol.RequestName(follow)); err != nil {
			return FailCheck(fmt.Sprintf("the next frame (%d/%q) does not answer the follow-up — a response was answered: %v", st, code, err))
		}
		return PassCheck(fmt.Sprintf("both responses discarded; the next frame is the follow-up's %d, naming it", st))
	})
	r.Run("session_fold_member_types_before_signature", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		base, err := b.request(b.token, b.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, c := range []struct {
			member string
			v      any
		}{{"deliver_to", "inbox"}, {"audience", uint64(7)}, {"uri", uint64(7)}} {
			env, err := reshaped(base, b.id, c.member, c.v)
			if err != nil {
				return FailCheck(err.Error())
			}
			resp, st, code, err := answer(b.rs, env)
			if err != nil {
				return FailCheck(c.member + ": " + err.Error())
			}
			if st != 400 || code != "invalid_request" {
				return FailCheck(fmt.Sprintf("%s mistyped, signature forged: answered %d/%q, want 400 invalid_request — member types precede the signature", c.member, st, code))
			}
			if err := protocol.VerifyResponse(resp, b.hello.Identity, protocol.RequestName(env)); err != nil {
				return FailCheck(fmt.Sprintf("%s mistyped: the refusal does not name the envelope (F126: named): %v", c.member, err))
			}
		}
		return PassCheck("deliver_to, audience and uri mistyped: each 400 invalid_request, named, before the signature")
	})
	r.Run("session_fold_unreferenced_miskeyed_entry_400", func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		env, err := b.request(b.token, b.included, &ahead)
		if err != nil {
			return FailCheck(err.Error())
		}
		raw, err := ecf.Encode("unreferenced")
		if err != nil {
			return FailCheck(err.Error())
		}
		stray, err := entity.NewEntity("test/unreferenced", cbor.RawMessage(raw))
		if err != nil {
			return FailCheck(err.Error())
		}
		key := stray.ContentHash
		key.Digest[0] ^= 0xff
		env.Included[key] = stray
		resp, st, code, err := answer(b.rs, env)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 400 || code != "hash_mismatch" {
			return FailCheck(fmt.Sprintf("answered %d/%q, want 400 hash_mismatch: every key is bound at the receive boundary, referenced or not", st, code))
		}
		if rd, _ := types.ExecuteResponseDataFromEntity(resp.Root); !rd.Request.IsZero() {
			return FailCheck("the refusal names a request: a mis-keyed envelope names nothing")
		}
		return PassCheck("400 hash_mismatch, naming nothing")
	})
	r.Run("session_fold_authenticate_grant_is_a_record", func() CheckOutcome {
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		id, err := kp.IdentityEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		withGrant := func(asEnvelope bool) (uint, string, error) {
			rs, err := dialRawSession(addr)
			if err != nil {
				return 0, "", err
			}
			defer rs.close()
			sh, err := rs.helloAndProof()
			if err != nil {
				return 0, "", err
			}
			td := types.CapabilityTokenData{
				Grants:  []types.GrantEntry{validChainCaps(nil, 1)[0].grant},
				Granter: types.SingleSigGranter(id.ContentHash), Grantee: sh.Identity.ContentHash,
				CreatedAt: uint64(time.Now().UnixMilli()) - 2000,
			}
			tok, err := td.ToEntity()
			if err != nil {
				return 0, "", err
			}
			sig, err := signEntity(tok.ContentHash, kp, id)
			if err != nil {
				return 0, "", err
			}
			ad := map[string]any{
				"peer_id": string(kp.PeerID()), "public_key": kp.PublicKeyBytes(), "key_type": crypto.KeyTypeString(kp.KeyType),
				"protocols": []string{"entity-core/1.0"}, "timestamp": uint64(time.Now().UnixMilli()),
				"hash_formats": protocol.DefaultAdvertisedHashFormats(), "key_types": protocol.DefaultAdvertisedKeyTypes(),
				"grant": map[string]any{"token": tok.ContentHash},
			}
			if asEnvelope {
				ad["grant"] = map[string]any{"type": tok.Type, "data": tok.Data, "content_hash": tok.ContentHash}
			}
			raw, err := ecf.Encode(ad)
			if err != nil {
				return 0, "", err
			}
			params, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeAuthenticate, cbor.RawMessage(raw))
			if err != nil {
				return 0, "", err
			}
			env, err := sessionAuthEnvelopeDeclaring(sh.PeerID, params, params.ContentHash, types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], kp)
			if err != nil {
				return 0, "", err
			}
			env.Included[tok.ContentHash], env.Included[sig.ContentHash] = tok, sig
			return rs.authenticate(kp, sh.PeerID, func(map[hash.Hash]entity.Entity, *types.SessionAuthenticateData) (entity.Envelope, error) {
				return env, nil
			})
		}
		if st, code, err := withGrant(false); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("grant {token}: answered %d/%q (%v), want 200 — the conformant form must establish", st, code, err))
		}
		if st, code, err := withGrant(true); err != nil || st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("grant as an entity envelope: answered %d/%q (%v), want 400 invalid_request", st, code, err))
		}
		return PassCheck("grant {token} establishes; grant as an envelope is 400 invalid_request")
	})
}
