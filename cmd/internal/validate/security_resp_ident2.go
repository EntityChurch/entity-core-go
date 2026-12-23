package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowRespIdent2 = "refusal_to_another_author_carries_the_responders_identity"
	respIdent2Ref = "ENTITY-CORE-PROTOCOL §3.3 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.2, section 9.3 and its row RESP-IDENT-2 (section 9.7): M2 binds every response that carries request and answers a request whose author is not the session's peer, the 202 and every refusal from member types on, §5.2; a refusal judged before member types, the drain's 503 session_closing among them, is the session's peer's own and outside M2 (Am. 2 section 10.1) — as RESP-IDENT-1, the carried request's chain failing (a link signature tampered) → 403 capability_denied carrying request; its included holds the identity entity whose derived peer_id is audience and whose content hash is the response signature's signer, and the response verifies under it. Arm b (-M Am. 2 section 10.5, R-M5): a member that does not have its declared type (params a text string, not an entity), refused at member types, the earliest refusal M2 binds → 400 invalid_request carrying request, the same identity. Control: RESP-IDENT-1's control"
)

// probeRespIdent2 is -M Am. 1 section 9.7's RESP-IDENT-2 with Am. 2 section 10.5's arm b:
// a refusal of a request authored by a second identity on the harness's one
// session carries the responder's identity. Arm a refuses at the chain (§5.5),
// arm b at member types (§5.2's first step), the earliest refusal M2 binds;
// the drain's 503 session_closing, before it, is outside M2 (Am. 2 section 10.1) and
// no arm drives it.
func probeRespIdent2(client *PeerClient) CheckOutcome {
	other, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	otherID, err := other.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	conn := client.CapEntity().ContentHash
	l0, l0Sig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: []types.GrantEntry{validChainCaps(nil, 1)[0].grant}, Granter: types.SingleSigGranter(identity.ContentHash),
		Grantee: otherID.ContentHash, Parent: &conn, CreatedAt: nextSelfChainCreatedAt(now), ExpiresAt: &exp,
	}, client.Keypair(), identity)
	if err != nil {
		return FailCheck("mint: " + err.Error())
	}
	// The link's signature with one signature byte flipped: it still names l0
	// and its signer, and verifies under nothing.
	sd, err := types.SignatureDataFromEntity(l0Sig)
	if err != nil {
		return FailCheck("decode the link's signature: " + err.Error())
	}
	sd.Signature = append([]byte(nil), sd.Signature...)
	sd.Signature[0] ^= 0xff
	tampered, err := sd.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}

	// build authors a tree get as author (signed by kp), carrying linkSig as
	// the link's signature; mistype puts params as a text string, which is no
	// entity (§3.2 declares it core/entity): refused at member types. The
	// request_id still decodes, so the refusal is routed back to this wait.
	build := func(kp crypto.Keypair, author entity.Entity, capRef hash.Hash, linkSig entity.Entity, mistype bool) (entity.Envelope, error) {
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return entity.Envelope{}, err
		}
		rawParams, err := ecf.Encode(params)
		if err != nil {
			return entity.Envelope{}, err
		}
		ed := types.ExecuteData{
			RequestID: client.NextRequestID(), URI: serverTreeURI(client), Operation: "get", Params: rawParams,
			Author: author.ContentHash, Capability: capRef, Resource: admitResource(),
			Audience: string(client.RemotePeerID()), ExpiresAt: protocol.RequestDeadline(capability.FreshnessNow()),
		}
		root, err := ed.ToEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		if mistype {
			var m map[string]cbor.RawMessage
			if err := ecf.Decode(root.Data, &m); err != nil {
				return entity.Envelope{}, err
			}
			m["params"] = cbor.RawMessage{0x61, 'x'}
			raw, err := ecf.Encode(m)
			if err != nil {
				return entity.Envelope{}, err
			}
			if root, err = entity.NewEntityFormat(root.ContentHash.Algorithm, types.TypeExecute, cbor.RawMessage(raw)); err != nil {
				return entity.Envelope{}, err
			}
		}
		// Signed directly, not through signEntity: a key signEntity records
		// is routed onto its own session by SendRawEnvelope, where it IS the
		// session's peer and M2 does not apply.
		sig, err := types.SignatureData{Target: root.ContentHash, Signer: author.ContentHash, Signature: kp.Sign(root.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		inc := map[hash.Hash]entity.Entity{author.ContentHash: author, sig.ContentHash: sig, identity.ContentHash: identity,
			l0.ContentHash: l0, linkSig.ContentHash: linkSig, client.CapEntity().ContentHash: client.CapEntity()}
		for h, e := range client.AuthenticateIncluded() {
			inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
		}
		return entity.NewEnvelope(root, inc), nil
	}

	ctl, err := build(client.Keypair(), identity, conn, l0Sig, false)
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(ctl)
	if err != nil {
		return FailCheck("control (authored by the session's peer): no answer: " + err.Error())
	}
	if st, code, _, err := extractStatusAndCode(resp); err != nil || st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control (authored by the session's peer): answered %d/%q (%v), want it admitted (%s)", st, code, err, respIdent2Ref))
	}

	for _, arm := range []struct {
		name    string
		linkSig entity.Entity
		mistype bool
		status  uint
		code    string
	}{
		{"arm a (a link signature tampered)", tampered, false, 403, "capability_denied"},
		{"arm b (params not an entity)", l0Sig, true, 400, "invalid_request"},
	} {
		env, err := build(other, otherID, l0.ContentHash, arm.linkSig, arm.mistype)
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck(arm.name + ": no answer: " + err.Error())
		}
		st, code, rd, err := extractStatusAndCode(resp)
		if err != nil || st != arm.status || code != arm.code {
			return FailCheck(fmt.Sprintf("%s: answered %d/%q (%v), want %d %s — the row is not driven (%s)", arm.name, st, code, err, arm.status, arm.code, respIdent2Ref))
		}
		name := protocol.RequestName(env)
		if rd.Request != name {
			return FailCheck(fmt.Sprintf("%s: the refusal's request is %s, want the envelope's name %s (%s)", arm.name, rd.Request, name, respIdent2Ref))
		}
		if why := responderIdentityCarried(resp, client.RemotePeerID(), name); why != "" {
			return FailCheck(fmt.Sprintf("%s: %s (%s)", arm.name, why, respIdent2Ref))
		}
	}
	return PassCheck("a 403 at the chain and a 400 at member types, each to a second author, carry request and the responder's identity entity (derives to audience, is the signature's signer, verifies it); control admitted")
}

// responderIdentityCarried is "" when resp's included holds one system/peer
// that derives to audience, whose content hash is a response signature's
// signer, and under which resp verifies naming request (-M Am. 1 section 9.3: all
// three of one candidate). Otherwise it says what is missing.
func responderIdentityCarried(resp entity.Envelope, audience crypto.PeerID, request hash.Hash) string {
	signers := map[hash.Hash]bool{}
	for _, e := range resp.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == resp.Root.ContentHash {
			signers[sd.Signer] = true
		}
	}
	derives := 0
	for _, e := range resp.Included {
		if e.Type != types.TypePeer || !derivesToPeer(e, string(audience)) {
			continue
		}
		derives++
		if !signers[e.ContentHash] {
			continue
		}
		if protocol.VerifyResponse(resp, e, request) == nil {
			return ""
		}
	}
	if derives == 0 {
		return fmt.Sprintf("the response's included (%d entities) holds no system/peer whose derived peer_id is audience %s", len(resp.Included), audience)
	}
	return "a carried system/peer derives to audience, but none is the response signature's signer and verifies it"
}
