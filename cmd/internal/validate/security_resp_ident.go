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
)

const (
	rowRespIdent = "response_to_another_author_carries_the_responders_identity"
	respIdentRef = "ENTITY-CORE-PROTOCOL §3.3, as core PROPOSAL-POST-0.8.4-M DRAFT 1 M2 and §6 row RESP-IDENT-1 state it — a request authored by an identity other than the session's peer, audience the peer under test → the response's included holds a system/peer whose derived peer_id is audience, and the response verifies under it. Control: the same request authored by the session's peer → admitted, no requirement on included"
)

// probeRespIdent is -M M2 at the responder: the harness authors as a second
// identity on its one session, holding a grant delegated to it.
func probeRespIdent(client *PeerClient) CheckOutcome {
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
	build := func(kp crypto.Keypair, author entity.Entity, capRef hash.Hash) (entity.Envelope, error) {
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
		// Signed directly, not through signEntity: a key signEntity records
		// is routed onto its own session by SendRawEnvelope, where it IS the
		// session's peer and M2 does not apply.
		sig, err := types.SignatureData{Target: root.ContentHash, Signer: author.ContentHash, Signature: kp.Sign(root.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		inc := map[hash.Hash]entity.Entity{author.ContentHash: author, sig.ContentHash: sig, identity.ContentHash: identity,
			l0.ContentHash: l0, l0Sig.ContentHash: l0Sig, client.CapEntity().ContentHash: client.CapEntity()}
		for h, e := range client.AuthenticateIncluded() {
			inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
		}
		return entity.NewEnvelope(root, inc), nil
	}
	send := func(env entity.Envelope) (entity.Envelope, CheckOutcome, bool) {
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return entity.Envelope{}, FailCheck("no answer: " + err.Error()), false
		}
		st, code, _, err := extractStatusAndCode(resp)
		if err != nil || st < 200 || st >= 300 {
			return entity.Envelope{}, FailCheck(fmt.Sprintf("answered %d/%q (%v), want it admitted", st, code, err)), false
		}
		return resp, CheckOutcome{}, true
	}
	ctl, err := build(client.Keypair(), identity, conn)
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if _, o, ok := send(ctl); !ok {
		return FailCheck("control (authored by the session's peer): " + o.message + " (" + respIdentRef + ")")
	}
	env, err := build(other, otherID, l0.ContentHash)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, o, ok := send(env)
	if !ok {
		return FailCheck("authored by a second identity: " + o.message + " — the row is not driven (" + respIdentRef + ")")
	}
	for _, e := range resp.Included {
		if e.Type != types.TypePeer {
			continue
		}
		pd, err := types.PeerDataFromEntity(e)
		if err != nil {
			continue
		}
		kt, ok := pd.KeyTypeByte()
		if !ok {
			continue
		}
		if pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt); err != nil || pid != client.RemotePeerID() {
			continue
		}
		if err := protocol.VerifyResponse(resp, e, protocol.RequestName(env)); err != nil {
			return FailCheck(fmt.Sprintf("the response carries the responder's system/peer and does not verify under it: %v (%s)", err, respIdentRef))
		}
		return PassCheck("a response to a second author carries the responder's system/peer, whose peer_id is audience, and verifies under it; control admitted")
	}
	return FailCheck(fmt.Sprintf("the response's included (%d entities) holds no system/peer whose derived peer_id is audience %s (%s)", len(resp.Included), client.RemotePeerID(), respIdentRef))
}
