package validate

// connect:renew is the session's own operation (ENTITY-CORE-PROTOCOL §4.4,
// §3.8): no author, no capability, no proof, and empty params — a
// primitive/any whose data is the empty map. Core -E Amendment 2 withdraws
// E1's signed renew with the rule it contained: a mint revokes nothing (core
// -F F1), so what a renew mints is the session peer's and reaches no other
// session (§4.0, -F F4). Every sender in this oracle builds the kernel's
// renew (protocol.CreateSessionRenew), so a row that adds one defect has
// exactly one.

import (
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// unsignedRenewEnvelope is a bare renew authored at the floor: the carrier
// for rows whose refusal precedes the handler (a frame-level or wrapper-level
// defect) and for a renew sent before a format is negotiated.
func unsignedRenewEnvelope() (entity.Envelope, error) {
	return protocol.CreateSessionRenew(hash.AlgorithmSHA256)
}

// preAuthRenew is a bare renew sent before authenticate: well-formed, so the
// only thing wrong with it is that the session is not established.
func preAuthRenew() (entity.Envelope, error) {
	return unsignedRenewEnvelope()
}

// responseGrantToken is the token a 200 authenticate or renew delivers: its
// result is a system/capability/grant whose token the response carries.
func responseGrantToken(resp entity.Envelope) (hash.Hash, entity.Entity, bool) {
	st, _, rd, err := extractStatusAndCode(resp)
	if err != nil || st != 200 {
		return hash.Hash{}, entity.Entity{}, false
	}
	var ge entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &ge) != nil || ge.Type != types.TypeCapGrant || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
		return hash.Hash{}, entity.Entity{}, false
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		return hash.Hash{}, entity.Entity{}, false
	}
	return g.Token, tok, true
}

// --- rawSession: the established session's own renew ---

// noteAuthenticated records what an honest authenticate as kp delivered: the
// identity this session runs as and the response that carries its grant.
func (r *rawSession) noteAuthenticated(kp crypto.Keypair, resp entity.Envelope) {
	r.kp, r.authed, r.authResp = kp, true, resp
}

// activeFormat is the content_hash_format this session negotiated: the first
// of the initiator's advertised formats the responder's hello lists (§4.5).
func (r *rawSession) activeFormat() byte {
	f, _, ok := protocol.NegotiateActiveHashFormat(protocol.DefaultAdvertisedHashFormats(), r.hello.Hello.HashFormats)
	if !ok {
		return hash.AlgorithmSHA256
	}
	return f
}

// bareRenew is this session's renew, authored under its active format: it
// crosses after negotiation (§4.5a item 1).
func (r *rawSession) bareRenew() (entity.Envelope, error) {
	return protocol.CreateSessionRenew(r.activeFormat())
}

// renewExchange sends env on the session and reads its answer.
func (r *rawSession) renewExchange(env entity.Envelope) (entity.Envelope, uint, string, error) {
	return exchange(r, env)
}

// renew sends the session's bare renew.
func (r *rawSession) renew() (entity.Envelope, uint, string, error) {
	env, err := r.bareRenew()
	if err != nil {
		return entity.Envelope{}, 0, "", err
	}
	return r.renewExchange(env)
}
