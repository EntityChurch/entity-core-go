package validate

// connect:renew is signed (core PROPOSAL-POST-0.8.4-E DRAFT 2 E1, §4.6): its
// params are a system/protocol/connect/renew naming the handshake token it
// replaces — the one the granter last delivered to the renewer's identity, or
// ZERO_HASH when it has delivered none — and its included carries the
// renewer's system/peer, one session-proof with role "renew" whose
// declarations is the params' content hash, and the signature over the proof.
//
// Every sender in this oracle builds its renew through buildRenew, so a
// refusal row changes exactly one member and the rest stay honest. The kernel
// has its own builder (protocol.CreateSessionRenew);
// TestBuildRenewAgreesWithTheKernel pins the two to one encoding.

import (
	"fmt"
	"sync"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// renewRef is what every E1 row and every signed renew cites.
const renewRef = "PROPOSAL-POST-0.8.4-E DRAFT 2 E1 and Amendment 1, ENTITY-CORE-PROTOCOL §4.6 (renew is proved as authenticate is), §4.7 step 4, §4.2"

// renewParts is one connect:renew, every member the granter checks named.
// The zero value of each knob is the honest value.
type renewParts struct {
	signer    crypto.Keypair // proves possession; its identity rides in included
	proofPeer string         // the proof's peer_id; "" → the signer's
	role      string         // the proof's role; "" → "renew"
	channel   string         // the binding the proof names
	binding   []byte         // the session binding value the proof binds
	replaces  hash.Hash      // the zero Hash is ZERO_HASH: nothing delivered
	format    byte           // the session's active content_hash_format
	// declarations, when set, replaces the params' content hash in the proof.
	declarations *hash.Hash
	// proofless sends the typed params with no proof, signature or identity.
	proofless bool
	// params, when set, replaces the renew params; the proof's declarations
	// still name its content hash, so the proof is honest over what it carries.
	params *entity.Entity
}

// buildRenew is a connect:renew EXECUTE from p: no author, no capability.
// After negotiation everything authored crosses under the session's active
// format; the identity entity is the floor's (§4.5a 1a), as the kernel's.
func buildRenew(p renewParts) (entity.Envelope, error) {
	format := p.format
	if format == 0 {
		format = hash.AlgorithmSHA256
	}
	params, err := types.RenewData{Replaces: p.replaces}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	if p.params != nil {
		params = *p.params
	}
	inc := map[hash.Hash]entity.Entity{}
	if !p.proofless {
		identity, err := p.signer.IdentityEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		role, peerID, decl := p.role, p.proofPeer, params.ContentHash
		if role == "" {
			role = types.SessionRoleRenew
		}
		if peerID == "" {
			peerID = string(p.signer.PeerID())
		}
		if p.declarations != nil {
			decl = *p.declarations
		}
		proof, err := types.SessionProofData{Role: role, PeerID: peerID, Channel: p.channel,
			Declarations: decl, Binding: p.binding}.ToEntityFormat(format)
		if err != nil {
			return entity.Envelope{}, err
		}
		sig, err := types.SignatureData{Target: proof.ContentHash, Signer: identity.ContentHash,
			Signature: p.signer.Sign(proof.ContentHash.Bytes())}.ToEntityFormat(format)
		if err != nil {
			return entity.Envelope{}, err
		}
		inc[identity.ContentHash], inc[proof.ContentHash], inc[sig.ContentHash] = identity, proof, sig
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "system/protocol/connect",
		Operation: "renew", Params: cbor.RawMessage(raw)}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	if len(inc) == 0 {
		inc = nil
	}
	return entity.NewEnvelope(exec, inc), nil
}

// unsignedRenewEnvelope is the pre-E1 renew: params an empty primitive/any,
// no proof. Since E1 a granter refuses it: its params are not a renew, which
// -E Amendment 1 answers 400 invalid_request at §4.7 step 4, before the proof
// steps. It stays the carrier only where the row's refusal precedes the
// handler — a
// frame-level or wrapper-level defect (a non-canonical frame, a nesting past
// the bound, an envelope key, a root member a connect operation never
// carries), every one of which §4.7 judges before connect:renew's params and
// proof — and
// in session_renew_unsigned_401, where it is the input.
func unsignedRenewEnvelope() (entity.Envelope, error) {
	p, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(p)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "system/protocol/connect",
		Operation: "renew", Params: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, nil), nil
}

// preAuthRenew is a well-formed signed renew sent before authenticate: kp
// holds nothing from this granter, so it names ZERO_HASH, and with no format
// negotiated it is authored under the floor. Every member is honest, so the
// only thing left wrong with it is that the session is not established.
func preAuthRenew(rs *rawSession, kp crypto.Keypair) (entity.Envelope, error) {
	return buildRenew(renewParts{signer: kp, channel: rs.ch.Name, binding: rs.binding[:], format: hash.AlgorithmSHA256})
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

// deliveredKey names one granter's record for one remote identity.
type deliveredKey struct {
	granter  crypto.PeerID
	identity hash.Hash
}

// lastDelivered is the harness's own copy of what each granter last delivered
// to each identity the harness drives (-E E1: "the granter keeps, for each
// remote identity, the content hash of the handshake token it last
// delivered"). Every session of one identity reads it, so a client whose
// token another of the harness's sessions replaced can name the current one,
// as a real client with several sessions does.
var (
	lastDeliveredMu sync.Mutex
	lastDelivered   = map[deliveredKey]hash.Hash{}
)

func noteDelivered(granter crypto.PeerID, identity, token hash.Hash) {
	if granter == "" || identity.IsZero() || token.IsZero() {
		return
	}
	lastDeliveredMu.Lock()
	lastDelivered[deliveredKey{granter, identity}] = token
	lastDeliveredMu.Unlock()
}

func lastDeliveredTo(granter crypto.PeerID, identity hash.Hash) (hash.Hash, bool) {
	lastDeliveredMu.Lock()
	defer lastDeliveredMu.Unlock()
	h, ok := lastDelivered[deliveredKey{granter, identity}]
	return h, ok
}

// identityHashOf is kp's floor-authored identity hash, the one its proof's
// signature names and the granter keys its record by.
func identityHashOf(kp crypto.Keypair) hash.Hash {
	id, err := kp.IdentityEntity()
	if err != nil {
		return hash.Hash{}
	}
	return id.ContentHash
}

// --- rawSession: the established session's own renew ---

// noteAuthenticated records what an honest authenticate as kp delivered: the
// identity this session runs as and the token the granter last delivered to
// it, which the session's next renew names.
func (r *rawSession) noteAuthenticated(kp crypto.Keypair, resp entity.Envelope) {
	r.kp, r.authed, r.authResp = kp, true, resp
	r.adoptGrant(resp)
}

// adoptGrant takes the token a 200 authenticate or renew delivered as the one
// the granter last delivered to this session's identity.
func (r *rawSession) adoptGrant(resp entity.Envelope) {
	if tok, _, ok := responseGrantToken(resp); ok {
		r.delivered = tok
		noteDelivered(r.hello.PeerID, identityHashOf(r.kp), tok)
	}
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

// renewParts is this session's honest renew: signed by the identity it
// authenticated as, over this session's binding and channel, naming the token
// the granter last delivered to it.
func (r *rawSession) renewParts() renewParts {
	return renewParts{signer: r.kp, channel: r.ch.Name, binding: r.binding[:], replaces: r.delivered, format: r.activeFormat()}
}

// signedRenew is renewParts built. It needs an honest authenticate first.
func (r *rawSession) signedRenew() (entity.Envelope, error) {
	if !r.authed {
		return entity.Envelope{}, fmt.Errorf("%w: a signed renew needs the session's authenticate first (-E E1)", errOracleFixture)
	}
	return buildRenew(r.renewParts())
}

// renewExchange sends env on the session and reads its answer; a 200 is
// adopted, so the session's next renew names the token it delivered.
func (r *rawSession) renewExchange(env entity.Envelope) (entity.Envelope, uint, string, error) {
	resp, st, code, err := exchange(r, env)
	if err == nil && st == 200 {
		r.adoptGrant(resp)
	}
	return resp, st, code, err
}

// renew sends the session's own signed renew and adopts what it delivers.
func (r *rawSession) renew() (entity.Envelope, uint, string, error) {
	env, err := r.signedRenew()
	if err != nil {
		return entity.Envelope{}, 0, "", err
	}
	return r.renewExchange(env)
}
