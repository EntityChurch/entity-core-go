package peer

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// reciprocalCapEntity is the capability token a grant frame built by
// protocol.BuildReentryGrantEnvelope names in its root, resolved out of
// included by that hash — never chosen by type, so a builder change that puts
// a second token there cannot register the wrong one as the wieldable cap.
func reciprocalCapEntity(grantEnv entity.Envelope) (entity.Entity, bool) {
	token, err := protocol.ReentryGrantToken(grantEnv)
	if err != nil {
		return entity.Entity{}, false
	}
	ent, ok := grantEnv.Included[token]
	return ent, ok && ent.Type == types.TypeCapToken && ent.ContentHash == token
}

// handshakeGrantFor is the grant this peer delivers to remoteIdentity when it
// dials out (S-4's session grant, and the pre-session §6.5 reciprocal grant),
// under the one per-remote slot the dialed half writes too: the slot's token
// when §4.2's reuse rule hands it back, else a fresh mint that is recorded
// (-K K3), revokes the token it replaces (-P), and becomes what the slot
// names. Until -P every dial minted a new token and named it nowhere, so
// CAP-4's withdrawal (revoke the token delivered to the remote) could not
// find any of them, and each stayed live — forever, absent ttl_ms.
func (p *Peer) handshakeGrantFor(remotePeerID crypto.PeerID, remoteIdentity hash.Hash, grants []types.GrantEntry, lifetime *uint64, format byte) (entity.Envelope, entity.Entity, error) {
	if p == nil || p.store == nil || p.locationIndex == nil {
		return entity.Envelope{}, entity.Entity{}, fmt.Errorf("%w: handshake grant: peer has no store", ecerrors.ErrStorage)
	}
	localIdentity, err := p.keypair.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, entity.Entity{}, err
	}
	// Core -39-B B1 (§4.2): the slot both halves write is held from this read
	// to the write that names the new token (protocol.LockSessionSlot).
	defer protocol.LockSessionSlot(string(p.keypair.PeerID()), remoteIdentity)()
	now := capability.FreshnessNow()
	capEnt, sigEnt, prev, reuse := protocol.ReusableHandshakeToken(p.store, p.locationIndex, p.keypair.PeerID(), localIdentity, remoteIdentity, grants, lifetime, format, now)
	if reuse {
		env, err := protocol.ReentryGrantEnvelopeFor(capEnt, sigEnt, localIdentity, format)
		return env, capEnt, err
	}
	env, err := protocol.BuildReentryGrantEnvelope(p.keypair, remoteIdentity, grants, format, lifetime)
	if err != nil {
		return entity.Envelope{}, entity.Entity{}, err
	}
	capEnt, ok := reciprocalCapEntity(env)
	if !ok {
		return entity.Envelope{}, entity.Entity{}, fmt.Errorf("handshake grant: the frame names no token")
	}
	sigEnt, ok = ownSignatureIn(env.Included, localIdentity, capEnt.ContentHash)
	if !ok {
		return entity.Envelope{}, entity.Entity{}, fmt.Errorf("handshake grant: the frame carries no signature of ours over its token")
	}
	// Core -K K3: recorded before it leaves, or it is not sent — this peer
	// would refuse it when presented. §4.2 "in the same step" (arch -29-h,
	// which holds at both ends): a mint that fails leaves this peer as it
	// was, so every binding below is put back on failure, and the replaced
	// token is revoked last, so a failed mint never narrows the remote's
	// authority. protocol.MintUndo says why.
	undo := protocol.NewMintUndo(p.locationIndex)
	fail := func(err error) (entity.Envelope, entity.Entity, error) {
		undo.Rollback()
		return entity.Envelope{}, entity.Entity{}, err
	}
	if err := capability.RecordIssuance(p.store, undo.Bind(p.locationIndex.Set), capEnt); err != nil {
		return fail(err)
	}
	if _, err := p.store.Put(capEnt); err != nil {
		return fail(fmt.Errorf("%w: handshake grant: store token: %v", ecerrors.ErrStorage, err))
	}
	// Kept at this peer's own pointer through system/signature:keep, so the
	// reuse rule (§3.5's read recipe at the pointer) can hand it back.
	if _, err := handler.Keep(p.store, p.locationIndex, undo.Bind(p.locationIndex.Set), sigEnt, localIdentity); err != nil {
		return fail(fmt.Errorf("%w: handshake grant: keep its signature: %v", ecerrors.ErrStorage, err))
	}
	expiresAt := uint64(0)
	if tok, err := types.CapabilityTokenDataFromEntity(capEnt); err == nil && tok.ExpiresAt != nil {
		expiresAt = *tok.ExpiresAt
	}
	undo.Snapshot(types.SessionPath(string(p.keypair.PeerID()), remoteIdentity))
	if _, err := protocol.WriteMintedSession(p.store, p.locationIndex, string(p.keypair.PeerID()), string(remotePeerID), nil, remoteIdentity, capEnt, now, expiresAt); err != nil {
		return fail(fmt.Errorf("%w: handshake grant: record it in the session slot: %v", ecerrors.ErrStorage, err))
	}
	// Revokes by the slot (prev): sound while the slot names every live
	// recorded handshake token for this remote, which the rollback above
	// keeps true.
	if err := protocol.RevokeReplacedHandshakeToken(p.store, p.locationIndex, p.locationIndex.Set, prev, capEnt.ContentHash, now); err != nil {
		return fail(err)
	}
	return env, capEnt, nil
}

// ownSignatureIn is this peer's signature over target among included, by
// §3.5's read recipe.
func ownSignatureIn(included map[hash.Hash]entity.Entity, localIdentity entity.Entity, target hash.Hash) (entity.Entity, bool) {
	for _, e := range included {
		if e.Type == types.TypeSignature && capability.IsSignatureBy(e, localIdentity, target) {
			return e, true
		}
	}
	return entity.Entity{}, false
}
