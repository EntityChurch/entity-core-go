package peer

import (
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// peerIDOfKey resolves a key's system/peer entity hash to its peer_id, from
// the content store. ok=false when the entity is not held or does not decode.
func (p *Peer) peerIDOfKey(key hash.Hash) (crypto.PeerID, bool) {
	ent, ok := p.store.Get(key)
	if !ok || ent.Type != types.TypePeer {
		return "", false
	}
	pd, err := types.PeerDataFromEntity(ent)
	if err != nil {
		return "", false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return "", false
	}
	pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	return pid, err == nil
}

// sessionsWithKey returns this peer's established connections whose
// authenticated remote peer is key.
func (p *Peer) sessionsWithKey(key hash.Hash) []*Connection {
	pid, ok := p.peerIDOfKey(key)
	if !ok {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*Connection
	for _, c := range p.connections {
		if cs := c.ConnState(); cs != nil && cs.Completed && cs.RemotePeerID == pid {
			out = append(out, c)
		}
	}
	return out
}

// endSessionsWithKey ends every session with a key whose revocation, or a
// deny entry without `before`, was just bound here (core rev 4 S-9). A key
// revoked mid-session authenticates nothing more on that session than on a
// new one. Closed outside the peer lock: Close re-enters removeConnection.
func (p *Peer) endSessionsWithKey(key hash.Hash) {
	for _, c := range p.sessionsWithKey(key) {
		p.debugf("S-9: ending session with revoked key %s", c.ConnState().RemotePeerID)
		_ = c.Close()
	}
}
