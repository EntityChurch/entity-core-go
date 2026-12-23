package peer

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// IssuedRootsFor names every unrevoked root this peer issued to identity and
// holds, an expired one included — through its issuance record, or as the
// root of a chain any stored entry carrying minted_under rests on, so a
// dropped record hides nothing a remote built under it — handshake tokens
// from either end, renewals, and request's mints alike (core -F F3 as
// Amendment 1 §10.2 widened it and Amendment 3 F10, F11 restated it, §6.2
// *Withdrawal reaches live connections*). It reads no clock. It is what a
// peer operator withdrawing or narrowing identity revokes after the policy
// write. A non-nil error means a record could not be judged; the roots
// returned are still every one it could, and a withdrawal that stops there
// may leave a token live.
func (p *Peer) IssuedRootsFor(identity hash.Hash) ([]hash.Hash, error) {
	return capability.IssuedRootsFor(p.store, p.locationIndex, identity)
}
