package peer

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// IssuedRootsFor names every unrevoked root this peer issued to identity and
// holds, an expired one included — through its issuance record, or as the
// root of a chain a stored authority entry carrying minted_under rests on
// (an entry at one of capability.AuthorityHomes, -F F14), so a
// dropped record hides nothing a remote built under it — handshake tokens
// from either end, renewals, and request's mints alike (core -F F3 as
// Amendment 1 §10.2 widened it, Amendment 3 F10, F11 and Amendment 5 F14
// restated it, §6.2
// *Withdrawal reaches live connections*). It reads no clock. It is what a
// peer operator withdrawing or narrowing identity revokes after the policy
// write. A non-nil error means a record or a stored authority entry could
// not be judged: the naming is incomplete. The roots returned are still every
// one it could judge, and a withdrawal revokes them and is not complete until
// the entry is repaired or removed.
func (p *Peer) IssuedRootsFor(identity hash.Hash) ([]hash.Hash, error) {
	return capability.IssuedRootsFor(p.store, p.locationIndex, identity)
}
