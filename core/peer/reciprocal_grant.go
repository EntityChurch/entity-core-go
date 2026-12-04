package peer

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"

	"go.entitychurch.org/entity-core-go/core/entity"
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

// recordIssuance writes a root's issuance record (core -K K3, §5.1) in this
// peer's own store, for a root the peer mints outside any handler request.
func (p *Peer) recordIssuance(root entity.Entity) error {
	if p == nil || p.store == nil || p.locationIndex == nil {
		return fmt.Errorf("%w: issuance record: peer has no store", ecerrors.ErrStorage)
	}
	return capability.RecordIssuance(p.store, p.locationIndex.Set, root)
}
