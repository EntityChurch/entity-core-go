package relay

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// WrapCarried builds the inner envelope an originator sends through relays
// to a destination that admits carried requests (RELAY v1.6 §3.1;
// EXTENSION-INBOX §2.4): its root is a system/inbox/carried the EXECUTE's
// author signs, naming the EXECUTE and the author's own deadline; its
// included is the EXECUTE, the EXECUTE's own included, and both signatures.
// kp and identity are the EXECUTE's author's. The result is the
// system/envelope entity a forward-request's envelope_inner names.
func WrapCarried(kp crypto.Keypair, identity entity.Entity, exec entity.Envelope, expiresAt uint64) (entity.Entity, error) {
	ed, err := types.ExecuteDataFromEntity(exec.Root)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("carried: decode EXECUTE: %w", err)
	}
	if ed.Author != identity.ContentHash {
		return entity.Entity{}, fmt.Errorf("carried: the EXECUTE's author is not the signer")
	}
	// A carried EXECUTE carries its own expires_at (EXTENSION-INBOX §2.4); an
	// admitting peer refuses one without it 400, and the refusal goes to its
	// deliver_to, not back to the carrier — so it is refused here, where the
	// author can see it.
	if ed.ExpiresAt == nil {
		return entity.Entity{}, fmt.Errorf("carried: the EXECUTE has no expires_at of its own (EXTENSION-INBOX §2.4)")
	}
	carried, err := types.InboxCarriedData{Audience: ed.Audience, ExpiresAt: expiresAt, Request: exec.Root.ContentHash}.ToEntity()
	if err != nil {
		return entity.Entity{}, err
	}
	sig, err := types.SignatureData{
		Target: carried.ContentHash,
		Signer: identity.ContentHash,

		Signature: kp.Sign(carried.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, err
	}
	inner := entity.NewEnvelope(carried, nil)
	for _, e := range exec.Included {
		inner.Include(e)
	}
	inner.Include(exec.Root)
	inner.Include(sig)
	return inner.ToEntity()
}
