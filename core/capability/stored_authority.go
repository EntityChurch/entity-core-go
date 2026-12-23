package capability

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// StoredAuthorityLive is the later use of authority a handler stored (§6.5
// *a handler that stores authority for later*), read from what it persisted:
// the capability held, every link of its chain held and a
// system/capability/token (-H H1, Amendment 2: a reader of a persisted chain
// tests the type exactly), every link in its interval on this peer's clock
// (S-8), no link revoked (§5.1), and its root's issuance record held (§5.5
// Root trust). nil means live. It is EXTENSION-COMPUTE's
// stored_authority_valid (the reactive re-evaluation proposal §3) and the
// subscription's liveness read alike.
//
// Every read goes through the checked channels, and a read that fails is not
// live: a failed marker or record read is never "not revoked" or "held" (core
// -K DRAFT 3 §3.3, Amendment 1 item 3). The error carries the code the failed
// check answers: a revocation is ecerrors.ErrCapabilityRevoked, a link outside
// its interval ErrCapabilityExpired / ErrCapabilityNotYetValid (from
// ChainValidity), a read that failed ecerrors.ErrStorage, and anything else
// ErrCapabilityDenied — a capability or chain not held, a link of another
// type, or a root with no issuance record.
func StoredAuthorityLive(cs store.ContentStore, li store.LocationIndex, capHash hash.Hash) error {
	if cs == nil || li == nil {
		return ecerrors.Storage("stored authority", fmt.Errorf("no store or tree to read it from"))
	}
	capEnt, ok, err := store.GetEntityChecked(cs, capHash)
	if err != nil {
		return ecerrors.Storage("stored capability read", err)
	}
	if !ok {
		return fmt.Errorf("%w: not held", ecerrors.ErrCapabilityDenied)
	}
	var readErr error
	chain, err := CollectAuthorityChain(capEnt, func(h hash.Hash) (entity.Entity, bool) {
		ent, ok, err := store.GetEntityChecked(cs, h)
		if err != nil && readErr == nil {
			readErr = err
		}
		return ent, ok && err == nil
	})
	if readErr != nil {
		return ecerrors.Storage("stored capability chain read", readErr)
	}
	if err != nil {
		return fmt.Errorf("%w: chain: %v", ecerrors.ErrCapabilityDenied, err)
	}
	links := make(map[hash.Hash]entity.Entity, len(chain))
	for _, l := range chain {
		if err := linkIsCapabilityToken(l); err != nil {
			return err
		}
		links[l.ContentHash] = l
	}
	if err := ChainValidity(capEnt, links); err != nil {
		return err
	}
	revoked, err := Revocation(capEnt, RevocationContext{ContentStore: cs, LocationIndex: li, Included: links})
	if err != nil {
		return ecerrors.Storage("revocation read", err)
	}
	if revoked {
		return ecerrors.ErrCapabilityRevoked
	}
	root := chain[len(chain)-1]
	got, held, err := store.GetChecked(store.DurableIndex(li), IssuancePathFor(root.ContentHash))
	if err != nil {
		return ecerrors.Storage("issuance record read", err)
	}
	if !held || got != root.ContentHash {
		return fmt.Errorf("%w: no issuance record of root %s", ecerrors.ErrCapabilityDenied, root.ContentHash)
	}
	return nil
}
