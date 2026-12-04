package capability

import (
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// MintedFor is core §1.4 PD-2's provenance test, as -I amends it: capEnt is a
// credential minter minted for grantee. Its leaf grantee is grantee, its chain
// verifies (signatures, linkage, attenuation) to a root whose granter is
// minter, and that root is a SINGLE-signature root (E3/F66: a K-of-N root
// merely including minter is not minter's sole authority).
//
// It reads no clock and no marker (-A: VerifyChainAsSender). What the credential covers, and whether it
// is unexpired and unrevoked, are minter's to decide when it is presented
// there (-I I1).
//
// included must carry the chain's links, their signatures, and the identities
// they name (grantee's among them).
func MintedFor(capEnt entity.Entity, included map[hash.Hash]entity.Entity, minter crypto.PeerID, grantee hash.Hash) bool {
	capData, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil || grantee.IsZero() || capData.Grantee != grantee {
		return false
	}
	if err := VerifyChainAsSender(capEnt, included, minter); err != nil {
		return false
	}
	chain, err := CollectAuthorityChain(capEnt, IncludedResolver(included))
	if err != nil || len(chain) == 0 {
		return false
	}
	rootData, err := types.CapabilityTokenDataFromEntity(chain[len(chain)-1])
	if err != nil {
		return false
	}
	return !rootData.Granter.IsMulti()
}
