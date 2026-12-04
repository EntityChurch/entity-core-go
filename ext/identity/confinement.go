package identity

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// confinedKeys is §9.2's set at this reader, as the identity repair set §7.1
// rules it: the keys attested by an identity-cert with function=controller
// that is not handle-bearing (companion item 60) — a four-key controller, a
// sub-controller, any top-level controller bound under internal/cert/ — and
// that verifies to the reader's own anchor (item 55): as the anchor's own
// statement, or as a sub-controller's under a key already in the set.
//
// Only the reader's own anchor counts: otherwise any quorum certifies a
// victim's handle key as its internal controller and has the victim's public
// statements refused. Liveness is not asked: an ended controller's key stays
// in the set (retired, recovered or revoked), so two readers either side of a
// retirement's arrival give one verdict. A three-key controller is the handle
// and is never in it. A reader holding no internal cert — a contact — has an
// empty set: §9.2 acts where the cert is held.
func confinedKeys(cs store.ContentStore, li store.LocationIndex, ix *attestation.Index) map[hash.Hash]bool {
	anchor, ok := agentAnchor(cs, li)
	if !ok || ix == nil {
		return nil
	}
	var certs []attestation.AttestationRef
	for _, h := range ix.FindByKind(types.KindIdentityCert) {
		ref, err := loadAttestationRef(cs, h)
		if err != nil {
			continue
		}
		var props types.IdentityCertProperties
		if types.DecodeProperties(ref.Data.Properties, &props) != nil || props.Function != types.FunctionController {
			continue
		}
		if handleBearing(cs, li, ref) {
			continue
		}
		certs = append(certs, ref)
	}
	set := map[hash.Hash]bool{}
	for grew := true; grew; {
		grew = false
		for _, c := range certs {
			if set[c.Data.Attested] {
				continue
			}
			top := c.Data.Attesting == anchor && attestation.VerifiedAs(cs, li, ix, c, anchor)
			sub := set[c.Data.Attesting] && attestation.VerifySpecificSigner(cs, li, c.Hash, c.Data.Attesting)
			if top || sub {
				set[c.Data.Attested] = true
				grew = true
			}
		}
	}
	return set
}

// confinementRefuses is §9.2's MUST (repair set §7.1): an attestation under
// system/identity/public/ whose entitled signers include a confined key is
// refused. The entitled signers are the counted ones, never every signature
// that sits beside it. A revocation is exempt here: it is never refused on
// arrival (§7.4) and counts only when it verifies.
func confinementRefuses(cs store.ContentStore, li store.LocationIndex, att *attestation.Handler, path string, a types.AttestationData) bool {
	_, bare := store.SplitNamespace(path)
	bare = strings.TrimPrefix(bare, "/")
	if !strings.HasPrefix(bare, "system/identity/public/") || a.Kind() == types.KindRevocation || att == nil {
		return false
	}
	set := confinedKeys(cs, li, att.Index())
	if len(set) == 0 {
		return false
	}
	for _, s := range att.EntitledSigners(a, nil) {
		if set[s] {
			return true
		}
	}
	return false
}
