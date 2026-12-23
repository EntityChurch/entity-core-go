package identity

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/crypto"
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
func confinedKeys(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index) map[hash.Hash]bool {
	return confinedKeysCtx(context.Background(), cs, li, self, ix)
}

// confinedKeysCtx is confinedKeys with the anchor's K-of-N under ctx, for the
// resolver's read (DRAFT 11 item 29).
func confinedKeysCtx(ctx context.Context, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index) map[hash.Hash]bool {
	anchor, ok := agentAnchor(cs, li, self)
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
			top := c.Data.Attesting == anchor && attestation.VerifiedAsAt(ctx, cs, li, ix, c, anchor, 0)
			sub := set[c.Data.Attesting] && attestation.VerifySpecificSigner(cs, li, c.Hash, c.Data.Attesting)
			if top || sub {
				set[c.Data.Attested] = true
				grew = true
			}
		}
	}
	return set
}

// confinementRefuses is §3.6 step 4a, §9.2's MUST as part of the verdict
// (repair set §7.7, ruled after cut D on py A-PY-09a-2): a statement under
// system/identity/public/ whose entitled signers include a confined key does
// not verify. The entitled signers are the counted ones, never every
// signature that sits beside it. A revocation is exempt: it is never refused
// on arrival (§7.4) and counts only when it verifies.
//
// It is a step of identityVerifyLink, so every link of a walked chain is
// asked it: a refused statement that still authorized the cert below it
// would carry a confined key's authority onto public/ one hop removed. Until
// cut E go asked it of the top-level statement only, beside the verifier at
// each operation and at arrival.
func confinementRefuses(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, attHash hash.Hash, a types.AttestationData) bool {
	return confinementRefusesRead(nowRead(), cs, li, self, ix, attHash, a)
}

// confinementRefusesRead is step 4a for reader rd, its K-of-N under rd.ctx.
func confinementRefusesRead(rd holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, attHash hash.Hash, a types.AttestationData) bool {
	if a.Kind() == types.KindRevocation || ix == nil || !underPublic(cs, li, attHash, a) {
		return false
	}
	set := confinedKeysCtx(rd.ctx, cs, li, self, ix)
	if len(set) == 0 {
		return false
	}
	for _, s := range ix.EntitledSigners(a, nil) {
		if set[s] {
			return true
		}
	}
	return false
}

// underPublic is whether a statement's tier is system/identity/public/: the
// tree first, where the statement itself is bound, then its tier's cert —
// a lifecycle event's tier is its target's (§5.3 same_tier_path), and a cert
// bound nowhere is placed by its mode (boundPublic).
func underPublic(cs store.ContentStore, li store.LocationIndex, attHash hash.Hash, a types.AttestationData) bool {
	if at, ok := li.Get(publicCertPath(attHash)); ok && at == attHash {
		return true
	}
	if at, ok := li.Get(internalCertPath(attHash)); ok && at == attHash {
		return false
	}
	tierHash := attHash
	if a.Kind() != types.KindIdentityCert {
		var common struct {
			TargetCert hash.Hash `cbor:"target_cert"`
		}
		if types.DecodeProperties(a.Properties, &common) != nil || common.TargetCert.IsZero() {
			return false
		}
		ref, err := loadAttestationRef(cs, common.TargetCert)
		if err != nil {
			return false
		}
		tierHash, a = ref.Hash, ref.Data
		if a.Kind() != types.KindIdentityCert {
			return false
		}
	}
	var props types.IdentityCertProperties
	if types.DecodeProperties(a.Properties, &props) != nil {
		return false
	}
	return boundPublic(li, tierHash, props.Mode)
}
