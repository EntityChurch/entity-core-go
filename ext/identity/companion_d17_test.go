package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// What companion DRAFT 17's two-peer rows found at go, held in-process. The
// in-process rows of DRAFTs 15 and 16 wrote every signature straight into the
// store, so the keeper — the only road a synced signature has — was never on
// their path. These test the keeper's input and the create's path directly;
// the wire rows (cmd/internal/validate/convergence_identity_d17.go) drive the
// arrival.

func containsHash(hs []hash.Hash, h hash.Hash) bool {
	for _, x := range hs {
		if x == h {
			return true
		}
	}
	return false
}

// A handoff's type names both keys (its dual signature): a sync that keeps
// only k0's never applies it, and item 54's entry never follows.
func TestCompanionD17_AHandoffKeepsBothHalvesOfItsDualSignature(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x80)
	k1 := s.k(0x82)
	_, ha := s.lifecycle(types.KindIdentityRotationHandoff, v.hk.id.ContentHash, k1.id.ContentHash, v.cert, nil)
	got := s.att.EntitledSigners(ha, nil)
	for _, want := range []hash.Hash{v.hk.id.ContentHash, k1.id.ContentHash} {
		if !containsHash(got, want) {
			t.Fatalf("a handoff's entitled signers %v omit %s; a sync keeps only what is entitled", got, want)
		}
	}
}

// A recovery's type names its quorum's current set, K of the cached publish's
// set (item 49: both anchors) and its attested key (item 54). After an update
// the two sets differ, and keeping the current one only refused every correct
// recovery at a contact.
func TestCompanionD17_ARecoveryKeepsBothAnchorsAndItsNewKey(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x84)
	n, w := s.k(0x86), s.k(0x87)
	s.update(v.q, n, v.a)
	old := v.hk.id.ContentHash
	_, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, w.id.ContentHash, v.cert, &old)
	got := s.att.EntitledSigners(ra, nil)
	for name, want := range map[string]hash.Hash{
		"the current set's key (N)":       n.id.ContentHash,
		"the cached publish's key (S)":    v.a.id.ContentHash,
		"the recovery's attested key (w)": w.id.ContentHash,
	} {
		if !containsHash(got, want) {
			t.Errorf("a recovery's entitled signers %v omit %s", got, name)
		}
	}
	// Bounded by the statement: nothing else is named.
	if len(got) != 3 {
		t.Errorf("a recovery entitles %d signers, want 3: %v", len(got), got)
	}
}

// A kind identity does not define keeps exactly its attesting party's set.
func TestCompanionD17_OtherKindsGainNoSigner(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x88)
	_, ret := s.lifecycle(types.KindIdentityRetirement, v.q, v.hk.id.ContentHash, v.cert, nil)
	if got := s.att.EntitledSigners(ret, nil); len(got) != 1 || got[0] != v.a.id.ContentHash {
		t.Fatalf("a retirement's entitled signers are %v; want its quorum's set [a] only", got)
	}
}

// An event whose target is a rotation takes the tier of the cert the
// rotation chain ends at (a recovery of a handoff, items 55 and 60). go
// refused the create with 400 because §5.3's same_tier_path reads a mode a
// rotation does not have.
func TestCompanionD17_AnEventOfARotationTakesItsCertsTier(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x8a)
	k1 := s.k(0x8b)
	hh, _ := s.lifecycle(types.KindIdentityRotationHandoff, v.hk.id.ContentHash, k1.id.ContentHash, v.cert, nil)
	k1h := k1.id.ContentHash
	props, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: hh, OldHandle: &k1h})
	if err != nil {
		t.Fatal(err)
	}
	rec := types.AttestationData{Attesting: v.q, Attested: s.k(0x8c).id.ContentHash, Properties: props}
	path, embedded, err := derivePathForIdentity(rec, s.cs)
	if err != nil || embedded {
		t.Fatalf("a recovery of a handoff of a public cert has no path: %v (embedded=%t)", err, embedded)
	}
	ent, _ := rec.ToEntity()
	if want := publicCertPath(ent.ContentHash); path != want {
		t.Fatalf("path %q; want the public tier, %q", path, want)
	}
}
