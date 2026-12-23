package capability

import (
	"crypto/rand"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// F159 (0.8.3.29 §5.5 signature_verifies): a signature by the right signer that
// does not verify, or one by another signer over the same target, must not hide
// one that does. included is outside the signed root, so anyone who can add to
// it can plant either.
//
// go walks included in map order, which is random, so a first-match lookup
// denies only when a decoy sorts first. Each test plants f159Decoys of them and
// verifies f159Rounds times: with the first-match lookup restored, the honest
// signature comes first about one time in f159Decoys+1, so every test goes red.

const (
	f159Decoys = 16
	f159Rounds = 8
)

// plantBadSignatures adds n signatures over target naming s as signer, none of
// which verify: each signs a random message instead of the target.
func plantBadSignatures(t *testing.T, target hash.Hash, s signer, n int, included map[hash.Hash]entity.Entity) {
	t.Helper()
	for i := 0; i < n; i++ {
		msg := make([]byte, 32)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		sigData := types.SignatureData{
			Target: target,
			Signer: s.identity.ContentHash,

			Signature: s.kp.Sign(msg),
		}
		ent, err := sigData.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		included[ent.ContentHash] = ent
	}
}

// plantOtherSigners adds n valid signatures over target by n fresh identities.
func plantOtherSigners(t *testing.T, target hash.Hash, n int, included map[hash.Hash]entity.Entity) {
	t.Helper()
	for i := 0; i < n; i++ {
		signSingle(t, target, newSigner(t), included)
	}
}

// singleSigChildOfMultiSigRoot is TestMultiSig_V19's chain: a 2-of-3 root
// signed by a and b, and a single-sig child from delegate. It returns the
// child, the root, the signers and included.
func singleSigChildOfMultiSigRoot(t *testing.T) (child, root entity.Entity, a, b, delegate signer, included map[hash.Hash]entity.Entity) {
	t.Helper()
	a, b = newSigner(t), newSigner(t)
	c := newSigner(t)
	delegate = newSigner(t)
	finalGrantee := newSigner(t)
	root, included = buildMultiSigRoot(t, []signer{a, b, c}, 2, []signer{a, b}, delegate.identity.ContentHash)
	included[delegate.identity.ContentHash] = delegate.identity
	included[finalGrantee.identity.ContentHash] = finalGrantee.identity
	localTreeAll := "/" + string(a.kp.PeerID()) + "/system/tree/*"
	childData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{localTreeAll}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		},
		Granter:   types.SingleSigGranter(delegate.identity.ContentHash),
		Grantee:   finalGrantee.identity.ContentHash,
		Parent:    &root.ContentHash,
		CreatedAt: 1100,
	}
	var err error
	child, err = childData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	included[child.ContentHash] = child
	signSingle(t, child.ContentHash, delegate, included)
	return child, root, a, b, delegate, included
}

func verifyChainRounds(t *testing.T, leaf entity.Entity, included map[hash.Hash]entity.Entity, at signer) {
	t.Helper()
	for i := 0; i < f159Rounds; i++ {
		if err := VerifyChain(leaf, included, at.kp.PeerID()); err != nil {
			t.Fatalf("round %d: an honest chain with planted signatures in included was refused: %v", i, err)
		}
	}
}

// The control: the honest chain verifies with nothing planted.
func TestF159_Control_HonestChainVerifies(t *testing.T) {
	child, _, a, _, _, included := singleSigChildOfMultiSigRoot(t)
	verifyChainRounds(t, child, included, a)
}

// §5.5 single-sig link: signatures over the link by other signers, and ones by
// its granter that do not verify, are ignored.
func TestF159_SingleSigLink_PlantedSignaturesAreIgnored(t *testing.T) {
	child, _, a, _, delegate, included := singleSigChildOfMultiSigRoot(t)
	plantOtherSigners(t, child.ContentHash, f159Decoys/2, included)
	plantBadSignatures(t, child.ContentHash, delegate, f159Decoys/2, included)
	verifyChainRounds(t, child, included, a)
}

// §5.5 multi-sig root: a planted non-verifying signature naming the local
// constituent does not hide the one it made.
func TestF159_MultiSigRoot_LocalConstituentNotHidden(t *testing.T) {
	child, root, a, _, _, included := singleSigChildOfMultiSigRoot(t)
	plantBadSignatures(t, root.ContentHash, a, f159Decoys, included)
	verifyChainRounds(t, child, included, a)
}

// §5.5 multi-sig link: a planted non-verifying signature naming a constituent
// does not remove it from the threshold count.
func TestF159_MultiSigLink_ConstituentStillCounted(t *testing.T) {
	child, root, a, b, _, included := singleSigChildOfMultiSigRoot(t)
	plantBadSignatures(t, root.ContentHash, b, f159Decoys, included)
	verifyChainRounds(t, child, included, a)
}

// §6.x writer check (CheckCreatorAuthority, M7): a planted non-verifying
// signature naming the writer does not hide the one it made.
func TestF159_WriterCheck_WriterSignatureNotHidden(t *testing.T) {
	_, root, _, b, _, included := singleSigChildOfMultiSigRoot(t)
	plantBadSignatures(t, root.ContentHash, b, f159Decoys, included)
	for i := 0; i < f159Rounds; i++ {
		found, _, err := CheckCreatorAuthority(root, b.identity.ContentHash, IncludedResolver(included), IncludedSignatureResolver(included))
		if err != nil || !found {
			t.Fatalf("round %d: the writer's verifying signature was hidden: found=%v err=%v", i, found, err)
		}
	}
}

// Fail-closed halves: with no verifying signature by the signer, each site
// still refuses. signature_verifies only removes refusals the attack caused.
func TestF159_NoVerifyingSignature_StillRefused(t *testing.T) {
	t.Run("single-sig link, only bad ones by the granter and others' good ones", func(t *testing.T) {
		child, _, a, _, delegate, included := singleSigChildOfMultiSigRoot(t)
		for h, e := range included {
			if e.Type == types.TypeSignature {
				if sd, _ := types.SignatureDataFromEntity(e); sd.Target == child.ContentHash {
					delete(included, h)
				}
			}
		}
		plantOtherSigners(t, child.ContentHash, 2, included)
		plantBadSignatures(t, child.ContentHash, delegate, 2, included)
		// The walker's unannotated DENY: 403 capability_denied (post-0.8.4
		// -C row 21), not 401.
		err := VerifyChain(child, included, a.kp.PeerID())
		if !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("want ErrCapabilityDenied, got %v", err)
		}
	})
	t.Run("single-sig link, only others' good ones", func(t *testing.T) {
		child, _, a, _, _, included := singleSigChildOfMultiSigRoot(t)
		for h, e := range included {
			if e.Type == types.TypeSignature {
				if sd, _ := types.SignatureDataFromEntity(e); sd.Target == child.ContentHash {
					delete(included, h)
				}
			}
		}
		plantOtherSigners(t, child.ContentHash, 2, included)
		err := VerifyChain(child, included, a.kp.PeerID())
		if !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("want ErrCapabilityDenied, got %v", err)
		}
	})
	t.Run("multi-sig, a constituent with only bad ones is not counted", func(t *testing.T) {
		a, b, c := newSigner(t), newSigner(t), newSigner(t)
		grantee := newSigner(t)
		root, included := buildMultiSigRoot(t, []signer{a, b, c}, 2, []signer{a}, grantee.identity.ContentHash)
		included[grantee.identity.ContentHash] = grantee.identity
		plantBadSignatures(t, root.ContentHash, b, 3, included)
		if err := VerifyChain(root, included, a.kp.PeerID()); !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("want ErrCapabilityDenied (threshold not met), got %v", err)
		}
		found, _, err := CheckCreatorAuthority(root, b.identity.ContentHash, IncludedResolver(included), IncludedSignatureResolver(included))
		if err != nil || found {
			t.Fatalf("writer with only non-verifying signatures: want found=false, got found=%v err=%v", found, err)
		}
	})
}
