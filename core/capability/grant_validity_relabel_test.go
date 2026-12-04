package capability

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestVerifyHandlerGrantJudgesTheBytesNotTheFields pins post-0.8.3.30 C DRAFT
// 3 item 2 at the handler-grant read: at the pointer no field is compared. The
// granter's genuine signature with `target` rewritten verifies (a relabel is
// the signer's signature); a signature over another entity does not.
func TestVerifyHandlerGrantJudgesTheBytesNotTheFields(t *testing.T) {
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	exp := uint64(time.Now().Add(time.Hour).UnixMilli())
	grant, err := types.CapabilityTokenData{
		Granter: types.SingleSigGranter(id.ContentHash), Grantee: id.ContentHash,
		Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"app/x"}}}},
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	other := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	other.Digest[0] = 0x5a
	for _, c := range []struct {
		name string
		sd   types.SignatureData
		ok   bool
	}{
		{"relabelled target", types.SignatureData{Target: other, Signer: id.ContentHash, Signature: kp.Sign(grant.ContentHash.Bytes())}, true},
		{"over another entity", types.SignatureData{Target: grant.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(other.Bytes())}, false},
	} {
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		cs.Put(id)
		cs.Put(grant)
		sig, _ := c.sd.ToEntity()
		cs.Put(sig)
		path := types.LocalSignaturePath(grant.ContentHash)
		_ = li.Set(path, sig.ContentHash)
		err := VerifyHandlerGrant(grant, path, id.ContentHash, cs, li)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}
