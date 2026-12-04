package handler

import (
	"errors"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// bindsHashFails is a LocationIndex whose BindsHash cannot say.
type bindsHashFails struct{ store.LocationIndex }

func (bindsHashFails) BindsHash(hash.Hash) (bool, error) {
	return false, fmt.Errorf("%w: injected read failure", ecerrors.ErrStorage)
}

// TestKeepWhoseHeldTestFailsIsAStorageErrorNotTargetNotHeld pins core -K K8
// at keep (workbench-go K-4): store.Held answered a failed read as "not
// held", so keep refused 404 target_not_held for a target the store could not
// look up. An actor that cannot establish whether its target is held acts on
// neither answer: keep refuses with a storage error and stores nothing.
func TestKeepWhoseHeldTestFailsIsAStorageErrorNotTargetNotHeld(t *testing.T) {
	local, _ := crypto.Generate()
	signer, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	doc, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	sig, _ := types.SignatureData{Target: doc.ContentHash, Signer: signerID.ContentHash, Signature: signer.Sign(doc.ContentHash.Bytes())}.ToEntity()

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	_, _ = cs.Put(doc)
	hctx := &HandlerContext{Store: cs, LocationIndex: bindsHashFails{li}, LocalPeerID: local.PeerID()}

	_, err := hctx.KeepSignature(sig, signerID)
	if errors.Is(err, ErrTargetNotHeld) {
		t.Fatalf("keep = %v: a store that could not say answered target_not_held", err)
	}
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("keep = %v, want an ErrStorage", err)
	}
	if _, ok := li.Get(types.InvariantSignaturePath(string(signer.PeerID()), doc.ContentHash)); ok {
		t.Fatal("keep stored a signature although it could not establish the target is held")
	}
}
