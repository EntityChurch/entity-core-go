package capability

import (
	"context"
	"errors"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// refuseIssuedIndex is a tree whose binds under system/capability/issued/
// fail — an injected storage failure on exactly the record write.
type refuseIssuedIndex struct{ store.LocationIndex }

func (x refuseIssuedIndex) Set(path string, h hash.Hash) error {
	if corecap.IsIssuancePath(path) {
		return errors.New("injected: disk full")
	}
	return x.LocationIndex.Set(path, h)
}

// TestRequestRecordsTheRootItMints is -K K3 at `request` (§6.2 step 4): the
// token is returned only with its issuance record bound.
func TestRequestRecordsTheRootItMints(t *testing.T) {
	f := newMintFrameFixture(t)
	params, _ := types.CapabilityRequestData{Grants: []types.GrantEntry{treePut([]string{"data/*"}, nil)}}.ToEntity()
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.p.PeerID(),
		AuthorHash: f.cID.ContentHash, CallerCapability: f.leaf(t, f.pID, treePut([]string{"data/*"}, nil))}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "request", Params: params, Context: hctx})
	if err != nil || resp.Status != 200 {
		t.Fatalf("request: %v %+v", err, resp)
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(resp.Result.Data, &g); err != nil {
		t.Fatal(err)
	}
	if !corecap.HoldsIssuanceRecord(f.li, g.Token) {
		t.Fatal("request returned a token this peer holds no issuance record of (-K K3)")
	}
}

// TestRequestWhoseRecordWriteFailsDeliversNoToken is -K §8's failed record
// write, from an injected failure: the mint fails with a storage error
// (500 storage_error at the wire) and no token is returned.
func TestRequestWhoseRecordWriteFailsDeliversNoToken(t *testing.T) {
	f := newMintFrameFixture(t)
	params, _ := types.CapabilityRequestData{Grants: []types.GrantEntry{treePut([]string{"data/*"}, nil)}}.ToEntity()
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: refuseIssuedIndex{f.li}, LocalPeerID: f.p.PeerID(),
		AuthorHash: f.cID.ContentHash, CallerCapability: f.leaf(t, f.pID, treePut([]string{"data/*"}, nil))}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "request", Params: params, Context: hctx})
	if err == nil {
		t.Fatalf("request with a failing record write answered %d — a token left the peer unrecorded", resp.Status)
	}
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("the failure is not a storage error (500 storage_error): %v", err)
	}
	if resp != nil {
		t.Fatalf("a response came back with the failure: %+v", resp)
	}
}
