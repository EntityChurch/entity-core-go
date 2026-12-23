package capability

import (
	"context"
	"strings"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRequestWithAnEmptyIntervalIsRefused is post-0.8.4 -A R8: request is a
// mint at a caller's request, so §6.2 rule 2 binds it — ttl_ms 0 would mint a
// token whose expires_at is not later than its created_at, and that is 403
// capability_expired with nothing stored. Mutation: drop the check → 200 and
// an issuance record bound.
func TestRequestWithAnEmptyIntervalIsRefused(t *testing.T) {
	f := newMintFrameFixture(t)
	zero := uint64(0)
	params, _ := types.CapabilityRequestData{Grants: []types.GrantEntry{treePut([]string{"data/*"}, nil)}, TTLMs: &zero}.ToEntity()
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.p.PeerID(),
		AuthorHash: f.cID.ContentHash, CallerCapability: f.leaf(t, f.pID, treePut([]string{"data/*"}, nil))}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "request", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 403 || ed.Code != "capability_expired" {
		t.Fatalf("request with ttl_ms 0 answered %d/%q, want 403/capability_expired", resp.Status, ed.Code)
	}
	for _, e := range f.li.List("") {
		if corecap.IsIssuancePath(e.Path) || strings.Contains(e.Path, "system/capability/issued") {
			t.Fatalf("a refused request left an issuance record at %s", e.Path)
		}
	}
}
