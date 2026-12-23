package main

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestHostBridgeSeedsAreOneEntryPerGrantee: a seed entry is written only
// where none is bound, so a peer granted both bridges gets one entry holding
// both grants. Mutation: one seed entry per flag → two entries for the same
// peer, red (the second would be dropped unseen at the peer).
func TestHostBridgeSeedsAreOneEntryPerGrantee(t *testing.T) {
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	seeds, err := hostBridgeSeeds(
		[]string{string(a.PeerID()) + "=/bin/sh"},
		[]string{string(a.PeerID()) + "=docs", string(b.PeerID()) + "=music"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 2 {
		t.Fatalf("%d seed entries for two peers, want 2", len(seeds))
	}
	if n := len(seeds[0].Grants); n != 2 {
		t.Fatalf("the peer granted both bridges holds %d grant entries in its one seed entry, want 2", n)
	}
	if _, err := hostBridgeSeeds(nil, []string{string(a.PeerID()) + "=Docs"}); err == nil {
		t.Fatal("a root name §2.5 refuses was accepted")
	}
}
