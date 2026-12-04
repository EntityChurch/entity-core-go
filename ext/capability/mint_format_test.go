package capability

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRequestMintFollowsTheCallersConnection is V7 §4.5a item 1 at
// `request`: the token is returned to the caller on its connection, so on a
// negotiated connection it and its signature are authored under that
// connection's active format, not the home. The test process's home is the
// floor, so a connection active at 0x01 separates the two. A local caller (no
// connection state) and a connection that never negotiated get the home.
// Mutation: author the token with ToEntity() → the 0x01 arm mints 0x00.
func TestRequestMintFollowsTheCallersConnection(t *testing.T) {
	f := newMintFrameFixture(t)
	home := entity.DefaultHashAlgorithm()
	if home == hash.AlgorithmSHA384 {
		t.Fatalf("test is vacuous: the process home is already 0x01")
	}
	negotiated := func(active byte, completed bool) *protocol.ConnectionState {
		cs := protocol.NewConnectionState()
		cs.ActiveHashFormat = active
		cs.Completed = completed
		return cs
	}
	for _, tc := range []struct {
		arm  string
		cs   any
		want byte
	}{
		{"negotiated to a format that is not the home", negotiated(hash.AlgorithmSHA384, true), hash.AlgorithmSHA384},
		{"negotiated at the floor", negotiated(hash.AlgorithmSHA256, true), hash.AlgorithmSHA256},
		{"connection not yet negotiated", negotiated(hash.AlgorithmSHA384, false), home},
		{"local caller", nil, home},
	} {
		t.Run(tc.arm, func(t *testing.T) {
			ask := treePut([]string{"data/*"}, nil)
			params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{ask}}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.p.PeerID(),
				AuthorHash: f.cID.ContentHash, CallerCapability: f.leaf(t, f.pID, ask)}
			if tc.cs != nil {
				hctx.ConnectionState = tc.cs
			}
			resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "request", Params: params, Context: hctx})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 200 {
				t.Fatalf("status %d, want 200", resp.Status)
			}
			var g types.CapabilityGrantData
			if err := ecf.Decode(resp.Result.Data, &g); err != nil {
				t.Fatal(err)
			}
			if g.Token.Algorithm != tc.want {
				t.Fatalf("token minted at 0x%02x, want 0x%02x", g.Token.Algorithm, tc.want)
			}
			var sigs int
			for _, e := range resp.Included {
				if e.Type == types.TypeSignature {
					sigs++
					if e.ContentHash.Algorithm != tc.want {
						t.Fatalf("token signature at 0x%02x, want 0x%02x", e.ContentHash.Algorithm, tc.want)
					}
				}
			}
			if sigs == 0 {
				t.Fatal("test is vacuous: no signature returned")
			}
		})
	}
}

// TestDelegateChildKeepsItsParentsFormat is V7 §4.5a item 5 at `delegate`: a
// chain has one content_hash_format, so the child is authored under its
// parent's, whatever the home. A parent at 0x01 separates the two here.
// Mutation: drop the Parent arm of mintFormat → the 0x01 arm mints 0x00.
func TestDelegateChildKeepsItsParentsFormat(t *testing.T) {
	f := newMintFrameFixture(t)
	g := treePut([]string{"data/*"}, nil)
	for _, alg := range []byte{hash.AlgorithmSHA384, hash.AlgorithmSHA256} {
		parentRaw, err := ecf.Encode(types.CapabilityTokenData{
			Grants:    []types.GrantEntry{g},
			Granter:   types.SingleSigGranter(f.pID.ContentHash),
			Grantee:   f.pID.ContentHash,
			CreatedAt: 1,
			ExpiresAt: &f.expiresAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		parent, err := entity.NewEntityFormat(alg, types.TypeCapToken, parentRaw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.cs.Put(parent); err != nil {
			t.Fatal(err)
		}
		params, err := types.CapabilityDelegateRequestData{Parent: parent.ContentHash, Grants: []types.GrantEntry{g}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.p.PeerID(),
			AuthorHash: f.pID.ContentHash, CallerCapability: parent}
		resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "delegate", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			var e types.ErrorData
			_ = ecf.Decode(resp.Result.Data, &e)
			t.Fatalf("parent 0x%02x: status %d %q, want 200", alg, resp.Status, e.Code)
		}
		var cg types.CapabilityGrantData
		if err := ecf.Decode(resp.Result.Data, &cg); err != nil {
			t.Fatal(err)
		}
		if cg.Token.Algorithm != alg {
			t.Fatalf("parent 0x%02x: child minted at 0x%02x", alg, cg.Token.Algorithm)
		}
	}
}
