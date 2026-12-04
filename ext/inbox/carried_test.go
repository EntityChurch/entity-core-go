package inbox

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// carriedFixture is one author's signed EXECUTE wrapped in a signed
// system/inbox/carried, addressed to local.
type carriedFixture struct {
	author   crypto.Keypair
	authorID entity.Entity
	local    crypto.PeerID
}

func newCarriedFixture(t *testing.T) carriedFixture {
	t.Helper()
	author, _ := crypto.Generate()
	authorID, _ := author.IdentityEntity()
	localKP, _ := crypto.Generate()
	return carriedFixture{author: author, authorID: authorID, local: localKP.PeerID()}
}

func (f carriedFixture) sign(t *testing.T, kp crypto.Keypair, signer hash.Hash, target entity.Entity) entity.Entity {
	t.Helper()
	sig, err := types.SignatureData{Target: target.ContentHash, Signer: signer, Algorithm: "ed25519",
		Signature: kp.Sign(target.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// build returns the carried entity and its included set. mutate edits the
// EXECUTE and the carried data before signing.
func (f carriedFixture) build(t *testing.T, mutate func(*types.ExecuteData, *types.InboxCarriedData)) (entity.Entity, map[hash.Hash]entity.Entity) {
	t.Helper()
	exec := types.ExecuteData{
		RequestID: "carried-1",
		URI:       "entity://" + string(f.local) + "/system/tree",
		Operation: "get",
		Author:    f.authorID.ContentHash,
		Audience:  string(f.local),
		DeliverTo: &types.DeliverySpec{URI: "entity://" + string(f.author.PeerID()) + "/system/inbox/r", Operation: "receive"},
	}
	carried := types.InboxCarriedData{Audience: string(f.local), ExpiresAt: uint64(time.Now().Add(time.Minute).UnixMilli())}
	if mutate != nil {
		mutate(&exec, &carried)
	}
	execEnt, err := exec.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	carried.Request = execEnt.ContentHash
	carriedEnt, err := carried.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	inc := map[hash.Hash]entity.Entity{}
	for _, e := range []entity.Entity{
		execEnt, f.authorID,
		f.sign(t, f.author, f.authorID.ContentHash, execEnt),
		f.sign(t, f.author, f.authorID.ContentHash, carriedEnt),
	} {
		inc[e.ContentHash] = e
	}
	return carriedEnt, inc
}

func (f carriedFixture) receive(t *testing.T, h *Handler, hctx *handler.HandlerContext, carried entity.Entity, inc map[hash.Hash]entity.Entity) (uint, string) {
	t.Helper()
	hctx.LocalPeerID = f.local
	hctx.Included = inc
	hctx.Resource = &types.ResourceTarget{Targets: []string{"system/inbox/relayed"}}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "receive", Params: carried, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	_ = ecf.Decode(resp.Result.Data, &e)
	return resp.Status, e.Code
}

// TestCarriedAdmission pins EXTENSION-INBOX v5.10 §3.2a: a carried request is
// executed once, at its audience, before its author's deadline, as its
// author's request — and refused, with nothing recorded and nothing
// dispatched, on each step's failure.
func TestCarriedAdmission(t *testing.T) {
	f := newCarriedFixture(t)
	h := NewHandler()
	hctx := newTestContext()
	var dispatched []entity.Envelope
	hctx.AdmitCarried = func(_ context.Context, env entity.Envelope) (uint, error) {
		dispatched = append(dispatched, env)
		return 202, nil
	}

	carried, inc := f.build(t, nil)
	if st, code := f.receive(t, h, hctx, carried, inc); st != 202 {
		t.Fatalf("a well-formed carried request: %d %q, want 202", st, code)
	}
	cd, _ := types.InboxCarriedDataFromEntity(carried)
	if len(dispatched) != 1 || dispatched[0].Root.ContentHash != cd.Request {
		t.Fatalf("dispatched %d envelopes; want the carried EXECUTE once", len(dispatched))
	}
	if _, ok := dispatched[0].Included[f.authorID.ContentHash]; !ok {
		t.Fatal("the dispatched EXECUTE lost the author's identity from included")
	}
	if !hctx.LocationIndex.Has(types.InboxAdmittedPrefix + "/" + hex.EncodeToString(carried.ContentHash.Bytes())) {
		t.Fatal("no admission record")
	}
	if st, code := f.receive(t, h, hctx, carried, inc); st != 409 || code != "duplicate_request_id" {
		t.Fatalf("the same carried request again: %d %q, want 409 duplicate_request_id", st, code)
	}

	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	for name, tc := range map[string]struct {
		mutate func(*types.ExecuteData, *types.InboxCarriedData)
		forge  func(entity.Entity, map[hash.Hash]entity.Entity)
		status uint
		code   string
	}{
		"no deliver_to":          {mutate: func(e *types.ExecuteData, _ *types.InboxCarriedData) { e.DeliverTo = nil }, status: 400, code: "invalid_request"},
		"carried audience other": {mutate: func(_ *types.ExecuteData, c *types.InboxCarriedData) { c.Audience = string(other.PeerID()) }, status: 400, code: "invalid_request"},
		"EXECUTE audience other": {mutate: func(e *types.ExecuteData, _ *types.InboxCarriedData) { e.Audience = string(other.PeerID()) }, status: 400, code: "invalid_request"},
		"past expires_at + S":    {mutate: func(_ *types.ExecuteData, c *types.InboxCarriedData) { c.ExpiresAt = now - capability.Skew() - 1000 }, status: 403, code: "capability_expired"},
		"beyond the horizon": {mutate: func(_ *types.ExecuteData, c *types.InboxCarriedData) {
			c.ExpiresAt = now + DefaultCarriedHorizonMs + 60_000
		}, status: 400, code: "invalid_request"},
		"carried signed by other": {forge: func(c entity.Entity, inc map[hash.Hash]entity.Entity) {
			for k, e := range inc {
				if sd, err := types.SignatureDataFromEntity(e); e.Type == types.TypeSignature && err == nil && sd.Target == c.ContentHash {
					delete(inc, k)
				}
			}
			s := f.sign(t, other, otherID.ContentHash, c)
			inc[s.ContentHash], inc[otherID.ContentHash] = s, otherID
		}, status: 401, code: "authentication_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(dispatched)
			c, inc := f.build(t, func(e *types.ExecuteData, cd *types.InboxCarriedData) {
				e.RequestID = name
				if tc.mutate != nil {
					tc.mutate(e, cd)
				}
			})
			if tc.forge != nil {
				tc.forge(c, inc)
			}
			if st, code := f.receive(t, h, hctx, c, inc); st != tc.status || code != tc.code {
				t.Fatalf("%d %q, want %d %s", st, code, tc.status, tc.code)
			}
			if len(dispatched) != before {
				t.Fatal("a refused carried request was dispatched")
			}
			if hctx.LocationIndex.Has(types.InboxAdmittedPrefix + "/" + hex.EncodeToString(c.ContentHash.Bytes())) {
				t.Fatal("a refused carried request left an admission record")
			}
		})
	}
}
