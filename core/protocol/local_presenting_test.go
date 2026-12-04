package protocol

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestDispatchLocalEnvelopePresenting is subscription phase 2's sender
// (EXTENSION-SUBSCRIPTION §1.2): a cross-peer delivery goes out under the
// deliver_token, through the outbound gate, or not at all.
//
// Mutations: route the delivery through DispatchLocalEnvelope again → the
// three refusal rows reach the wire; judge the token's own dimensions,
// expiry or revocation in presentedAuthorizes (pre -I) → the four
// target-rooted rows are refused at the sender (the plain one because its
// token names the handler, system/inbox, not the path); drop
// CapabilityOverride → the target-rooted rows reach the wire without the
// token.
//
// Core PROPOSAL-POST-0.8.3.33-I §6: a token the target minted for this peer
// is sent whatever its expiry, revocation or coverage, and the target refuses
// it on arrival. Only provenance is the sender's.
func TestDispatchLocalEnvelopePresenting(t *testing.T) {
	kp, _ := crypto.Generate()
	targetKP, _ := crypto.Generate()
	strangerKP, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	reg := handler.NewRegistry()
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	// The subscription handler's own grant: receive anywhere on this peer,
	// no peers scope (EXTENSION-SUBSCRIPTION's InternalScope).
	handlerGrant := seedGrantWithPeers(t, kp, cs, li, []string{"receive"}, nil, "system/subscription")
	d := NewDispatcher(reg, cs, li, kp, nil)
	selfID, _ := kp.IdentityEntity()
	d.LocalIdentityHash = selfID.ContentHash
	var presentedOnWire *entity.Entity
	var extrasOnWire map[hash.Hash]entity.Entity
	reached := false
	d.RemoteExecute = func(ctx context.Context, uri, op string, params entity.Entity, resource *types.ResourceTarget, async ...*AsyncDelivery) (*handler.Response, error) {
		reached = true
		if len(async) > 0 && async[0] != nil {
			presentedOnWire, extrasOnWire = async[0].CapabilityOverride, async[0].Extras
		}
		return &handler.Response{Status: 200}, nil
	}

	localID, _ := kp.IdentityEntity()
	targetID, _ := targetKP.IdentityEntity()
	strangerID, _ := strangerKP.IdentityEntity()
	for _, e := range []entity.Entity{localID, targetID, strangerID} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	inbox := "/" + string(targetKP.PeerID()) + "/system/inbox/x"

	// mint stores a single-link deliver_token granterKP signs, with its
	// signature bound where the chain bundler resolves it.
	type mintOpt struct {
		handler string
		expires *uint64
	}
	mintWith := func(granterKP crypto.Keypair, granterID entity.Entity, grantee hash.Hash, o mintOpt) entity.Entity {
		if o.handler == "" {
			o.handler = "system/inbox"
		}
		tok, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{o.handler}},
				Resources:  types.CapabilityScope{Include: []string{inbox}},
				Operations: types.CapabilityScope{Include: []string{"receive"}},
			}},
			Granter: types.SingleSigGranter(granterID.ContentHash), Grantee: grantee, CreatedAt: 1000, ExpiresAt: o.expires,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := types.SignatureData{Target: tok.ContentHash, Signer: granterID.ContentHash, Signature: granterKP.Sign(tok.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []entity.Entity{tok, sig} {
			if _, err := cs.Put(e); err != nil {
				t.Fatal(err)
			}
		}
		if err := li.Set(types.InvariantSignaturePath(string(granterKP.PeerID()), tok.ContentHash), sig.ContentHash); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	mint := func(granterKP crypto.Keypair, granterID entity.Entity, grantee hash.Hash) entity.Entity {
		return mintWith(granterKP, granterID, grantee, mintOpt{})
	}
	expired := uint64(2000)
	revoked := mintWith(targetKP, targetID, localID.ContentHash, mintOpt{handler: "system/inbox/x"}) // distinct from the plain row's token
	if err := li.Set(capability.RevocationsRoot+"/"+hex.EncodeToString(revoked.ContentHash.Bytes()), revoked.ContentHash); err != nil {
		t.Fatal(err)
	}
	delivery := func(t *testing.T) entity.Envelope {
		params, _ := entity.NewEntity("system/subscription/notification", []byte{0xa0})
		env, err := CreateAuthenticatedExecute(kp, localID, handlerGrant, NewRequestID(),
			entity.PathToURI(inbox), "receive", params, &types.ResourceTarget{Targets: []string{inbox}})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}

	for _, r := range []struct {
		name    string
		token   entity.Entity
		refused string // "" = reaches the wire
	}{
		{"no deliver_token", entity.Entity{}, "no deliver_token"},
		{"a token naming another peer", mint(targetKP, targetID, strangerID.ContentHash), "does not name this peer"},
		{"a token rooted at this peer, the pre-fix shape", mint(kp, localID, localID.ContentHash), "capability_denied"},
		{"a token the target rooted, naming the handler", mint(targetKP, targetID, localID.ContentHash), ""},
		{"a token the target rooted, expired: the target's to refuse", mintWith(targetKP, targetID, localID.ContentHash, mintOpt{expires: &expired}), ""},
		{"a token the target rooted, revoked here: the target's to refuse", revoked, ""},
		{"a token the target rooted, not covering: the target's to refuse", mintWith(targetKP, targetID, localID.ContentHash, mintOpt{handler: "system/other"}), ""},
	} {
		t.Run(r.name, func(t *testing.T) {
			reached, presentedOnWire, extrasOnWire = false, nil, nil
			_, err := d.DispatchLocalEnvelopePresenting(context.Background(), delivery(t), r.token, handlerGrant)
			if r.refused != "" {
				if err == nil || !strings.Contains(err.Error(), r.refused) {
					t.Fatalf("got %v, want a refusal naming %q", err, r.refused)
				}
				if reached {
					t.Fatal("a refused delivery reached the wire")
				}
				return
			}
			if err != nil || !reached {
				t.Fatalf("refused (%v): the target rooted this token for this peer and the handler's grant covers receive", err)
			}
			if presentedOnWire == nil || presentedOnWire.ContentHash != r.token.ContentHash {
				t.Fatal("the delivery did not go out under the deliver_token")
			}
			if _, ok := extrasOnWire[targetID.ContentHash]; !ok {
				t.Fatal("the token's chain (its granter's identity) was not carried")
			}
		})
	}
}
