package protocol

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func responseFixture(t *testing.T, status uint) entity.Envelope {
	t.Helper()
	root, err := types.ExecuteResponseData{RequestID: "r-1", Status: status, Result: cbor.RawMessage{0xf6}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return entity.NewEnvelope(root, nil)
}

// TestVerifyResponse drives carried-request DRAFT 2 §3a's caller test: a
// response is accepted only when a signature by the responder verifies over
// it and its `request` is the request sent. Mutations: accept the first
// signature found rather than any by the responder → "a stranger's signature
// first" passes or flakes by map order; drop the request comparison →
// "another request" passes; return nil for an unsigned response whatever
// requireSigned says → "unsigned, required" passes.
func TestVerifyResponse(t *testing.T) {
	responder, _ := crypto.Generate()
	stranger, _ := crypto.Generate()
	rid, _ := responder.IdentityEntity()
	sid, _ := stranger.IdentityEntity()
	sent := hash.Hash{Digest: [64]byte{7}}
	other := hash.Hash{Digest: [64]byte{8}}

	signed, err := SignResponse(responder, rid.ContentHash, responseFixture(t, 200), sent)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResponse(signed, rid, sent, true); err != nil {
		t.Fatalf("a response signed by its responder, naming the request sent: %v", err)
	}
	if rd, _ := types.ExecuteResponseDataFromEntity(signed.Root); rd.Request != sent {
		t.Fatalf("SignResponse did not set request: %v", rd.Request)
	}

	t.Run("another request", func(t *testing.T) {
		if err := VerifyResponse(signed, rid, other, true); !errors.Is(err, ErrResponseRequest) {
			t.Fatalf("got %v, want ErrResponseRequest", err)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		forged, _ := SignResponse(stranger, sid.ContentHash, responseFixture(t, 200), sent)
		if err := VerifyResponse(forged, rid, sent, false); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("signer field names the responder, key is another", func(t *testing.T) {
		forged, _ := SignResponse(stranger, rid.ContentHash, responseFixture(t, 200), sent)
		if err := VerifyResponse(forged, rid, sent, false); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("altered after signing", func(t *testing.T) {
		rd, _ := types.ExecuteResponseDataFromEntity(signed.Root)
		rd.Status = 403
		root, _ := rd.ToEntity()
		altered := entity.NewEnvelope(root, signed.Included)
		if err := VerifyResponse(altered, rid, sent, false); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("a stranger's signature beside the responder's", func(t *testing.T) {
		// Eight strangers' signatures, so a verifier that took whichever it
		// met first would almost never meet the responder's.
		env := entity.NewEnvelope(signed.Root, signed.Included)
		for i := 0; i < 8; i++ {
			kp, _ := crypto.Generate()
			id, _ := kp.IdentityEntity()
			bogus, _ := types.SignatureData{Target: signed.Root.ContentHash, Signer: id.ContentHash, Algorithm: "ed25519",
				Signature: kp.Sign(signed.Root.ContentHash.Bytes())}.ToEntity()
			env.Include(bogus)
		}
		if err := VerifyResponse(env, rid, sent, true); err != nil {
			t.Fatalf("the responder's own signature is present and valid: %v", err)
		}
	})
	t.Run("request but no signature", func(t *testing.T) {
		rd, _ := types.ExecuteResponseDataFromEntity(signed.Root)
		root, _ := rd.ToEntity()
		if err := VerifyResponse(entity.NewEnvelope(root, nil), rid, sent, false); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("unsigned, required", func(t *testing.T) {
		if err := VerifyResponse(responseFixture(t, 200), rid, sent, true); !errors.Is(err, ErrResponseUnsigned) {
			t.Fatalf("got %v, want ErrResponseUnsigned", err)
		}
	})
	t.Run("unsigned, not required", func(t *testing.T) {
		if err := VerifyResponse(responseFixture(t, 200), rid, sent, false); err != nil {
			t.Fatalf("a landed-text response over a secure binding: %v", err)
		}
	})
	t.Run("signed, responder unknown", func(t *testing.T) {
		if err := VerifyResponse(signed, entity.Entity{}, sent, false); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
}

// TestDispatchEnvelopeSignsWireResponses: every response DispatchEnvelope
// returns for a wire request is signed by this peer and names that request;
// an in-process dispatch (no connection state) is not. Mutation: return
// before SignWireResponse → the wire row fails.
func TestDispatchEnvelopeSignsWireResponses(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	lid, _ := localKP.IdentityEntity()
	cid, _ := callerKP.IdentityEntity()
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree")
	env, err := CreateAuthenticatedExecute(callerKP, cid, cid, "sig-1", uri, "get", cid, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.DispatchEnvelope(t.Context(), env, NewConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResponse(resp, lid, env.Root.ContentHash, true); err != nil {
		t.Fatalf("wire response: %v", err)
	}
	local, err := d.DispatchEnvelope(t.Context(), env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(responseSignatures(local)) != 0 {
		t.Fatal("an in-process response was signed")
	}
}

// TestRefusalNamesAHashableRootByItsHash is carried-request DRAFT 4 §3a's
// F117 at the responder: a root that does not decode as an EXECUTE (an
// integer operation) is an entity this peer can hash, so its refusal names
// that hash; only a root with no computable hash names none. Mutations:
// SignWireResponse(resp, hash.Hash{}) in DispatchEnvelope's undecoded arm
// (F114's reading 1) → the dispatch row fails; read root.ContentHash in
// RefusedRootHash rather than recomputing → "a carried hash that does not
// bind" fails.
func TestRefusalNamesAHashableRootByItsHash(t *testing.T) {
	localKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	lid, _ := localKP.IdentityEntity()
	body, err := ecf.Encode(map[string]any{"request_id": "f117-1", "uri": entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree"), "operation": 5})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.DispatchEnvelope(t.Context(), entity.NewEnvelope(root, nil), NewConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResponse(resp, lid, root.ContentHash, true); err != nil {
		t.Fatalf("an integer-operation root's refusal does not name its hash: %v", err)
	}
	if rd, _ := types.ExecuteResponseDataFromEntity(resp.Root); rd.Status != 400 || rd.RequestID != "f117-1" {
		t.Fatalf("answered %d with request_id %q, want 400 carrying f117-1", rd.Status, rd.RequestID)
	}

	forged := root
	forged.ContentHash.Digest[0] ^= 0xff
	for _, r := range []struct {
		name string
		root entity.Entity
		want hash.Hash
	}{
		{"a root that hashes", root, root.ContentHash},
		{"a carried hash that does not bind: the recomputed one", forged, root.ContentHash},
		{"no type: no hash", entity.Entity{Data: root.Data, ContentHash: root.ContentHash}, hash.Hash{}},
		{"no data: no hash", entity.Entity{Type: types.TypeExecute, ContentHash: root.ContentHash}, hash.Hash{}},
		{"nothing read", entity.Entity{}, hash.Hash{}},
	} {
		if got := RefusedRootHash(r.root); got != r.want {
			t.Errorf("%s: got %s, want %s", r.name, got, r.want)
		}
	}
}
