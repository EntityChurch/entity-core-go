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

	signed, err := SignResponse(responder, rid.ContentHash, responseFixture(t, 200), sent, hash.AlgorithmSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResponse(signed, rid, sent); err != nil {
		t.Fatalf("a response signed by its responder, naming the request sent: %v", err)
	}
	if rd, _ := types.ExecuteResponseDataFromEntity(signed.Root); rd.Request != sent {
		t.Fatalf("SignResponse did not set request: %v", rd.Request)
	}

	t.Run("another request", func(t *testing.T) {
		if err := VerifyResponse(signed, rid, other); !errors.Is(err, ErrResponseRequest) {
			t.Fatalf("got %v, want ErrResponseRequest", err)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		forged, _ := SignResponse(stranger, sid.ContentHash, responseFixture(t, 200), sent, hash.AlgorithmSHA256)
		if err := VerifyResponse(forged, rid, sent); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("signer field names the responder, key is another", func(t *testing.T) {
		forged, _ := SignResponse(stranger, rid.ContentHash, responseFixture(t, 200), sent, hash.AlgorithmSHA256)
		if err := VerifyResponse(forged, rid, sent); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("altered after signing", func(t *testing.T) {
		rd, _ := types.ExecuteResponseDataFromEntity(signed.Root)
		rd.Status = 403
		root, _ := rd.ToEntity()
		altered := entity.NewEnvelope(root, signed.Included)
		if err := VerifyResponse(altered, rid, sent); !errors.Is(err, ErrResponseSignature) {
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
			bogus, _ := types.SignatureData{Target: signed.Root.ContentHash, Signer: id.ContentHash,
				Signature: kp.Sign(signed.Root.ContentHash.Bytes())}.ToEntity()
			env.Include(bogus)
		}
		if err := VerifyResponse(env, rid, sent); err != nil {
			t.Fatalf("the responder's own signature is present and valid: %v", err)
		}
	})
	t.Run("request but no signature", func(t *testing.T) {
		rd, _ := types.ExecuteResponseDataFromEntity(signed.Root)
		root, _ := rd.ToEntity()
		if err := VerifyResponse(entity.NewEnvelope(root, nil), rid, sent); !errors.Is(err, ErrResponseSignature) {
			t.Fatalf("got %v, want ErrResponseSignature", err)
		}
	})
	t.Run("unsigned, on every binding", func(t *testing.T) {
		if err := VerifyResponse(responseFixture(t, 200), rid, sent); !errors.Is(err, ErrResponseUnsigned) {
			t.Fatalf("got %v, want ErrResponseUnsigned", err)
		}
	})
	t.Run("signed, responder unknown", func(t *testing.T) {
		if err := VerifyResponse(signed, entity.Entity{}, sent); !errors.Is(err, ErrResponseSignature) {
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
	if err := VerifyResponse(resp, lid, RequestName(env)); err != nil {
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

// TestRefusalNamesTheEnvelope is carried-request DRAFT 6 §3a's F114 at the
// responder: a root that does not decode as an EXECUTE (an integer operation)
// is an entity, and its envelope passed every hash, so its refusal names the
// envelope. Mutation: SignWireResponse(resp, hash.Hash{}) in DispatchEnvelope's
// undecoded arm → this fails; name env.Root.ContentHash there (DRAFT 4) → this
// fails too.
func TestRefusalNamesTheEnvelope(t *testing.T) {
	localKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	lid, _ := localKP.IdentityEntity()
	body, err := ecf.Encode(map[string]any{"request_id": "f114-1", "uri": entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree"), "operation": 5})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
	if err != nil {
		t.Fatal(err)
	}
	beside, err := entity.NewEntity("test/beside", cbor.RawMessage{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	env := entity.NewEnvelope(root, nil)
	env.Include(beside)
	resp, err := d.DispatchEnvelope(t.Context(), env, NewConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResponse(resp, lid, RequestName(env)); err != nil {
		t.Fatalf("an integer-operation root's refusal does not name its envelope: %v", err)
	}
	if err := VerifyResponse(resp, lid, root.ContentHash); !errors.Is(err, ErrResponseRequest) {
		t.Fatalf("the refusal names the root, not the envelope (DRAFT 4's name, F120): %v", err)
	}
	if rd, _ := types.ExecuteResponseDataFromEntity(resp.Root); rd.Status != 400 || rd.RequestID != "f114-1" {
		t.Fatalf("answered %d with request_id %q, want 400 carrying f114-1", rd.Status, rd.RequestID)
	}
}
