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

// TestVerifyResponseForAudience drives core -M M2's acceptance rule at the
// caller: a request whose audience is the session's peer verifies under the
// session key; one whose audience is another peer verifies only under a
// carried system/peer deriving to that audience. Mutations: fall back to the
// session key for another audience → "the session peer answers for X"
// passes; skip the derivation check → "a carried stranger" passes; stop at
// the first carried candidate → "a decoy first" flakes.
func TestVerifyResponseForAudience(t *testing.T) {
	session, _ := crypto.Generate()
	far, _ := crypto.Generate()
	stranger, _ := crypto.Generate()
	sid, _ := session.IdentityEntity()
	fid, _ := far.IdentityEntity()
	xid, _ := stranger.IdentityEntity()
	sent := hash.Hash{Digest: [64]byte{7}}
	sign := func(kp crypto.Keypair, id entity.Entity, carry ...entity.Entity) entity.Envelope {
		t.Helper()
		env, err := SignResponse(kp, id.ContentHash, responseFixture(t, 200), sent, hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range carry {
			env.Include(e)
		}
		return env
	}
	sPID, fPID := session.PeerID(), string(far.PeerID())

	if err := VerifyResponseForAudience(sign(session, sid), sid, sPID, string(sPID), sent); err != nil {
		t.Fatalf("audience is the session's peer, signed by it: %v", err)
	}
	if err := VerifyResponseForAudience(sign(session, sid), sid, sPID, "", sent); err != nil {
		t.Fatalf("no audience, signed by the session's peer: %v", err)
	}
	if err := VerifyResponseForAudience(sign(far, fid, fid), sid, sPID, fPID, sent); err != nil {
		t.Fatalf("audience X, signed by X carrying X's system/peer: %v", err)
	}
	if err := VerifyResponseForAudience(sign(session, sid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("audience X, answered by the session's peer: got %v, want %v", err, ErrResponseSignature)
	}
	if err := VerifyResponseForAudience(sign(far, fid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("audience X, signed by X, X's system/peer not carried: got %v", err)
	}
	if err := VerifyResponseForAudience(sign(stranger, xid, xid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("audience X, a carried stranger signs: got %v", err)
	}
	// X's entity carried, but the signature is the session peer's.
	if err := VerifyResponseForAudience(sign(session, sid, fid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("audience X carried, signed by the session's peer: got %v", err)
	}
	// A decoy carried beside X's: every candidate is tried.
	if err := VerifyResponseForAudience(sign(far, fid, xid, fid), sid, sPID, fPID, sent); err != nil {
		t.Fatalf("audience X with a decoy carried: %v", err)
	}
}

// TestVerifyResponseForAudience_TheDrainRefusalIsTheSessionPeersOwn drives
// -M Am. 2 §10.1 (R-M1) at the caller: the drain's 503 session_closing,
// judged before member types, is the session's peer's own, outside M2, and
// is accepted under the session's key whatever the request's audience.
// Nothing else the session's key signs is, for another audience.
// Mutations: drop the session_closing branch → "the session's peer drains"
// is discarded (the wait runs to its deadline); accept any 503 → "another
// 503" passes; accept session_closing under any carried signer → "a
// stranger's session_closing" passes.
func TestVerifyResponseForAudience_TheDrainRefusalIsTheSessionPeersOwn(t *testing.T) {
	session, _ := crypto.Generate()
	far, _ := crypto.Generate()
	stranger, _ := crypto.Generate()
	sid, _ := session.IdentityEntity()
	fid, _ := far.IdentityEntity()
	xid, _ := stranger.IdentityEntity()
	sent := hash.Hash{Digest: [64]byte{9}}
	refusal := func(status uint, code string) entity.Envelope {
		t.Helper()
		errEnt, err := types.ErrorData{Code: code, Message: "m"}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ecf.Encode(errEnt)
		if err != nil {
			t.Fatal(err)
		}
		root, err := types.ExecuteResponseData{RequestID: "r-1", Status: status, Result: raw}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return entity.NewEnvelope(root, nil)
	}
	sign := func(resp entity.Envelope, kp crypto.Keypair, id entity.Entity, carry ...entity.Entity) entity.Envelope {
		t.Helper()
		env, err := SignResponse(kp, id.ContentHash, resp, sent, hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range carry {
			env.Include(e)
		}
		return env
	}
	sPID, fPID := session.PeerID(), string(far.PeerID())
	closing := refusal(503, "session_closing")

	if !IsSessionClosing(closing) || IsSessionClosing(refusal(503, "service_unavailable")) || IsSessionClosing(refusal(400, "session_closing")) {
		t.Fatal("IsSessionClosing reads status and code both")
	}
	if err := VerifyResponseForAudience(sign(closing, session, sid), sid, sPID, fPID, sent); err != nil {
		t.Fatalf("the session's peer drains, audience X: %v", err)
	}
	if err := VerifyResponseForAudience(sign(closing, far, fid, fid), sid, sPID, fPID, sent); err != nil {
		t.Fatalf("X drains, X's system/peer carried: %v", err)
	}
	if err := VerifyResponseForAudience(sign(refusal(503, "service_unavailable"), session, sid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("another 503 by the session's peer, audience X: got %v", err)
	}
	if err := VerifyResponseForAudience(sign(refusal(403, "capability_denied"), session, sid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("a 403 by the session's peer, audience X: got %v", err)
	}
	if err := VerifyResponseForAudience(sign(closing, stranger, xid, xid), sid, sPID, fPID, sent); !errors.Is(err, ErrResponseSignature) {
		t.Fatalf("a stranger's session_closing, audience X: got %v", err)
	}
}
