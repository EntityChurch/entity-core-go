package protocol

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// withMember re-encodes an EXECUTE's data with one member set to a raw value
// of any shape — the way a wire sender writes a member go's own struct would
// never let it mistype.
func withMember(t *testing.T, ed types.ExecuteData, key string, val any) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(ed)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := ecf.Decode(raw, &m); err != nil {
		t.Fatal(err)
	}
	m[key] = val
	out, err := ecf.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(out))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestAnExtensionMemberIsNotJudgedAtMemberTypes is the amendment's D-9
// (PROPOSAL-POST-0.8.3.28 DRAFT 2; §2.10): core member types judges only
// §3.2's members. A mistyped deliver_token or durability_request on a request
// whose signature fails is 401 — the answer every peer gives, whichever
// extensions it runs — and on a request the order admits, the extension
// refuses it with its own code (deliver_token, with deliver_to: 400
// missing_deliver_token). Until 2026-10-18 go typed both in the core decode
// and answered 400 invalid_request ahead of the signature.
//
// Mutation: decode deliver_token / durability_request as typed fields in
// ExecuteDataFromEntity again → the forged rows read 400, not 401.
func TestAnExtensionMemberIsNotJudgedAtMemberTypes(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	forgerKP, _ := crypto.Generate()
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ext", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	exp := capability.FreshnessNow() + 5_000
	caps := capFromLocal(t, localKP, callerID, "app/ext")
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = callerID.ContentHash
	cs.RemotePeerID = callerKP.PeerID()
	params, _ := ecf.Encode(callerID)

	send := func(key string, val any, deliverTo *types.DeliverySpec, signer crypto.Keypair) (uint, string) {
		ed := types.ExecuteData{
			RequestID: "ext-1", URI: entity.PathToURI("/" + local + "/app/ext"), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash,
			Audience: local, ExpiresAt: &exp, Params: params, DeliverTo: deliverTo,
		}
		root := withMember(t, ed, key, val)
		sig, _ := types.SignatureData{Target: root.ContentHash, Signer: callerID.ContentHash,
			Algorithm: crypto.KeyTypeString(signer.KeyType), Signature: signer.Sign(root.ContentHash.Bytes())}.ToEntity()
		env := entity.Envelope{Root: root, Included: map[hash.Hash]entity.Entity{
			callerID.ContentHash: callerID, sig.ContentHash: sig,
		}}
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		return dispatchStatusCode(t, d, env, cs)
	}

	for _, key := range []string{"deliver_token", "durability_request"} {
		if st, code := send(key, uint64(5), nil, forgerKP); st != 401 {
			t.Errorf("%s mistyped, signature fails: got (%d, %q), want 401 — never a core member-types 400", key, st, code)
		}
	}
	if st, code := send("deliver_token", uint64(5), nil, callerKP); st != 200 {
		t.Errorf("deliver_token mistyped with no deliver_to, admitted: got (%d, %q), want 200 — no extension reads it", st, code)
	}
	spec := &types.DeliverySpec{URI: entity.PathToURI("/" + string(callerKP.PeerID()) + "/system/inbox"), Operation: "deliver"}
	if st, code := send("deliver_token", uint64(5), spec, callerKP); st != 400 || code != "missing_deliver_token" {
		t.Errorf("deliver_token mistyped with deliver_to, admitted: got (%d, %q), want the extension's 400 missing_deliver_token", st, code)
	}
	if st, code := send("durability_request", uint64(5), nil, callerKP); st != 400 || code != "invalid_request" {
		t.Errorf("durability_request mistyped, admitted: got (%d, %q), want the extension's 400 invalid_request", st, code)
	}
}

// TestExecuteDataDecodeHoldsExtensionMembersApart is D-9 at the decoder: a
// mistyped extension member does not fail the core decode, is zero, and is
// flagged; a well-typed one decodes; the flags are never encoded.
func TestExecuteDataDecodeHoldsExtensionMembersApart(t *testing.T) {
	tok, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
	base := types.ExecuteData{RequestID: "r", URI: "entity://x/a", Operation: "get", Params: cbor.RawMessage{0xf6}}

	good := base
	good.DeliverToken = tok.ContentHash
	ge, _ := good.ToEntity()
	gd, err := types.ExecuteDataFromEntity(ge)
	if err != nil || gd.DeliverToken != tok.ContentHash || gd.DeliverTokenMalformed {
		t.Fatalf("well-typed deliver_token: got (%v, malformed=%v, err=%v)", gd.DeliverToken, gd.DeliverTokenMalformed, err)
	}

	bad := withMember(t, base, "deliver_token", "not a hash")
	bd, err := types.ExecuteDataFromEntity(bad)
	if err != nil {
		t.Fatalf("a mistyped extension member failed the core decode: %v", err)
	}
	if !bd.DeliverToken.IsZero() || !bd.DeliverTokenMalformed {
		t.Fatalf("mistyped deliver_token: got (%v, malformed=%v), want zero and flagged", bd.DeliverToken, bd.DeliverTokenMalformed)
	}
	re, _ := bd.ToEntity()
	var m map[string]any
	_ = ecf.Decode(re.Data, &m)
	for k := range m {
		if k != "request_id" && k != "uri" && k != "operation" && k != "params" {
			t.Errorf("re-encoded EXECUTE carries %q", k)
		}
	}

	// A §3.2 member still fails the core decode: that is member types.
	if _, err := types.ExecuteDataFromEntity(withMember(t, base, "audience", uint64(5))); err == nil {
		t.Fatal("a mistyped audience decoded: core member types stopped judging §3.2's members")
	}
}
