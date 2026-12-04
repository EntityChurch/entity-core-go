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

// extMemberSender is a dispatcher with one compiled handler at app/ext and
// a completed secure session for the caller. Its send dispatches one EXECUTE
// signed by signer, with key set to val (key "" sets nothing), and answers
// the status and error code.
type extMemberSender struct {
	h        *grant813OKHandler
	callerKP crypto.Keypair
	send     func(key string, val any, deliverTo *types.DeliverySpec, signer crypto.Keypair) (uint, string)
}

func newExtMemberSender(t *testing.T) extMemberSender {
	t.Helper()
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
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
		var root entity.Entity
		if key == "" {
			var err error
			if root, err = ed.ToEntity(); err != nil {
				t.Fatal(err)
			}
		} else {
			root = withMember(t, ed, key, val)
		}
		sig, _ := types.SignatureData{Target: root.ContentHash, Signer: callerID.ContentHash,
			Signature: signer.Sign(root.ContentHash.Bytes())}.ToEntity()
		env := entity.Envelope{Root: root, Included: map[hash.Hash]entity.Entity{
			callerID.ContentHash: callerID, sig.ContentHash: sig,
		}}
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		return dispatchStatusCode(t, d, env, cs)
	}
	return extMemberSender{h: h, callerKP: callerKP, send: send}
}

// TestAnExtensionMemberIsNotJudgedAtMemberTypes is the amendment's D-9
// (PROPOSAL-POST-0.8.3.28 DRAFT 2; §2.10): core member types judges only
// §3.2's members. A mistyped deliver_token on a request whose signature
// fails is 401 — the answer every peer gives, whichever extensions it runs —
// and on a request the order admits, the extension refuses it with its own
// code (with deliver_to: 400 missing_deliver_token). Until 2026-10-18 go
// typed it in the core decode and answered 400 invalid_request ahead of the
// signature.
//
// Mutation: decode deliver_token as a typed field in ExecuteDataFromEntity
// again → the forged row reads 400, not 401.
func TestAnExtensionMemberIsNotJudgedAtMemberTypes(t *testing.T) {
	x := newExtMemberSender(t)
	forgerKP, _ := crypto.Generate()
	if st, code := x.send("deliver_token", uint64(5), nil, forgerKP); st != 401 {
		t.Errorf("deliver_token mistyped, signature fails: got (%d, %q), want 401 — never a core member-types 400", st, code)
	}
	if st, code := x.send("deliver_token", uint64(5), nil, x.callerKP); st != 200 {
		t.Errorf("deliver_token mistyped with no deliver_to, admitted: got (%d, %q), want 200 — no extension reads it", st, code)
	}
	spec := &types.DeliverySpec{URI: entity.PathToURI("/" + string(x.callerKP.PeerID()) + "/system/inbox"), Operation: "deliver"}
	if st, code := x.send("deliver_token", uint64(5), spec, x.callerKP); st != 400 || code != "missing_deliver_token" {
		t.Errorf("deliver_token mistyped with deliver_to, admitted: got (%d, %q), want the extension's 400 missing_deliver_token", st, code)
	}
}

// TestADurabilityRequestIsAnUnknownMemberAndIgnored: go no longer implements
// the archived durability extension, so an EXECUTE's durability_request is a
// member nothing reads, and an unknown member is ignored (ADR-0002
// MUST-ignore). Well-formed or not, must_have or not, the request is
// dispatched and answered exactly as the same request without it — never a
// 400 for its shape, never a 412 for a level, never a refusal ahead of the
// handler.
//
// Mutation: restore a typed decode of durability_request, or any refusal of
// it in dispatch → a row below reads 400 / 412, or the handler does not run.
func TestADurabilityRequestIsAnUnknownMemberAndIgnored(t *testing.T) {
	x := newExtMemberSender(t)
	wantSt, wantCode := x.send("", nil, nil, x.callerKP)
	if wantSt != 200 || !x.h.ran {
		t.Fatalf("baseline without durability_request: got (%d, %q, ran=%v), want 200 and the handler run", wantSt, wantCode, x.h.ran)
	}
	for name, val := range map[string]any{
		"well-formed, must_have": map[string]any{"level": "replicated", "must_have": true},
		"unknown level":          map[string]any{"level": "nonsense"},
		"mistyped":               uint64(5),
	} {
		x.h.ran = false
		st, code := x.send("durability_request", val, nil, x.callerKP)
		if st != wantSt || code != wantCode || !x.h.ran {
			t.Errorf("durability_request %s: got (%d, %q, ran=%v), want (%d, %q) and the handler run — an unknown member is ignored",
				name, st, code, x.h.ran, wantSt, wantCode)
		}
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
