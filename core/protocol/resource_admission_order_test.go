package protocol

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestResourceAdmissionPrecedesResolutionScopeAndOnce is §6.5's order as the
// amendment's F128 row restates it (PROPOSAL-POST-0.8.3.28 Part C): resource
// admission (400 invalid_path) comes before handler resolution (404) and
// scope (403), because an inadmissible target is a fault in the caller's own
// bytes, the same for every caller — and so before the once step, which is
// last. Until 2026-10-17 go
// admitted resources after the once step: a once request with a bad target
// was recorded, then refused, and its honest retry drew 409.
//
// Mutation: move the resource-admission block back below onceStep → the
// once rows read 409 on the retry, and the out-of-scope and no-handler rows
// read 403 and 404.
func TestResourceAdmissionPrecedesResolutionScopeAndOnce(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	d.Once = NewOnceRecord(60_000, DefaultOncePerAuthor, DefaultOnceTotal, 0, 0) // quiet period long over
	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	now := capability.FreshnessNow()
	exp := now + 5_000
	yes := true
	wide := capFromLocal(t, localKP, callerID, "app/ord")
	narrow := narrowCapFromLocal(t, localKP, callerID)
	bad := &types.ResourceTarget{Targets: []string{"/" + local + "/a//b"}}
	good := &types.ResourceTarget{Targets: []string{"/" + local + "/a/b"}}

	send := func(path string, caps []entity.Entity, res *types.ResourceTarget, once *bool, rid string) (uint, string) {
		ed := types.ExecuteData{
			RequestID: rid, URI: entity.PathToURI("/" + local + "/" + path), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash, Resource: res,
			Audience: local, ExpiresAt: &exp, Once: once,
		}
		env := signExecuteAs(t, callerKP, callerID, ed)
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		cs := NewConnectionState()
		cs.Completed = true
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		return dispatchStatusCode(t, d, env, cs)
	}

	if st, code := send("app/ord", wide, bad, &yes, "once-1"); st != 400 || code != "invalid_path" {
		t.Fatalf("once, a bad target: got (%d, %q), want 400 invalid_path", st, code)
	}
	if h.ran {
		t.Fatal("the handler ran for a refused request")
	}
	if st, code := send("app/ord", wide, good, &yes, "once-1"); st != 200 {
		t.Fatalf("the same (author, request_id), a good target: got (%d, %q), want 200 — the refused request was recorded", st, code)
	}
	if st, code := send("app/ord", narrow, bad, nil, "scope-1"); st != 400 || code != "invalid_path" {
		t.Fatalf("outside its scope, a bad target: got (%d, %q), want 400 invalid_path before 403", st, code)
	}
	if st, code := send("app/none", wide, bad, nil, "none-1"); st != 400 || code != "invalid_path" {
		t.Fatalf("no handler, a bad target: got (%d, %q), want 400 invalid_path before 404", st, code)
	}
}

// capFromLocal is narrowCapFromLocal for one named handler, any resource.
func capFromLocal(t *testing.T, localKP crypto.Keypair, grantee entity.Entity, handlerPattern string) []entity.Entity {
	t.Helper()
	localID, err := localKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	capEnt, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   grantee.ContentHash,
		CreatedAt: 1,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{
		Target: capEnt.ContentHash, Signer: localID.ContentHash,
		Algorithm: crypto.KeyTypeString(localKP.KeyType), Signature: localKP.Sign(capEnt.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return []entity.Entity{capEnt, localID, sig}
}

// TestAnyAuthorSignatureOverTheRootSuffices is the amendment's D-5 leaning
// (a): a second signature over the root — one forged under the author's
// hash, one by another signer — is ignored, and the author's own suffices.
// The included map's order is Go's, randomised per iteration, so 32 runs
// make a first-match verifier fail with near certainty. Mutation: return
// the first signature over the root, as before 2026-10-17 → this fails.
func TestAnyAuthorSignatureOverTheRootSuffices(t *testing.T) {
	authorKP, _ := crypto.Generate()
	forgerKP, _ := crypto.Generate()
	otherKP, _ := crypto.Generate()
	authorID, _ := authorKP.IdentityEntity()
	otherID, _ := otherKP.IdentityEntity()
	ed := types.ExecuteData{RequestID: "d5", URI: "entity://x/app/ord", Operation: "get", Author: authorID.ContentHash, Audience: "x"}
	env := signExecuteAs(t, authorKP, authorID, ed)
	for _, s := range []struct {
		kp     crypto.Keypair
		signer entity.Entity
	}{{forgerKP, authorID}, {otherKP, otherID}} {
		sig, err := types.SignatureData{
			Target: env.Root.ContentHash, Signer: s.signer.ContentHash,
			Algorithm: crypto.KeyTypeString(s.kp.KeyType), Signature: s.kp.Sign(env.Root.ContentHash.Bytes()),
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		env.Included[sig.ContentHash] = sig
	}
	env.Included[otherID.ContentHash] = otherID
	for i := 0; i < 32; i++ {
		if _, err := authenticateRequest(env); err != nil {
			t.Fatalf("run %d: an honest request with two extra signatures over its root was refused: %v", i, err)
		}
	}
	forged := signExecuteAs(t, forgerKP, authorID, ed)
	if _, err := authenticateRequest(forged); err == nil {
		t.Fatal("a request whose only signature over the root is forged verified")
	}
}

// TestConnectOperationMembersAtStep4 is the amendment's D-6, D-7 and D-13 on
// an established session: §4.7's order — the operation (501), the state
// (409), then the members (step 4), where a connect operation carrying any of
// author, capability, audience or expires_at is refused, and so is once.
// Mutations: drop the step-4 member refusal → the authored, audience-only and
// expires_at-only renews read 200; judge once, S-5's audience or the
// structure step before the connect branch again → the unimplemented-op and
// second-authenticate rows read 400 (G-K32-1).
func TestConnectOperationMembersAtStep4(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	callerID, _ := callerKP.IdentityEntity()
	yes := true
	exp := capability.FreshnessNow() + 5_000
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = callerID.ContentHash
	cs.RemotePeerID = callerKP.PeerID()
	params := emptyParamsRaw(t)
	for _, r := range []struct {
		name     string
		ed       types.ExecuteData
		wantSt   uint
		wantCode string
	}{
		{"renew carrying an author → 400", types.ExecuteData{Operation: "renew", Author: callerID.ContentHash, Audience: string(localKP.PeerID()), ExpiresAt: &exp}, 400, "invalid_request"},
		{"once on an unimplemented connect operation → 501 first", types.ExecuteData{Operation: "frobnicate", Once: &yes, ExpiresAt: &exp}, 501, "unsupported_operation"},
		{"once on a second authenticate → 409 first", types.ExecuteData{Operation: "authenticate", Once: &yes, ExpiresAt: &exp}, 409, "connection_already_established"},
		{"once on renew → 400", types.ExecuteData{Operation: "renew", Once: &yes, ExpiresAt: &exp}, 400, "invalid_request"},
		// G-K32-1 (keystone -18-a §3): authored forms, as keystone sends them
		// — author and expires_at, no audience. S-5's audience gate and the
		// structure step ran ahead of the connect branch and answered 400.
		{"author, expires_at, once on an unimplemented connect operation → 501 first", types.ExecuteData{Operation: "frobnicate", Author: callerID.ContentHash, Once: &yes, ExpiresAt: &exp}, 501, "unsupported_operation"},
		{"author, expires_at, once on a second authenticate → 409 first", types.ExecuteData{Operation: "authenticate", Author: callerID.ContentHash, Once: &yes, ExpiresAt: &exp}, 409, "connection_already_established"},
		{"author naming another audience on a second authenticate → 409 first", types.ExecuteData{Operation: "authenticate", Author: callerID.ContentHash, Audience: "not-this-peer"}, 409, "connection_already_established"},
		// D-13: the four authoring members, each alone, unsigned.
		{"renew carrying audience alone → 400", types.ExecuteData{Operation: "renew", Audience: string(localKP.PeerID())}, 400, "invalid_request"},
		{"renew carrying expires_at alone → 400", types.ExecuteData{Operation: "renew", ExpiresAt: &exp}, 400, "invalid_request"},
		{"unimplemented connect operation carrying audience → 501 first", types.ExecuteData{Operation: "frobnicate", Audience: string(localKP.PeerID())}, 501, "unsupported_operation"},
	} {
		t.Run(r.name, func(t *testing.T) {
			ed := r.ed
			ed.RequestID, ed.URI, ed.Params = "c-1", "system/protocol/connect", params
			root, err := ed.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			env := entity.NewEnvelope(root, nil)
			if !ed.Author.IsZero() {
				env = signExecuteAs(t, callerKP, callerID, ed)
			}
			if st, code := dispatchStatusCode(t, d, env, cs); st != r.wantSt || code != r.wantCode {
				t.Fatalf("got (%d, %q), want (%d, %q)", st, code, r.wantSt, r.wantCode)
			}
		})
	}
}

// emptyParamsRaw is §3.2's empty-params shape: a primitive/any entity whose
// data is the empty map. params is required and is an entity (D-2), so a
// fixture that is about something else sends this.
func emptyParamsRaw(t *testing.T) cbor.RawMessage {
	t.Helper()
	e, err := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestParamsIsAnEntityAtMemberTypes is the amendment's D-2 leaning (b), with
// the binding: params = {} and a params whose content_hash does not bind are
// each 400 invalid_request at member types — ahead of the signature, so a
// forged one reads 400, not 401. Mutation: drop the paramsIsEntity step →
// both rows read 401.
func TestParamsIsAnEntityAtMemberTypes(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	forgerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	callerID, _ := callerKP.IdentityEntity()
	exp := capability.FreshnessNow() + 5_000
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = callerID.ContentHash
	cs.RemotePeerID = callerKP.PeerID()
	emptyMap, _ := ecf.Encode(map[string]any{})
	good, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
	falseHash := good.ContentHash
	falseHash.Digest[0] ^= 0xff
	lying, _ := ecf.Encode(map[string]any{"type": good.Type, "data": good.Data, "content_hash": falseHash})
	for name, params := range map[string]cbor.RawMessage{"params = {}": emptyMap, "params whose hash does not bind": lying} {
		t.Run(name, func(t *testing.T) {
			raw, err := ecf.Encode(types.ExecuteData{
				RequestID: "p-1", URI: entity.PathToURI("/" + string(localKP.PeerID()) + "/app/x"), Operation: "get",
				Author: callerID.ContentHash, Audience: string(localKP.PeerID()), ExpiresAt: &exp, Params: params,
			})
			if err != nil {
				t.Fatal(err)
			}
			root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			sig, _ := types.SignatureData{Target: root.ContentHash, Signer: callerID.ContentHash,
				Algorithm: crypto.KeyTypeString(forgerKP.KeyType), Signature: forgerKP.Sign(root.ContentHash.Bytes())}.ToEntity()
			env := entity.NewEnvelope(root, nil)
			env.Include(callerID)
			env.Include(sig)
			if st, code := dispatchStatusCode(t, d, env, cs); st != 400 || code != "invalid_request" {
				t.Fatalf("got (%d, %q), want 400 invalid_request at member types", st, code)
			}
		})
	}
}

// TestResourceAdmissionIsF157 is §6.5's admission arm as 0.8.3.29 rules it
// (F157): an entry of targets or exclude, as written, is refused 400
// invalid_path for a null byte, an empty segment, or a NEVER_MATCH form — and
// for nothing else. validate_absolute_path's peer-id test is not an admission
// rule, because an entry may be a pattern: until 2026-10-18 go ran it here
// and refused `exclude: ["/*/secret"]`.
//
// Mutation: restore store.ValidateAbsolutePath(Canonicalize(p)) in
// inadmissibleResourcePath → the "/*/secret" exclude reads 400.
func TestResourceAdmissionIsF157(t *testing.T) {
	local := crypto.PeerID("12D3KooWQYhTNQdmr3ArTeUHRYzFg94BKyTkoWBDWez9kSCVe2Xo")
	refused := []string{"a//b", "/" + string(local) + "//b", "./a", "../a", "*/a", capability.NeverMatch, "a\x00b"}
	for _, p := range refused {
		if inadmissibleResourcePath(p, local) == "" {
			t.Errorf("%q: admitted, want 400 invalid_path", p)
		}
	}
	admitted := []string{"", "*", "a/b", "/*/secret", "/*/*", "/" + string(local) + "/a/*"}
	for _, p := range admitted {
		if msg := inadmissibleResourcePath(p, local); msg != "" {
			t.Errorf("%q: refused (%s), want admitted — an entry may be a pattern", p, msg)
		}
	}

	// On the wire: a pattern exclude reaches the handler.
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	lp := string(localKP.PeerID())
	exp := capability.FreshnessNow() + 5_000
	caps := capFromLocal(t, localKP, callerID, "app/ord")
	ed := types.ExecuteData{
		RequestID: "f157-1", URI: entity.PathToURI("/" + lp + "/app/ord"), Operation: "get",
		Author: callerID.ContentHash, Capability: caps[0].ContentHash,
		Resource: &types.ResourceTarget{Targets: []string{"/" + lp + "/a/b"}, Exclude: []string{"/*/secret"}},
		Audience: lp, ExpiresAt: &exp,
	}
	env := signExecuteAs(t, callerKP, callerID, ed)
	for _, e := range caps {
		env.Included[e.ContentHash] = e
	}
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = callerID.ContentHash
	cs.RemotePeerID = callerKP.PeerID()
	if st, code := dispatchStatusCode(t, d, env, cs); st != 200 {
		t.Fatalf(`exclude ["/*/secret"]: got (%d, %q), want 200 — a pattern exclude is admissible`, st, code)
	}
}
