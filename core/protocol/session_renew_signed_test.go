package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// renewSession establishes a session for kp at d over binding and returns its
// state and the handshake token the authenticate delivered.
func renewSession(t *testing.T, d *Dispatcher, localKP, kp crypto.Keypair, binding []byte) (*ConnectionState, hash.Hash) {
	t.Helper()
	cs := NewConnectionState()
	cs.SessionBinding = binding
	cs.SessionChannel = "ecs"
	auth, err := CreateSessionAuthenticate(kp, localKP.PeerID(), "ecs", binding,
		[]string{"ecfv1-sha256"}, DefaultAdvertisedKeyTypes(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.DispatchEnvelope(context.Background(), auth, cs)
	if err != nil {
		t.Fatal(err)
	}
	return cs, grantTokenOf(t, resp)
}

func grantTokenOf(t *testing.T, resp entity.Envelope) hash.Hash {
	t.Helper()
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Status != 200 {
		st, code := statusAndCodeOf(t, resp)
		t.Fatalf("answered %d/%q, want 200", st, code)
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		t.Fatal(err)
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &g); err != nil || g.Token.IsZero() {
		t.Fatalf("result is not a grant naming a token: %v", err)
	}
	return g.Token
}

func renewEnv(t *testing.T, kp crypto.Keypair, binding []byte, replaces hash.Hash) entity.Envelope {
	t.Helper()
	env, err := CreateSessionRenew(kp, "ecs", binding, replaces, hash.AlgorithmSHA256)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// TestRenew_IsSigned is core -E E1's owed rows at the granter: a signed renew
// naming the delivered token mints a fresh one and revokes the replaced
// token; the same renew presented again is 403 capability_revoked (the token
// it names is no longer the last delivered); a renew naming the token now
// delivered passes. Mutation: drop step 3 → the second presentation is 200;
// let a renew reuse the cached token → the second presentation is 200.
func TestRenew_IsSigned(t *testing.T) {
	d, localKP := rev3Harness(t)
	kp, _ := crypto.Generate()
	binding := make([]byte, 32)
	binding[0] = 7
	cs, t1 := renewSession(t, d, localKP, kp, binding)

	first := renewEnv(t, kp, binding, t1)
	resp, err := d.DispatchEnvelope(context.Background(), first, cs)
	if err != nil {
		t.Fatal(err)
	}
	t2 := grantTokenOf(t, resp)
	if t2 == t1 {
		t.Fatal("renew handed back the token it replaces; a renew mints fresh")
	}
	if !d.LocationIndex.Has(capability.RevocationPathFor(t1)) {
		t.Error("the token renew replaced is not revoked (§4.2)")
	}
	resp, err = d.DispatchEnvelope(context.Background(), first, cs)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusAndCodeOf(t, resp); st != 403 || code != "capability_revoked" {
		t.Errorf("the same renew presented again answered %d/%q, want 403/capability_revoked", st, code)
	}
	if !cs.Completed {
		t.Error("a refused renew left the session unestablished")
	}
	resp, err = d.DispatchEnvelope(context.Background(), renewEnv(t, kp, binding, t2), cs)
	if err != nil {
		t.Fatal(err)
	}
	if t3 := grantTokenOf(t, resp); t3 == t2 {
		t.Error("the second renew handed back the token it replaces")
	}
}

// TestRenew_ExpiredReplacesPasses is E1 step 3's "an expired replaces
// passes": the step reads the last-delivered record, never the token's
// expiry. The slot is made to name a token already past its expires_at.
// Mutation: make step 3 judge expiry → 403.
func TestRenew_ExpiredReplacesPasses(t *testing.T) {
	d, localKP := rev3Harness(t)
	kp, _ := crypto.Generate()
	binding := make([]byte, 32)
	cs, _ := renewSession(t, d, localKP, kp, binding)

	past := uint64(1)
	localID, err := localKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	expired, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}}},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   cs.RemoteIdentityHash,
		CreatedAt: 0,
		ExpiresAt: &past,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Store.Put(expired); err != nil {
		t.Fatal(err)
	}
	unlock := LockSessionSlot(string(localKP.PeerID()), cs.RemoteIdentityHash)
	_, err = WriteMintedSession(d.Store, d.LocationIndex, string(localKP.PeerID()), string(kp.PeerID()), nil,
		cs.RemoteIdentityHash, expired, 0, past)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.DispatchEnvelope(context.Background(), renewEnv(t, kp, binding, expired.ContentHash), cs)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusAndCodeOf(t, resp); st != 200 {
		t.Errorf("a renew naming the last-delivered token after its expiry answered %d/%q, want 200", st, code)
	}
}

// TestRenew_ZeroHashOnceThenRefused is E1's ZERO_HASH row: where the granter
// has delivered nothing to the identity, a renew naming ZERO_HASH mints; once
// it has, the same renewal fails step 3.
func TestRenew_ZeroHashOnceThenRefused(t *testing.T) {
	d, _ := rev3Harness(t)
	kp, _ := crypto.Generate()
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Store.Put(id); err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	cs := NewConnectionState()
	cs.SessionBinding, cs.SessionChannel = binding, "ecs"
	cs.Completed, cs.RemotePeerID, cs.RemoteIdentityHash = true, kp.PeerID(), id.ContentHash

	zero := renewEnv(t, kp, binding, hash.Hash{})
	resp, err := d.DispatchEnvelope(context.Background(), zero, cs)
	if err != nil {
		t.Fatal(err)
	}
	grantTokenOf(t, resp)
	resp, err = d.DispatchEnvelope(context.Background(), zero, cs)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusAndCodeOf(t, resp); st != 403 || code != "capability_revoked" {
		t.Errorf("a ZERO_HASH renew after a delivery answered %d/%q, want 403/capability_revoked", st, code)
	}
}

// TestRenew_Refusals is E1 steps 1 and 2 and the revoked arm of step 3:
// unsigned, a proof of another role, a proof for another session's binding,
// a signature by another key, and a revoked replaces. None of them mints.
func TestRenew_Refusals(t *testing.T) {
	d, localKP := rev3Harness(t)
	kp, _ := crypto.Generate()
	binding := make([]byte, 32)
	binding[1] = 9
	cs, t1 := renewSession(t, d, localKP, kp, binding)

	withProof := func(mut func(*types.SessionProofData), signer crypto.Keypair) entity.Envelope {
		env := renewEnv(t, kp, binding, t1)
		identity, _ := kp.IdentityEntity()
		pd := types.SessionProofData{Role: types.SessionRoleRenew, PeerID: string(kp.PeerID()), Channel: "ecs",
			Declarations: mustParams(t, env).ContentHash, Binding: binding}
		mut(&pd)
		proof, err := pd.ToEntityFormat(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := types.SignatureData{Target: proof.ContentHash, Signer: identity.ContentHash,
			Signature: signer.Sign(proof.ContentHash.Bytes())}.ToEntityFormat(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		return entity.NewEnvelope(env.Root, map[hash.Hash]entity.Entity{
			identity.ContentHash: identity, proof.ContentHash: proof, sig.ContentHash: sig})
	}
	other, _ := crypto.Generate()
	unsigned := entity.NewEnvelope(renewEnv(t, kp, binding, t1).Root, nil)
	cases := []struct {
		name   string
		env    entity.Envelope
		status uint
		code   string
	}{
		{"unsigned", unsigned, 401, "authentication_failed"},
		{"role authenticate", withProof(func(p *types.SessionProofData) { p.Role = "authenticate" }, kp), 401, "authentication_failed"},
		{"role initiator", withProof(func(p *types.SessionProofData) { p.Role = types.SessionRoleInitiator }, kp), 401, "authentication_failed"},
		{"another session's binding", withProof(func(p *types.SessionProofData) { p.Binding = make([]byte, 32) }, kp), 401, "authentication_failed"},
		{"another channel", withProof(func(p *types.SessionProofData) { p.Channel = "tls13" }, kp), 401, "authentication_failed"},
		{"declarations not the params", withProof(func(p *types.SessionProofData) { p.Declarations = t1 }, kp), 401, "authentication_failed"},
		{"signed by another key", withProof(func(*types.SessionProofData) {}, other), 401, "authentication_failed"},
		// -E Amendment 1 ruling 3: params that are not a renew are 400
		// invalid_request at §4.7 step 4, ahead of the proof — each with a
		// bad proof alongside, so the row checks the order.
		{"empty params, no proof (the old shape)", wrongParams(t, kp, binding, map[string]any{}, false), 400, "invalid_request"},
		{"params of another type, wrong-role proof", wrongParams(t, kp, binding, nil, true), 400, "invalid_request"},
		{"replaces not a system/hash, no proof", wrongParams(t, kp, binding, map[string]any{"replaces": "x"}, false), 400, "invalid_request"},
		{"control", withProof(func(*types.SessionProofData) {}, kp), 200, ""},
	}
	for _, c := range cases {
		resp, err := d.DispatchEnvelope(context.Background(), c.env, cs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st, code := statusAndCodeOf(t, resp); st != c.status || code != c.code {
			t.Errorf("%s: answered %d/%q, want %d/%q", c.name, st, code, c.status, c.code)
		}
	}
	// The control replaced t1, so t1 is revoked: a renew naming it is 403.
	resp, err := d.DispatchEnvelope(context.Background(), renewEnv(t, kp, binding, t1), cs)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusAndCodeOf(t, resp); st != 403 || code != "capability_revoked" {
		t.Errorf("a renew naming a revoked token answered %d/%q, want 403/capability_revoked", st, code)
	}
}

func mustParams(t *testing.T, env entity.Envelope) entity.Entity {
	t.Helper()
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		t.Fatal(err)
	}
	var p entity.Entity
	if err := ecf.Decode(ed.Params, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// wrongParams is a renew EXECUTE whose params are not a
// system/protocol/connect/renew: data as given under the renew type, or (data
// nil) a well-formed {replaces} under another type. withBadProof adds a proof
// of the wrong role, so a peer that judged the proof first would answer 401.
func wrongParams(t *testing.T, kp crypto.Keypair, binding []byte, data map[string]any, withBadProof bool) entity.Envelope {
	t.Helper()
	typ := types.TypeRenew
	if data == nil {
		typ, data = types.TypeAuthenticate, map[string]any{"replaces": hash.Hash{}}
	}
	raw, err := ecf.Encode(data)
	if err != nil {
		t.Fatal(err)
	}
	params, err := entity.NewEntityFormat(hash.AlgorithmSHA256, typ, raw)
	if err != nil {
		t.Fatal(err)
	}
	praw, err := ecf.Encode(params)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := types.ExecuteData{RequestID: NewRequestID(), URI: connectPath, Operation: "renew", Params: praw}.ToEntityFormat(hash.AlgorithmSHA256)
	if err != nil {
		t.Fatal(err)
	}
	inc := map[hash.Hash]entity.Entity{}
	if withBadProof {
		identity, _ := kp.IdentityEntity()
		proof, err := types.SessionProofData{Role: types.SessionRoleInitiator, PeerID: string(kp.PeerID()), Channel: "ecs",
			Declarations: params.ContentHash, Binding: binding}.ToEntityFormat(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := types.SignatureData{Target: proof.ContentHash, Signer: identity.ContentHash,
			Signature: kp.Sign(proof.ContentHash.Bytes())}.ToEntityFormat(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		inc[identity.ContentHash], inc[proof.ContentHash], inc[sig.ContentHash] = identity, proof, sig
	}
	return entity.NewEnvelope(exec, inc)
}
