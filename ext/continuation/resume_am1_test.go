package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// The resume draft's Amendment 1 (CONTINUATION Am. 1 §9), in process. The
// wire rows are cmd/internal/validate/continuation_resume_draft_rows.go.

// am1Cap is a capability granting every operation on resource, carrying cav.
func am1Cap(t *testing.T, granter, grantee entity.Entity, resource string, cav *types.DelegationCaveats) entity.Entity {
	t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:           types.SingleSigGranter(granter.ContentHash),
		Grantee:           grantee.ContentHash,
		CreatedAt:         1000,
		DelegationCaveats: cav,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// am1Install installs a forward continuation whose deliver_to is inbox, under
// a presented capability covering resource and carrying cav, and reports the
// answer and whether anything was bound at the install path.
func am1Install(t *testing.T, inbox func(local crypto.PeerID) string, resource string, cav *types.DelegationCaveats) (*handler.Response, bool) {
	t.Helper()
	env := newInstallEnv(t)
	if _, err := env.hctx.Store.Put(env.handler); err != nil {
		t.Fatal(err)
	}
	env.hctx.Origin = handler.OriginRequest
	env.hctx.AuthorHash = env.handler.ContentHash
	env.hctx.CallerCapability = am1Cap(t, env.handler, env.handler, resource, cav)
	env.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
	dispatchCap := env.makeCap(t, env.handler.ContentHash, env.handler.ContentHash, nil)
	cont, err := types.ContinuationData{
		Target: "/peer/system/tree", Operation: "put", DispatchCapability: dispatchCap.ContentHash,
		DeliverTo: &types.DeliverySpec{URI: inbox(env.hctx.LocalPeerID)},
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	const at = "/peer/system/continuation/am1"
	resp, err := env.h.handleInstall(context.Background(), makeInstallRequest(t, env.hctx, at, cont))
	if err != nil {
		t.Fatal(err)
	}
	return resp, env.hctx.LocationIndex.Has(at)
}

// am1Resume resumes the rig's entry (or a path holding none) with deliverTo,
// under a presented capability covering resource and carrying cav. It reports
// the answer and whether the deliver_token mint was reached.
func am1Resume(t *testing.T, rig *resumeRig, kp crypto.Keypair, local entity.Entity, deliverTo, resource string, cav *types.DelegationCaveats, at string) (*handler.Response, bool) {
	t.Helper()
	if _, err := rig.hctx.Store.Put(local); err != nil {
		t.Fatal(err)
	}
	rig.hctx.Origin = handler.OriginRequest
	rig.hctx.LocalPeerID, rig.hctx.LocalIdentityHash, rig.hctx.AuthorHash = kp.PeerID(), local.ContentHash, local.ContentHash
	rig.hctx.CallerCapability = am1Cap(t, local, local, resource, cav)
	rig.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
	minted, _ := entity.NewEntity(types.TypeCapToken, cbor.RawMessage{0xa0})
	mintReached := false
	rig.hctx.MintDeliverToken = func(string, ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
		mintReached = true
		return handler.DeliverToken{Capability: minted}, nil
	}
	return rig.resume(t, map[string]interface{}{"deliver_to": map[string]interface{}{"uri": deliverTo, "operation": "receive"}}, at), mintReached
}

// TestDeliverToOnAnotherPeersInbox_Am1_9_1 — INSTALL-DELIVER-1 and
// RESUME-DELIVER-1 ③ in process: a deliver_to naming another peer's inbox,
// under a capability that covers every path, is 400 missing_deliver_token
// before anything is stored or consumed; at a resume it is judged before the
// entry is read (a path holding no entry answers it too, never 404). The
// control is the host's own inbox.
func TestDeliverToOnAnotherPeersInbox_Am1_9_1(t *testing.T) {
	other, _ := crypto.Generate()
	foreign := func(crypto.PeerID) string { return "/" + string(other.PeerID()) + "/system/inbox/am1" }
	own := func(local crypto.PeerID) string { return "/" + string(local) + "/system/inbox/am1" }

	if resp, bound := am1Install(t, foreign, "/*/*", nil); resp.Status != 400 || errorCode(resp) != "missing_deliver_token" || bound {
		t.Fatalf("install, another peer's inbox: %d %q (bound %v), want 400 missing_deliver_token and nothing stored", resp.Status, errorCode(resp), bound)
	}
	if resp, bound := am1Install(t, own, "/*/*", nil); resp.Status != 200 || !bound {
		t.Fatalf("install control, the host's own inbox: %d %q (bound %v), want 200 and installed", resp.Status, errorCode(resp), bound)
	}

	kp, _ := crypto.Generate()
	local, _ := kp.IdentityEntity()
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	resp, mintReached := am1Resume(t, rig, kp, local, foreign(""), "/*/*", nil, draftSuspendedPath)
	if resp.Status != 400 || errorCode(resp) != "missing_deliver_token" {
		t.Fatalf("resume, another peer's inbox: %d %q, want 400 missing_deliver_token", resp.Status, errorCode(resp))
	}
	if !rig.stillBound() || len(rig.dispatched) != 0 || mintReached {
		t.Fatal("resume, another peer's inbox: the entry was consumed, the target dispatched, or the mint reached")
	}
	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	if resp, _ := am1Resume(t, rig, kp, local, foreign(""), "/*/*", nil, "system/continuation/suspended/none"); resp.Status != 400 || errorCode(resp) != "missing_deliver_token" {
		t.Fatalf("resume, another peer's inbox, at a path holding no entry: %d %q, want 400 missing_deliver_token, not 404", resp.Status, errorCode(resp))
	}
	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	if resp, mintReached := am1Resume(t, rig, kp, local, own(kp.PeerID()), "/*/*", nil, draftSuspendedPath); resp.Status != 200 || !mintReached || rig.stillBound() {
		t.Fatalf("resume control, the host's own inbox: %d %q (minted %v), want 200, minted, consumed", resp.Status, errorCode(resp), mintReached)
	}
}

// TestResumeRefusesAnEntryThatIsNotSuspended_Am1_9_2 — RESUME-CHAIN-1 in
// process: an entry carrying the suspended type name whose data does not
// satisfy §2.4's type (no chain_id; no original_author; no suspended_at; a
// chain_id that is not a string) is 400 not_suspended, the entry still
// bound and nothing dispatched. Before Am. 1 a missing chain_id took a fresh
// one. The control is the same entry with every member: dispatched on its
// chain_id.
func TestResumeRefusesAnEntryThatIsNotSuspended_Am1_9_2(t *testing.T) {
	full := func() map[string]interface{} {
		return map[string]interface{}{
			"target": "system/tree", "operation": "put", "params": map[string]interface{}{},
			"reason": "ttl_exhausted", "chain_id": "chain-am1",
			"original_author": hash.Hash{Algorithm: hash.AlgorithmSHA256}, "suspended_at": uint64(1709500000000),
		}
	}
	bind := func(t *testing.T, rig *resumeRig, data map[string]interface{}) {
		t.Helper()
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		ent, err := entity.NewEntity(types.TypeContinuationSuspended, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		h, err := rig.hctx.Store.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		rig.hctx.LocationIndex.Set(draftSuspendedPath, h)
	}
	for _, arm := range []struct {
		name string
		edit func(m map[string]interface{})
	}{
		{"no chain_id", func(m map[string]interface{}) { delete(m, "chain_id") }},
		{"no original_author", func(m map[string]interface{}) { delete(m, "original_author") }},
		{"no suspended_at", func(m map[string]interface{}) { delete(m, "suspended_at") }},
		{"no target", func(m map[string]interface{}) { delete(m, "target") }},
		{"chain_id not a string", func(m map[string]interface{}) { m["chain_id"] = 7 }},
		{"suspended_at not a uint", func(m map[string]interface{}) { m["suspended_at"] = "now" }},
	} {
		rig := newResumeRig(t, cbor.RawMessage{0xa0})
		data := full()
		arm.edit(data)
		bind(t, rig, data)
		resp := rig.resume(t, nil, draftSuspendedPath)
		if resp.Status != 400 || errorCode(resp) != "not_suspended" {
			t.Fatalf("%s: %d %q, want 400 not_suspended", arm.name, resp.Status, errorCode(resp))
		}
		if !rig.stillBound() || len(rig.dispatched) != 0 {
			t.Fatalf("%s: the entry was consumed or the target dispatched", arm.name)
		}
	}
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	bind(t, rig, full())
	if resp := rig.resume(t, nil, draftSuspendedPath); resp.Status != 200 {
		t.Fatalf("control: %d %q, want 200", resp.Status, errorCode(resp))
	}
	if b := rig.dispatched[0].Bounds; b == nil || b.ChainID != "chain-am1" {
		t.Fatalf("control: bounds %+v, want the entry's chain_id chain-am1", b)
	}
}

// TestDeliverTokenIsBoundedByTheCallersCaveats_RuleFour — §3.6a's Bounded by
// the installer is core -N's rules 1-4 (-N Am. 1 §10.7), and -N Am. 1 §10.5
// puts the token as a child of the caller's leaf: a caller whose leaf carries
// no_delegation is 403 capability_denied at install and at resume, before rule
// 1's scope test (the deliver_to here is also beyond the leaf's scope, and the
// answer is still rule 4's), with nothing stored or consumed. The control is
// the same leaf without caveats. What a minted token carries is
// core/protocol's TestDeliverTokenIsBoundedByTheCallersDelegationCaveats_RuleFour.
func TestDeliverTokenIsBoundedByTheCallersCaveats_RuleFour(t *testing.T) {
	yes := true
	noDeleg := &types.DelegationCaveats{NoDelegation: &yes}
	own := func(local crypto.PeerID) string { return "/" + string(local) + "/system/inbox/am1" }

	if resp, bound := am1Install(t, own, "/peer/app/*", noDeleg); resp.Status != 403 || errorCode(resp) != "capability_denied" || bound {
		t.Fatalf("install under no_delegation: %d %q (bound %v), want 403 capability_denied, nothing stored", resp.Status, errorCode(resp), bound)
	}
	if resp, bound := am1Install(t, own, "/*/*", nil); resp.Status != 200 || !bound {
		t.Fatalf("install control: %d %q, want 200", resp.Status, errorCode(resp))
	}

	kp, _ := crypto.Generate()
	local, _ := kp.IdentityEntity()
	rig := newResumeRig(t, cbor.RawMessage{0xa0})
	resp, mintReached := am1Resume(t, rig, kp, local, own(kp.PeerID()), "/peer/app/*", noDeleg, draftSuspendedPath)
	if resp.Status != 403 || errorCode(resp) != "capability_denied" || mintReached || !rig.stillBound() {
		t.Fatalf("resume under no_delegation: %d %q (minted %v, bound %v), want 403 capability_denied, nothing minted or consumed", resp.Status, errorCode(resp), mintReached, rig.stillBound())
	}
	rig = newResumeRig(t, cbor.RawMessage{0xa0})
	if resp, mintReached := am1Resume(t, rig, kp, local, own(kp.PeerID()), "/*/*", nil, draftSuspendedPath); resp.Status != 200 || !mintReached {
		t.Fatalf("resume control: %d %q, want 200 and the token minted", resp.Status, errorCode(resp))
	}
}
