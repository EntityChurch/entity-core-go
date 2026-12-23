package capability

import (
	"context"
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084F13_ANullCapabilityIsNoAuthorityAtRevokeAndConfigure pins core
// -F Amendment 3 F13 (§12.4) at this handler: a dispatch with no caller
// capability is no authority, so `revoke` and `configure` answer 403
// capability_denied and write nothing. The peer's own withdrawal is an
// explicit state (handler.OriginPeer), never inferred from the null: it is
// set only at an administrative entry (protocol.LocalExecuteRequest.PeerOwnAct
// and the peer's own hook contexts), every wire context leaves it zero
// (OriginRequest), and a sub-dispatch inherits its parent's origin or, re-rooted
// at a presented capability, becomes that capability's request
// (makeLocalExecute). Control: the same calls marked the peer's own act → 200.
func TestPost084F13_ANullCapabilityIsNoAuthorityAtRevokeAndConfigure(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	target := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{0x13}}
	revokeParams, _ := types.CapabilityRevokeRequestData{Token: target, Reason: "f13"}.ToEntity()
	configureParams, _ := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: []types.GrantEntry{}}.ToEntity()

	call := func(op string, origin handler.DispatchOrigin) (uint, string) {
		t.Helper()
		params := revokeParams
		if op == "configure" {
			params = configureParams
		}
		hctx := &handler.HandlerContext{Origin: origin, Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability"}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return resp.Status, e.Code
	}

	var zero handler.DispatchOrigin
	if zero != handler.OriginRequest {
		t.Fatal("the zero DispatchOrigin must be a caller's request, so a context nobody marked fails closed")
	}
	for _, op := range []string{"revoke", "configure"} {
		if st, code := call(op, handler.OriginRequest); st != 403 || code != "capability_denied" {
			t.Fatalf("%s with a null caller capability on a request: %d/%q, want 403 capability_denied (-F F13: a null is no authority)", op, st, code)
		}
	}
	if _, bound := li.Get("system/capability/revocations/" + hexOf(target)); bound {
		t.Fatal("a refused revoke wrote a marker")
	}
	if _, bound := li.Get(PolicyPathPrefix + "/default"); bound {
		t.Fatal("a refused configure wrote an entry")
	}
	for _, op := range []string{"revoke", "configure"} {
		if st, code := call(op, handler.OriginPeer); st != 200 {
			t.Fatalf("control: %s as the peer's own act answered %d/%q, want 200", op, st, code)
		}
	}
}

func hexOf(h hash.Hash) string { return hex.EncodeToString(h.Bytes()) }
