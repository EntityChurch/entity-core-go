package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleS2_AnUnreadableMarkerAnswersStorageErrorNotTheHandler is S-2 end
// to end (arch ROUTING-2026-11-19-f §3; core -K DRAFT 3 §3.3 the 500 row,
// Amendment 1 item 3: "a failure reading a marker fails the operation with
// 500 storage_error; it is never read as a marker that is absent").
//
// A dispatcher over a SQLite location index. The caller's root is recorded
// and marked revoked (control: 403 capability_revoked). Then the marker's
// row is made unreadable — present, but its stored hash does not decode.
// getOn answers that read as "not bound", IsRevoked reports the chain live,
// and the request reaches the handler with 200.
func TestHoleS2_AnUnreadableMarkerAnswersStorageErrorNotTheHandler(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	ch, err := NewConnectHandler(localKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register("system/protocol/connect", ch)
	h := &grant813OKHandler{}
	reg.Register("app/k", h)
	cs := store.NewMemoryContentStore()
	db, err := store.NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	li := store.NewNamespacedIndex(db.LocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, localKP, nil)

	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	caps := capFromLocal(t, localKP, callerID, "app/k")
	exp := capability.FreshnessNow() + 5_000
	send := func(rid string) (uint, string) {
		ed := types.ExecuteData{
			RequestID: rid, URI: entity.PathToURI("/" + local + "/app/k"), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash,
			Resource: &types.ResourceTarget{Targets: []string{"/" + local + "/app/k/x"}},
			Audience: local, ExpiresAt: &exp,
		}
		env := signExecuteAs(t, callerKP, callerID, ed)
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		cst := NewConnectionState()
		cst.Completed = true
		cst.SessionBinding = make([]byte, 32)
		cst.SessionChannel = "ecs"
		cst.SessionSecure = true
		cst.RemoteIdentityHash = callerID.ContentHash
		cst.RemotePeerID = callerKP.PeerID()
		respEnv, err := d.DispatchEnvelope(context.Background(), env, cst)
		if err != nil {
			t.Fatal(err)
		}
		return statusAndCodeOf(t, respEnv)
	}
	if err := capability.RecordIssuance(d.Store, d.LocationIndex.Set, caps[0]); err != nil {
		t.Fatal(err)
	}
	if st, code := send("live"); st != 200 {
		t.Fatalf("control, recorded and unmarked: got (%d, %q), want 200", st, code)
	}
	marker := capability.RevocationPathFor(caps[0].ContentHash)
	if err := d.LocationIndex.Set(marker, caps[0].ContentHash); err != nil {
		t.Fatal(err)
	}
	if st, code := send("marked"); st != 403 || code != "capability_revoked" {
		t.Fatalf("control, marked: got (%d, %q), want 403 capability_revoked", st, code)
	}
	res, err := db.DB().Exec(`UPDATE locations SET hash = ? WHERE path = ?`,
		[]byte{0xff, 0x01}, "/"+local+"/"+marker)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("the marker row was not found to corrupt (%d rows)", n)
	}
	h.ran = false
	st, code := send("unreadable-marker")
	if h.ran {
		t.Error("the handler ran under a revoked root whose marker the store could not read")
	}
	if st != 500 || code != "storage_error" {
		t.Fatalf("marker present but unreadable: got (%d, %q), want 500 storage_error (-K §3.3, Amendment 1 item 3)", st, code)
	}
}
