package protocol

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.33 -K at the dispatcher: the handshake records the token it
// mints (K3), a failed record write delivers nothing (§8), and the wire entry
// refuses a locally-signed root it holds no record of (K2).

type refuseIssuedIndex struct{ store.LocationIndex }

func (x refuseIssuedIndex) Set(path string, h hash.Hash) error {
	if capability.IsIssuancePath(path) {
		return errors.New("injected: disk full")
	}
	return x.LocationIndex.Set(path, h)
}

func authResponse(t *testing.T, d *Dispatcher, env entity.Envelope, cstate *ConnectionState) (uint, string, entity.Envelope) {
	t.Helper()
	respEnv, err := d.DispatchEnvelope(context.Background(), env, cstate)
	if err != nil {
		t.Fatalf("authenticate dispatch: %v", err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		t.Fatal(err)
	}
	var res entity.Entity
	_ = ecf.Decode(rd.Result, &res)
	if rd.Status != 200 {
		ed, _ := types.ErrorDataFromEntity(res)
		return rd.Status, ed.Code, respEnv
	}
	return rd.Status, "", respEnv
}

func TestKAuthenticateRecordsTheTokenItMints(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	cstate := f12Hello(t, d, dialerKP)
	st, code, _ := authResponse(t, d, buildAuthenticate(t, dialerKP, dialerKP, cstate.OurNonce, true), cstate)
	if st != 200 {
		t.Fatalf("authenticate: got (%d, %q), want 200", st, code)
	}
	if cstate.GrantedCapability == nil || !capability.HoldsIssuanceRecord(d.LocationIndex, cstate.GrantedCapability.ContentHash) {
		t.Fatal("the handshake token left the peer with no issuance record (-K K3)")
	}
}

func TestKAuthenticateWhoseRecordWriteFailsDeliversNoToken(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	d.LocationIndex = refuseIssuedIndex{d.LocationIndex}
	cstate := f12Hello(t, d, dialerKP)
	st, code, resp := authResponse(t, d, buildAuthenticate(t, dialerKP, dialerKP, cstate.OurNonce, true), cstate)
	if st != 500 || code != "storage_error" {
		t.Fatalf("authenticate whose record write fails: got (%d, %q), want 500 storage_error", st, code)
	}
	for _, e := range resp.Included {
		if e.Type == types.TypeCapToken {
			t.Fatalf("the refusal carries a capability token %s", e.ContentHash)
		}
	}
	if cstate.Completed {
		t.Fatal("the connection completed with no token recorded")
	}
}

// TestKWireEntryRefusesALocalRootWithNoRecord: a root signed by this peer's
// key that this peer holds no record of — signed off-protocol, or issued
// before a restart that lost the tree — is refused 403 capability_denied, and
// the same token with its record bound is admitted (the control).
func TestKWireEntryRefusesALocalRootWithNoRecord(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/k", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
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
		cs := NewConnectionState()
		cs.Completed = true
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		respEnv, err := d.DispatchEnvelope(context.Background(), env, cs)
		if err != nil {
			t.Fatal(err)
		}
		return statusAndCodeOf(t, respEnv)
	}
	if st, code := send("no-record"); st != 403 || code != "capability_denied" {
		t.Fatalf("a local root with no issuance record: got (%d, %q), want 403 capability_denied", st, code)
	}
	if h.ran {
		t.Fatal("the handler ran under an unrecorded root")
	}
	if err := capability.RecordIssuance(d.Store, d.LocationIndex.Set, caps[0]); err != nil {
		t.Fatal(err)
	}
	if st, code := send("recorded"); st != 200 {
		t.Fatalf("control, the same root recorded: got (%d, %q), want 200", st, code)
	}
}

// TestKAMarkedRootAnswersRevokedWhetherOrNotItsRecordIsHeld: -K §3.3. The
// record check is its own step after revocation (DRAFT 3), so a revoked root
// answers capability_revoked whether or not its record is held. Both orders are
// driven: the record dropped with the marker held, and the marker held with the
// record bound.
func TestKAMarkedRootAnswersRevokedWhetherOrNotItsRecordIsHeld(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/k", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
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
		cs := NewConnectionState()
		cs.Completed = true
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		respEnv, err := d.DispatchEnvelope(context.Background(), env, cs)
		if err != nil {
			t.Fatal(err)
		}
		return statusAndCodeOf(t, respEnv)
	}
	if err := capability.RecordIssuance(d.Store, d.LocationIndex.Set, caps[0]); err != nil {
		t.Fatal(err)
	}
	if st, code := send("recorded"); st != 200 {
		t.Fatalf("control, recorded and unmarked: got (%d, %q), want 200", st, code)
	}
	h.ran = false
	if err := d.LocationIndex.Set(capability.RevocationPathFor(caps[0].ContentHash), caps[0].ContentHash); err != nil {
		t.Fatal(err)
	}
	if st, code := send("marked-recorded"); st != 403 || code != "capability_revoked" {
		t.Fatalf("marked, record held: got (%d, %q), want 403 capability_revoked", st, code)
	}
	if _, _, err := d.LocationIndex.Remove(capability.IssuancePathFor(caps[0].ContentHash)); err != nil {
		t.Fatal(err)
	}
	if st, code := send("marked-dropped"); st != 403 || code != "capability_revoked" {
		t.Fatalf("marked, record dropped: got (%d, %q), want 403 capability_revoked (never capability_denied)", st, code)
	}
	if h.ran {
		t.Fatal("the handler ran under a revoked root")
	}
}

func statusAndCodeOf(t *testing.T, respEnv entity.Envelope) (uint, string) {
	t.Helper()
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Status == 200 {
		return 200, ""
	}
	var res entity.Entity
	_ = ecf.Decode(rd.Result, &res)
	ed, _ := types.ErrorDataFromEntity(res)
	return rd.Status, ed.Code
}
