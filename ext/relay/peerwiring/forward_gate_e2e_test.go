package peerwiring

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

// forwardThroughRelay drives EXTENSION-RELAY 1.8 §3.1.1's intermediate hop
// over sessions: S asks relay R to forward toward an unreachable destination
// via the next relay N. R's own grant (its manifest's internal scope) declares
// no `peers`, so the forward reaches N only if the §1.4 PD-2 gate admits it on
// the grant N delivered when R connected. nGrants is N's policy for R.
// Returns R's answer to S and the count of entries R stored.
func forwardThroughRelay(t *testing.T, nGrants []types.GrantEntry) (*types.ErrorData, uint, types.ForwardResultData, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sKP, rKP, nKP, dKP := mustGenerate(t), mustGenerate(t), mustGenerate(t), mustGenerate(t)
	sID, _ := sKP.IdentityEntity()
	rPID, nPID, dPID := string(rKP.PeerID()), string(nKP.PeerID()), string(dKP.PeerID())

	nRelay := relay.NewHandler()
	np := startSessionPeer(t, nKP, peer.WithHandler(relay.HandlerPattern, nRelay), peer.WithConnectionGrants(nGrants))
	nRelay.SetupStore(nPID)

	rRelay := relay.NewHandler()
	rp := startSessionPeer(t, rKP,
		peer.WithHandler(relay.HandlerPattern, rRelay),
		peer.WithRemotePeer(nKP.PeerID(), np.Addr().String()))
	rRelay.SetupStore(rPID)
	rRelay.SetDispatcher(New(rp))

	sp := startSessionPeer(t, sKP)
	if err := sp.RegisterRemote(rKP.PeerID(), rp.Addr().String()); err != nil {
		t.Fatal(err)
	}
	raw, _ := ecf.Encode(map[string]string{"from": string(sKP.PeerID())})
	inner, _ := entity.NewEntity(types.TypeEnvelope, raw)
	_ = sID
	fwd, _ := types.ForwardRequestData{Destination: dPID, Route: []string{nPID, dPID}, NextHop: nPID, TTLHops: 4, EnvelopeInner: inner.ContentHash}.ToEntity()
	resp, err := sp.RemoteExecuteWithIncluded(ctx, "entity://"+rPID+"/system/relay", "forward", fwd, nil,
		map[hash.Hash]entity.Entity{inner.ContentHash: inner})
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	stored := len(rp.LocationIndex().List(types.RelayStorePrefix(dPID))) +
		len(rp.LocationIndex().List("/"+rPID+"/"+types.RelayStorePrefix(dPID)))
	if resp.Status >= 400 {
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return &e, resp.Status, types.ForwardResultData{}, stored
	}
	fr, _ := types.ForwardResultDataFromEntity(resp.Result)
	return nil, resp.Status, fr, stored
}

// TestRelayForwardAdmittedByTheGrantTheNextHopDelivered — admitted: a relay
// whose own grant declares no `peers` forwards to a next hop that grants it
// relay-forward on connect.
func TestRelayForwardAdmittedByTheGrantTheNextHopDelivered(t *testing.T) {
	e, st, fr, stored := forwardThroughRelay(t, []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{relay.HandlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{relay.HandlerPattern, relay.HandlerPattern + "/*"}},
		Operations: types.CapabilityScope{Include: []string{relay.OpForward}},
	}})
	if e != nil {
		t.Fatalf("forward refused %d %s: %s", st, e.Code, e.Message)
	}
	if st != 200 || fr.Status != types.ForwardStatusForwarded {
		t.Fatalf("got %d %q, want 200 %q", st, fr.Status, types.ForwardStatusForwarded)
	}
	if stored != 0 {
		t.Fatalf("R stored %d entries on a forwarded hop", stored)
	}
}

// TestRelayForwardRefusedWhenTheNextHopGrantsNothing — refused: the same
// relay, to a next hop whose grant does not cover relay-forward, answers its
// caller 403 capability_denied and stores nothing. A refused hop is not an
// unreachable one, so §6.2.1's fallback does not fire. Before the fix R threw
// N's answer away and told S 200 forwarded.
func TestRelayForwardRefusedWhenTheNextHopGrantsNothing(t *testing.T) {
	e, st, fr, stored := forwardThroughRelay(t, []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}})
	if e == nil {
		t.Fatalf("got %d %q, want 403 capability_denied", st, fr.Status)
	}
	if st != 403 || e.Code != "capability_denied" {
		t.Fatalf("got %d %s (%s), want 403 capability_denied", st, e.Code, e.Message)
	}
	if stored != 0 {
		t.Fatalf("R stored %d entries on a refused hop — a refusal is not unreachability", stored)
	}
}
