package peerwiring

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

func startSessionPeer(t *testing.T, kp crypto.Keypair, opts ...peer.Option) *peer.Peer {
	t.Helper()
	p, err := peer.New(append([]peer.Option{
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithSession(true),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(ctx, ready) }()
	<-ready
	t.Cleanup(func() { cancel(); p.Close() })
	return p
}

// signedToken mints a capability granter → grantee and returns it with the
// granter's signature and identity, for an envelope's included.
func signedToken(t *testing.T, granter crypto.Keypair, grantee hash.Hash, g types.GrantEntry) (entity.Entity, []entity.Entity) {
	t.Helper()
	gid, _ := granter.IdentityEntity()
	tok, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{g},
		Granter:   types.SingleSigGranter(gid.ContentHash),
		Grantee:   grantee,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: tok.ContentHash, Signer: gid.ContentHash,
		Signature: granter.Sign(tok.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return tok, []entity.Entity{sig, gid}
}

// TestCarriedRequestCrossesARelayOverSessions drives RELAY v1.6's terminal
// hop end to end with every link an encrypted session (0.8.3.26 §4.0): S
// sends forward(destination D) to R; R authors system/inbox:receive at D's
// declared inbox carrying S's inner envelope; D admits it once
// (EXTENSION-INBOX §3.2a), runs S's tree:get as S's request under the
// capability D issued S, and delivers the result to S's inbox under S's
// deliver_token. Before v1.6 the terminal hop wrote S's EXECUTE raw onto R's
// session with D, which §4.2a refuses (401 not_session_author).
func TestCarriedRequestCrossesARelayOverSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sKP, rKP, dKP := mustGenerate(t), mustGenerate(t), mustGenerate(t)
	sID, _ := sKP.IdentityEntity()
	dID, _ := dKP.IdentityEntity()
	sPID, rPID, dPID := string(sKP.PeerID()), string(rKP.PeerID()), string(dKP.PeerID())

	// S: the originator, with an inbox for the result.
	sp := startSessionPeer(t, sKP, peer.WithHandler("system/inbox", inbox.NewHandler()))

	// D: the destination, with an inbox and a document; it can reach S.
	dp := startSessionPeer(t, dKP,
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithRemotePeer(sKP.PeerID(), sp.Addr().String()))
	raw, _ := ecf.Encode(map[string]string{"content": "carried"})
	doc, _ := entity.NewEntity("test/carried-doc", cbor.RawMessage(raw))
	if _, err := dp.Store().Put(doc); err != nil {
		t.Fatal(err)
	}
	if err := dp.LocationIndex().Set("test/carried-doc", doc.ContentHash); err != nil {
		t.Fatal(err)
	}

	// R: the relay, which can reach D, and holds D's signed declaration
	// naming an inbox for relayed requests.
	relayH := relay.NewHandler()
	rp := startSessionPeer(t, rKP,
		peer.WithHandler(relay.HandlerPattern, relayH),
		peer.WithRemotePeer(dKP.PeerID(), dp.Addr().String()))
	relayH.SetupStore(rPID)
	relayH.SetDispatcher(New(rp))
	horizon := uint64(600_000)
	decl, _ := types.InboxRelayData{
		Relays: []types.InboxRelayEntry{{Relay: rPID, Namespace: dPID, Priority: 10}},
		Inbox:  "system/inbox/relayed", CarriedHorizonMs: &horizon,
	}.ToEntity()
	declSig, _ := types.SignatureData{Target: decl.ContentHash, Signer: dID.ContentHash,
		Signature: dKP.Sign(decl.ContentHash.Bytes())}.ToEntity()
	for path, e := range map[string]entity.Entity{
		"/" + rPID + "/" + types.InboxRelayStoragePath(dPID):          decl,
		"/" + dPID + "/" + types.LocalSignaturePath(decl.ContentHash): declSig, // the signer's slot (S-10)
	} {
		if _, err := rp.Store().Put(e); err != nil {
			t.Fatal(err)
		}
		if err := rp.LocationIndex().Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	relayH.SetInboxRelayResolver(NewTreeInboxRelayResolver(rp))

	// S's request to D: tree:get under a capability D issued S, result to
	// S's inbox under a deliver_token S issued D.
	readCap, readExtras := signedToken(t, dKP, sID.ContentHash, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
	})
	deliverTok, deliverExtras := signedToken(t, sKP, dID.ContentHash, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
		Resources:  types.CapabilityScope{Include: []string{"system/inbox/result", "system/inbox/result/*"}},
	})
	// Each token is presented to the peer that signed it, so each holds its
	// issuance record (core -K, §5.1) — signed here off-protocol, recorded
	// as the minting peer would.
	if err := capability.RecordIssuance(dp.Store(), dp.LocationIndex().Set, readCap); err != nil {
		t.Fatal(err)
	}
	if err := capability.RecordIssuance(sp.Store(), sp.LocationIndex().Set, deliverTok); err != nil {
		t.Fatal(err)
	}
	extras := map[hash.Hash]entity.Entity{}
	for _, e := range append(readExtras, deliverExtras...) {
		extras[e.ContentHash] = e
	}
	getReq, getRes, _ := tree.CreateGetRequest("test/carried-doc", "entity")
	exec, err := protocol.CreateAuthenticatedExecute(sKP, sID, readCap, "carried-e2e",
		"entity://"+dPID+"/system/tree", "get", getReq, getRes, &protocol.AsyncDelivery{
			DeliverTo:    &types.DeliverySpec{URI: "entity://" + sPID + "/system/inbox/result", Operation: "receive"},
			DeliverToken: deliverTok,
			Extras:       extras,
			ExpiresAt:    protocol.RequestDeadline(capability.FreshnessNow()),
		})
	if err != nil {
		t.Fatal(err)
	}
	inner, err := relay.WrapCarried(sKP, sID, exec, uint64(time.Now().Add(time.Minute).UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}

	fwd, _ := types.ForwardRequestData{Destination: dPID, NextHop: dPID, TTLHops: 4, EnvelopeInner: inner.ContentHash}.ToEntity()
	if err := sp.RegisterRemote(rKP.PeerID(), rp.Addr().String()); err != nil {
		t.Fatal(err)
	}
	resp, err := sp.RemoteExecuteWithIncluded(ctx, "entity://"+rPID+"/system/relay", "forward", fwd, nil,
		map[hash.Hash]entity.Entity{inner.ContentHash: inner})
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	if resp.Status != 200 {
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		t.Fatalf("forward: %d %s %s", resp.Status, e.Code, e.Message)
	}

	// D admitted it once.
	admitted := dp.LocationIndex().List("/" + dPID + "/" + types.InboxAdmittedPrefix + "/")
	if len(admitted) == 0 {
		admitted = dp.LocationIndex().List(types.InboxAdmittedPrefix + "/")
	}
	if len(admitted) != 1 {
		t.Fatalf("D holds %d admission records, want 1", len(admitted))
	}

	// S receives the result of its own request.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, le := range sp.LocationIndex().List("/" + sPID + "/system/inbox/result") {
			ent, ok := sp.Store().Get(le.Hash)
			if !ok {
				continue
			}
			if strings.Contains(hex.EncodeToString(ent.Data), hex.EncodeToString(doc.ContentHash.Bytes())) {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("S never received the result of its relayed request")
}
