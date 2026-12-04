package peer

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// frameLog keeps every envelope one side of a connection read.
type frameLog struct {
	mu   sync.Mutex
	envs []entity.Envelope
}

func (l *frameLog) hook(evt WireEvent) {
	if evt.Direction != WireInbound {
		return
	}
	env, err := wire.DecodeFrame(append([]byte(nil), evt.FrameBytes...))
	if err != nil {
		return
	}
	l.mu.Lock()
	l.envs = append(l.envs, env)
	l.mu.Unlock()
}

func (l *frameLog) all() []entity.Envelope {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]entity.Envelope(nil), l.envs...)
}

// rootSignatureFormats is the format of the root and of every signature over it.
func rootSignatureFormats(t *testing.T, env entity.Envelope) []byte {
	t.Helper()
	out := []byte{env.Root.ContentHash.Algorithm}
	for _, e := range env.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(e)
		if err == nil && sd.Target == env.Root.ContentHash {
			out = append(out, e.ContentHash.Algorithm)
		}
	}
	return out
}

// negotiatedDown runs one tree:get between two peers whose home is SHA-384,
// the server advertising serverFormats, and returns what each side read and
// the active format the client's connection holds.
func negotiatedDown(t *testing.T, serverFormats []string) (serverRead, clientRead []entity.Envelope, active byte) {
	t.Helper()
	var sLog, cLog frameLog
	server := startPeer(t, WithSession(true), WithAcceptPlain(true), WithWireHook("t", sLog.hook))
	if serverFormats != nil {
		server.connectHandler.SetAdvertisedHashFormats(serverFormats)
	}
	client := startPeer(t, WithSession(true), WithWireHook("t", cLog.hook),
		WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("a SHA-384 home could not complete a request on a connection negotiated to %v: %v", serverFormats, err)
	}
	conns := client.Connections()
	if len(conns) == 0 {
		t.Fatal("no connection")
	}
	return sLog.all(), cLog.all(), conns[0].activeFormat()
}

// TestWireSurfaceFollowsTheActiveFormatNotTheHome is §4.5a items 1, 1b and 2
// on a home that negotiated down: a SHA-384 home talking to a peer that runs
// only SHA-256 authors its responder's first frame and authenticate under the
// floor, and every EXECUTE and EXECUTE_RESPONSE — root and the signature over
// it — under the active SHA-256. The control arm negotiates SHA-384 and must
// see 0x01, so the rule is "the active format", not "always the floor".
// Until 2026-11-22 go authored all of it under the home (0x01), and nothing
// caught it: every run had home = active. Mutations: SignResponse back to
// ToEntity (default) → the response arm reads 0x01; CreateAuthenticatedExecute
// in place of the Format call → the request arm reads 0x01; sessionProof's
// signature back to ToEntity → the first-frame arm reads 0x01.
func TestWireSurfaceFollowsTheActiveFormatNotTheHome(t *testing.T) {
	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	defer entity.SetDefaultHashAlgorithm(prev)

	check := func(t *testing.T, serverFormats []string, want byte) {
		serverRead, clientRead, active := negotiatedDown(t, serverFormats)
		if active != want {
			t.Fatalf("control: the connection's active format is 0x%02x, want 0x%02x", active, want)
		}
		var requests, responses, hellos int
		for _, env := range serverRead {
			if env.Root.Type != types.TypeExecute {
				continue
			}
			ed, err := types.ExecuteDataFromEntity(env.Root)
			if err != nil {
				t.Fatal(err)
			}
			wantReq := want
			if ed.Operation == "authenticate" {
				wantReq = hash.AlgorithmSHA256 // item 1b
			}
			for _, f := range rootSignatureFormats(t, env) {
				if f != wantReq {
					t.Errorf("the server read %s:%s authored at 0x%02x, want 0x%02x", ed.URI, ed.Operation, f, wantReq)
				}
			}
			requests++
		}
		for _, env := range clientRead {
			switch env.Root.Type {
			case types.TypeHello:
				for _, e := range env.Included {
					if e.ContentHash.Algorithm != hash.AlgorithmSHA256 {
						t.Errorf("the responder's first frame carries a %s at 0x%02x, want the floor (item 1b)", e.Type, e.ContentHash.Algorithm)
					}
				}
				hellos++
			case types.TypeExecuteResponse:
				for _, f := range rootSignatureFormats(t, env) {
					if f != want {
						t.Errorf("the client read a response authored at 0x%02x, want the active 0x%02x", f, want)
					}
				}
				responses++
			}
		}
		if hellos == 0 || requests < 2 || responses < 1 {
			t.Fatalf("fixture: saw %d hellos, %d requests, %d responses; the arms are not driven", hellos, requests, responses)
		}
	}
	t.Run("negotiated down to SHA-256", func(t *testing.T) { check(t, []string{"ecfv1-sha256"}, hash.AlgorithmSHA256) })
	t.Run("control: negotiated SHA-384", func(t *testing.T) { check(t, nil, hash.AlgorithmSHA384) })
}
