package httplive_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/httplive"
)

// startPeerForHTTPTest builds an in-process Peer with open access, so a
// refusal on the fenced endpoint cannot be an authorization refusal.
func startPeerForHTTPTest(t *testing.T) *peer.Peer {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
	)
	if err != nil {
		t.Fatalf("peer.New: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// TestLiveHTTPEveryPOSTIsFenced is the server half of the live-http fence
// (arch ROUTING-2026-11-16-h §2 item 2): every POST that passes the receive
// boundary is answered with an envelope carrying 501 unsupported_operation,
// whatever its operation, naming the request_id it read (or "", §3.3 D-8).
// Open access, so nothing else could refuse it.
//
// Mutation: dispatch the envelope as before the fence → the hello row gets a
// connect response, not 501.
func TestLiveHTTPEveryPOSTIsFenced(t *testing.T) {
	p := startPeerForHTTPTest(t)
	ts := httptest.NewServer(httplive.NewServer(p.Dispatcher()))
	defer ts.Close()
	client := httplive.NewClient(nil, ts.URL)
	clientKP, _ := crypto.Generate()

	hello, _, err := protocol.CreateHelloExecute(clientKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	helloData, _ := types.ExecuteDataFromEntity(hello.Root)
	params, _ := entity.NewEntity("system/protocol/empty", []byte{0xa0})
	far := uint64(1) << 62
	paramsRaw, _ := ecf.Encode(params)
	get, _ := types.ExecuteData{
		RequestID: "fence-get", URI: entity.PathToURI("/" + string(p.PeerID()) + "/system/tree"), Operation: "get",
		Params: paramsRaw, ExpiresAt: &far,
	}.ToEntity()
	notExecute, _ := entity.NewEntity("system/protocol/empty", []byte{0xa0})

	for _, r := range []struct {
		name   string
		env    entity.Envelope
		wantID string
	}{
		{"the pre-session hello", hello, helloData.RequestID},
		{"an EXECUTE with no session", entity.NewEnvelope(get, nil), "fence-get"},
		{"a root that is no EXECUTE: the request_id read is \"\"", entity.NewEnvelope(notExecute, nil), ""},
	} {
		t.Run(r.name, func(t *testing.T) {
			resp, err := client.RoundTrip(context.Background(), r.env)
			if err != nil {
				t.Fatalf("round trip: %v", err)
			}
			d, err := types.ExecuteResponseDataFromEntity(resp.Root)
			if err != nil {
				t.Fatalf("not an EXECUTE-RESPONSE: %v", err)
			}
			if d.Status != 501 {
				t.Fatalf("status %d, want 501", d.Status)
			}
			var res entity.Entity
			if err := ecf.Decode(d.Result, &res); err != nil {
				t.Fatal(err)
			}
			e, err := types.ErrorDataFromEntity(res)
			if err != nil || e.Code != "unsupported_operation" {
				t.Fatalf("code %q (%v), want unsupported_operation", e.Code, err)
			}
			if d.RequestID != r.wantID {
				t.Fatalf("request_id %q, want %q", d.RequestID, r.wantID)
			}
		})
	}
}

func TestHTTPLive_RejectsGET(t *testing.T) {
	p := startPeerForHTTPTest(t)
	ts := httptest.NewServer(httplive.NewServer(p.Dispatcher()))
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("GET status: got %d want 405", resp.StatusCode)
	}
	if resp.Header.Get("Allow") != "POST" {
		t.Errorf("Allow header: got %q want POST", resp.Header.Get("Allow"))
	}
}
