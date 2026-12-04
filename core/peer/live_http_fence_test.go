package peer

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestLiveHTTPDialIsFenced is the client half of the live-http fence (arch
// ROUTING-2026-11-16-h §2 item 1): dialing a peer whose only profile is live
// `http` fails locally with 501 unsupported_operation, and nothing is sent.
//
// Mutation: give the TypePeerTransportHTTP arm of establishRemote any dial →
// the server counts a POST; drop the ErrLiveHTTPFenced mapping → the call
// returns an error, not a 501.
func TestLiveHTTPDialIsFenced(t *testing.T) {
	client := startPeer(t)
	target := startPeer(t)
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()
	if err := client.RegisterRemoteHTTP(target.PeerID(), srv.URL+"/entity"); err != nil {
		t.Fatal(err)
	}
	params, _ := entity.NewEntity("system/protocol/empty", []byte{0xa0})
	resp, err := client.RemoteExecute(t.Context(), "entity://"+string(target.PeerID())+"/system/tree", "get", params, &types.ResourceTarget{Targets: []string{"/" + string(target.PeerID()) + "/x"}})
	if err != nil {
		t.Fatalf("got an error, want a local 501: %v", err)
	}
	if resp.Status != 501 {
		t.Fatalf("status %d, want 501", resp.Status)
	}
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d POST(s) reached the target; a fenced dial sends nothing", n)
	}
}
