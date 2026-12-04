package peer

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
	"go.entitychurch.org/entity-core-go/ext/httplive"
)

// Every authored request go sends over POST carries expires_at: a POST is not
// a session, so the request is carried (carried-request DRAFT 2 §3). Asserted
// on the bytes the sender wrote, ahead of go's receiver, which does not apply
// the structure step to the pre-session path and so cannot see the omission.
func TestHTTPAuthoredRequestCarriesExpiresAt(t *testing.T) {
	a, _, _, _, aDown := startHTTPOnlyPeerForTest(t, "A")
	defer aDown()

	bKP, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(WithIdentity(bKP), WithConnectionGrants(OpenAccessGrants()), WithHandler("system/tree", tree.NewHandler()))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	bID, _ := bKP.IdentityEntity()
	if _, err := b.Store().Put(bID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var authored []types.ExecuteData
	srv := httplive.NewServer(b.Dispatcher())
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if env, err := wire.DecodeFrame(body); err == nil {
			var ed types.ExecuteData
			if ecf.Decode(env.Root.Data, &ed) == nil && !ed.Author.IsZero() {
				mu.Lock()
				authored = append(authored, ed)
				mu.Unlock()
			}
		}
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()

	if err := a.RegisterRemoteHTTP(bKP.PeerID(), ts.URL); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, res, err := tree.CreateGetRequest("system/handler/system/tree", "entity")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RemoteExecute(ctx, "entity://"+string(bKP.PeerID())+"/system/tree", "get", req, res); err != nil {
		t.Fatalf("RemoteExecute over POST: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(authored) == 0 {
		t.Fatal("no authored EXECUTE crossed the POST — the row is not driven")
	}
	for i, ed := range authored {
		if ed.ExpiresAt == nil {
			t.Errorf("authored request %d (%s) went over POST with no expires_at", i, ed.Operation)
		}
	}
}
