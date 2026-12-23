package httplive_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/ext/httplive"
)

// headMovingHost fronts the fixture's poll handler. Each of the first
// `withhold` signature reads answers 404, as a host serving the closure of
// its current signed root answers for a root it no longer serves; when move
// is set, the publisher advances first, so the next manifest read sees a new
// head. It counts manifest reads.
func headMovingHost(t *testing.T, f *outboundFixture, withhold int32, move bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	upstream, err := url.Parse(f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	var sigReads, manifests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/system/signature/") {
			if n := sigReads.Add(1); n <= withhold {
				if move {
					if _, err := f.publisher.Publish(fakeRoot(byte(0x10 + n))); err != nil {
						t.Errorf("publish the moved head: %v", err)
					}
				}
				http.NotFound(w, r)
				return
			}
		} else if !strings.HasPrefix(r.URL.Path, "/content/") {
			manifests.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts, &manifests
}

func pinnedOutbound(f *outboundFixture, ts *httptest.Server) *httplive.Outbound {
	p := f.profile()
	p.Endpoint.TreeURLPrefix = ts.URL
	p.Endpoint.ContentURLPrefix = ts.URL + "/content"
	return httplive.NewOutbound(p, httplive.WithOutboundAllowHTTP(true), httplive.WithPinnedIdentity(f.identity))
}

// The head moved between the manifest read and the signature read: the
// connector reads the manifest again and verifies the new head.
func TestOutboundFetchPublishedRoot_HeadMovedUnderTheSignatureReadIsReRead(t *testing.T) {
	f := newOutboundFixture(t)
	if _, err := f.publisher.Publish(fakeRoot(0xA1)); err != nil {
		t.Fatal(err)
	}
	ts, _ := headMovingHost(t, f, 1, true)
	pr, err := pinnedOutbound(f, ts).FetchPublishedRoot(context.Background())
	if err != nil {
		t.Fatalf("FetchPublishedRoot after the head moved: %v", err)
	}
	if !pr.Verified || pr.Data.RootHash != fakeRoot(0x11) {
		t.Fatalf("verified=%v root=%s; want the moved head %s, verified", pr.Verified, pr.Data.RootHash, fakeRoot(0x11))
	}
}

// The same manifest served again without its signature is not a moved head:
// the connector fails, after one re-read.
func TestOutboundFetchPublishedRoot_SignatureNeverServedForTheSameHeadFails(t *testing.T) {
	f := newOutboundFixture(t)
	if _, err := f.publisher.Publish(fakeRoot(0xA2)); err != nil {
		t.Fatal(err)
	}
	ts, manifests := headMovingHost(t, f, 100, false)
	_, err := pinnedOutbound(f, ts).FetchPublishedRoot(context.Background())
	if err == nil || !errors.Is(err, httplive.ErrOutboundNotFound) {
		t.Fatalf("a manifest whose signature is never served: err=%v, want a 404 on the signature", err)
	}
	if got := manifests.Load(); got != 2 {
		t.Fatalf("manifest reads = %d, want 2: one re-read, then stop because the head did not move", got)
	}
}

// A head that keeps moving is read at most three times.
func TestOutboundFetchPublishedRoot_AHeadThatKeepsMovingIsBounded(t *testing.T) {
	f := newOutboundFixture(t)
	if _, err := f.publisher.Publish(fakeRoot(0xA3)); err != nil {
		t.Fatal(err)
	}
	ts, manifests := headMovingHost(t, f, 100, true)
	if _, err := pinnedOutbound(f, ts).FetchPublishedRoot(context.Background()); err == nil {
		t.Fatal("a head that moves under every signature read verified")
	}
	if got := manifests.Load(); got != 3 {
		t.Fatalf("manifest reads = %d, want 3", got)
	}
}
