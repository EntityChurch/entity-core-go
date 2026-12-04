package peer

import (
	"net"
	"testing"
)

// TestHandshakeRate_RenewSharesTheBudget is §4.10(h): connect:renew (S-6)
// "counts against it too" — the same bound, not a second one. A source that
// has spent its per-second budget on renews cannot then open a handshake, and
// the reverse; the renew path keys its source exactly as the accept path does.
func TestHandshakeRate_RenewSharesTheBudget(t *testing.T) {
	var r handshakeRate
	remote := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 5000}
	// The same /64, another host and port: the renew path's string form.
	renewSrc := sourceKeyOf("[2001:db8::2]:6000")
	if renewSrc != sourceKey(remote) {
		t.Fatalf("renew keys its source %q, the accept path %q — they must count against one bucket", renewSrc, sourceKey(remote))
	}
	for i := 0; i < handshakesPerSourcePerSecond-1; i++ {
		if !r.admitSource(renewSrc) {
			t.Fatalf("renew %d refused below the bound", i)
		}
	}
	if !r.admit(remote) {
		t.Fatal("the last handshake under the bound was refused")
	}
	if r.admitSource(renewSrc) {
		t.Fatal("a renew past the per-source bound was admitted")
	}
	if r.admit(remote) {
		t.Fatal("a handshake past the per-source bound was admitted")
	}
	// A session with no observed source still counts against the total.
	if !r.admitSource(sourceKeyOf("")) {
		t.Fatal("a renew with no observed source was refused below the total bound")
	}
}
