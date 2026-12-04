package peer

import (
	"net"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// TestResponseFailingTheBoundaryIsNeverAnswered is §3.3 / §4.11's "a response
// is never answered" (0.8.3.27, F125): a frame that decodes as CBOR, whose
// root is an EXECUTE_RESPONSE, and that fails the receive boundary is
// discarded and counted, and nothing is written back. Three such frames go
// out — a mis-keyed included entry, an extra wrapper key, a CBOR tag — then
// one that is not well-formed CBOR, which keeps §4.11's refusal. The first
// frame back must be that refusal, so none of the three was answered, and the
// counter reads three. Mutation: make discardResponseFrame return false →
// the first frame back is a refusal of the mis-keyed response, and the count
// is zero.
func TestResponseFailingTheBoundaryIsNeverAnswered(t *testing.T) {
	server := newMultiplexTestPeer(t, 0)
	raw, err := net.DialTimeout("tcp", server.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))

	resp, err := buildInvalidRequestResponse("r-1", "a response the peer did not ask for")
	if err != nil {
		t.Fatal(err)
	}
	good, err := ecf.Encode(resp)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := ecf.Decode(good, &generic); err != nil {
		t.Fatal(err)
	}
	root := generic["root"]

	misKeyed, err := ecf.Encode(map[string]any{"root": root, "included": map[any]any{string(make([]byte, 33)): root}})
	if err != nil {
		t.Fatal(err)
	}
	extraKey, err := ecf.Encode(map[string]any{"root": root, "extra": uint64(1)})
	if err != nil {
		t.Fatal(err)
	}
	tagged, err := cbor.Marshal(map[string]any{"root": root, "included": cbor.Tag{Number: 1, Content: uint64(5)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		name  string
		bytes []byte
	}{{"mis-keyed included", misKeyed}, {"extra wrapper key", extraKey}, {"CBOR tag", tagged}} {
		if err := wire.WriteFrame(raw, f.bytes); err != nil {
			t.Fatalf("%s: write: %v", f.name, err)
		}
	}
	if err := wire.WriteFrame(raw, []byte{0xA1, 0x00}); err != nil {
		t.Fatalf("not well-formed: write: %v", err)
	}

	back, err := wire.ReadEnvelope(raw)
	if err != nil {
		t.Fatalf("no refusal of the not-well-formed frame (§4.11 keeps it): %v", err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(back.Root)
	if err != nil {
		t.Fatal(err)
	}
	if rd.RequestID != "" {
		t.Fatalf("the first frame back answers request_id %q: a response that failed the boundary was answered (§3.3, F125)", rd.RequestID)
	}
	if rd.Status != 400 {
		t.Fatalf("the not-well-formed frame drew %d, want 400", rd.Status)
	}
	deadline := time.Now().Add(2 * time.Second)
	for server.DiscardedResponses() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := server.DiscardedResponses(); got != 3 {
		t.Fatalf("discarded responses = %d, want 3 (each is counted, §3.3)", got)
	}
}
