package peer

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -41-A Z6: a transport record's present `channel: ""` names no binding and
// is not dialed. It read as absent here, which is ecs. Absent stays ecs.
func TestTransportChannelEmptyIsNotDialed(t *testing.T) {
	p := startPeer(t)
	bind := func(pid crypto.PeerID, channel *string) {
		t.Helper()
		data := map[string]any{
			"peer_id":        string(pid),
			"transport_type": "tcp",
			"endpoint":       map[string]any{"url": "tcp://127.0.0.1:9"},
			"supported_ops":  []string{types.OpExecute},
			"nonce_required": true,
		}
		if channel != nil {
			data["channel"] = *channel
		}
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		ent, err := entity.NewEntity(types.TypePeerTransportTCP, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		h, err := p.store.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.locationIndex.Set(transportProfilePrefix(pid)+defaultTCPProfileID, h); err != nil {
			t.Fatal(err)
		}
	}
	newPID := func() crypto.PeerID { kp, _ := crypto.Generate(); return crypto.PeerID(kp.PeerID()) }

	empty := ""
	a := newPID()
	bind(a, &empty)
	if tgt, err := p.resolveTransportTarget(a); err == nil {
		t.Fatalf("channel \"\" resolved to %q; it names no binding and must not be dialed", tgt.endpoint)
	}

	b := newPID()
	bind(b, nil)
	tgt, err := p.resolveTransportTarget(b)
	if err != nil || tgt.endpoint != "127.0.0.1:9" {
		t.Fatalf("absent channel: got %q, %v; want the ecs dial of 127.0.0.1:9", tgt.endpoint, err)
	}
}
