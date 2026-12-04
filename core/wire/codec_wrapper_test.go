package wire

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestDecodeFrameClosedWrapper pins carried-request DRAFT 7 §3.1 (F121, and
// arch's included-empty ruling): each shape below is an honest envelope with
// bytes added outside every hash, so it shares the honest envelope's name.
// The struct decode drops the extra key; the closed wrapper refuses it before
// that, as ErrEnvelopeDecode (400 invalid_request, no request).
func TestDecodeFrameClosedWrapper(t *testing.T) {
	root, err := entity.NewEntity("test/thing", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x01})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := entity.NewEntity("test/other", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	ent := func(e entity.Entity, extra map[string]any) map[string]any {
		m := map[string]any{"type": e.Type, "data": e.Data, "content_hash": e.ContentHash}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := ecf.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Controls: {root} and {root, included} with an entry decode.
	for name, frame := range map[string][]byte{
		"{root}":                   encode(entity.NewEnvelope(root, nil)),
		"{root, included: {k: v}}": encode(withIncluded(root, inc)),
		// F122, the sender side: an envelope whose included map is empty but
		// not nil is written {root}, not {root, included: {}}.
		"an empty, non-nil included": encode(entity.NewEnvelope(root, map[hash.Hash]entity.Entity{})),
		"an extra key inside data":   encode(map[string]any{"root": map[string]any{"type": "test/x", "data": map[string]any{"z": 1}, "content_hash": mustHash(t, "test/x", map[string]any{"z": 1})}}),
	} {
		if _, err := DecodeFrame(frame); err != nil {
			t.Errorf("control %s: want a decode, got %v", name, err)
		}
	}

	refused := map[string][]byte{
		"① an extra text key in the envelope map":    encode(map[any]any{"root": ent(root, nil), "x": 1}),
		"① an extra integer key in the envelope map": encode(map[any]any{"root": ent(root, nil), 7: 1}),
		"① a byte-string key spelling root":          encode(map[any]any{"root": ent(root, nil), cbor.ByteString("root"): 1}),
		"② an extra key in the root's entity map":    encode(map[string]any{"root": ent(root, map[string]any{"x": 1})}),
		"③ an extra key in an included entity map":   encode(map[string]any{"root": ent(root, nil), "included": map[any]any{inc.ContentHash: ent(inc, map[string]any{"x": 1})}}),
		"④ included present with no entries":         encode(map[string]any{"root": ent(root, nil), "included": map[any]any{}}),
	}
	for name, frame := range refused {
		_, err := DecodeFrame(frame)
		if !errors.Is(err, ecerrors.ErrEnvelopeDecode) {
			t.Errorf("%s: want ErrEnvelopeDecode (400 invalid_request, no request), got %v", name, err)
		}
	}
}

func withIncluded(root, inc entity.Entity) entity.Envelope {
	env := entity.NewEnvelope(root, nil)
	env.Include(inc)
	return env
}

func mustHash(t *testing.T, typ string, data any) any {
	t.Helper()
	d, err := ecf.Encode(data)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(typ, d)
	if err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}
