package peer

import (
	"bytes"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// TestEveryWholeFrameRefusalKeepsTheConnection is §4.11 arm (f) driven for
// every cause, not one: a frame that was read WHOLE leaves the stream
// synchronized, so whatever is wrong with its bytes must not cost admitted
// in-flight requests their responses (§4.9(c)).
//
// serve() decides that in two places. A DecodeFrame error goes through
// classifyRecvError, whose default arm is a SILENT CLOSE (right for a
// transport break, wrong for a bad frame); a frame that decodes and then
// fails validateRecv always continues. So the one way to get this wrong is a
// DecodeFrame error that is not tagged with a sentinel classifyRecvError
// knows — it falls through to the default and closes, and every check that
// sends that fault on its own connection still passes.
//
// That is py's defect, found 2026-10-16 (entity-core-py
// ROUTING-2026-10-16-a-...-arm-f-was-driven-for-one-cause-of-five §4): its
// hash error was not a framing error, read stream_synchronized as false, and
// closed. Their test drove one cause of five. This one drives each cause go's
// decoder can raise, and fails if any lands on a close.
func TestEveryWholeFrameRefusalKeepsTheConnection(t *testing.T) {
	root, err := entity.NewEntity("test/thing", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x01})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := entity.NewEntity("test/other", cbor.RawMessage{0xa1, 0x61, 0x6e, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	ent := func(e entity.Entity, ch any) map[string]any {
		return map[string]any{"type": e.Type, "data": e.Data, "content_hash": ch}
	}
	enc := func(v any) []byte {
		t.Helper()
		b, err := ecf.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	digest := bytes.Repeat([]byte{0x11}, 32)
	nonMinimal := cbor.ByteString(append([]byte{0x80, 0x00}, digest...)) // format 0 as a two-byte varint
	unrun := cbor.ByteString(append([]byte{0x7e}, digest...))             // a code no format runs
	tagged, err := cbor.Marshal(map[string]any{"root": cbor.Tag{Number: 24, Content: ent(root, root.ContentHash)}})
	if err != nil {
		t.Fatal(err)
	}

	frames := map[string][]byte{
		"not well-formed CBOR":                     {0xa1, 0x64, 0x72, 0x6f},
		"a CBOR tag (non-canonical)":               tagged,
		"an extra envelope key":                    enc(map[string]any{"root": ent(root, root.ContentHash), "x": 1}),
		"an extra key in the root entity":          enc(map[string]any{"root": map[string]any{"type": root.Type, "data": root.Data, "content_hash": root.ContentHash, "x": 1}}),
		"included present and empty":               enc(map[string]any{"root": ent(root, root.ContentHash), "included": map[any]any{}}),
		"root is not a map":                        enc(map[string]any{"root": 7}),
		"root content_hash non-minimal varint":     enc(map[string]any{"root": ent(root, nonMinimal)}),
		"root content_hash under an unrun format":  enc(map[string]any{"root": ent(root, unrun)}),
		"root content_hash that does not bind":     enc(map[string]any{"root": ent(root, inc.ContentHash)}),
		"included key under an unrun format":       enc(map[string]any{"root": ent(root, root.ContentHash), "included": map[any]any{unrun: ent(inc, inc.ContentHash)}}),
		"included key with a non-minimal varint":   enc(map[string]any{"root": ent(root, root.ContentHash), "included": map[any]any{nonMinimal: ent(inc, inc.ContentHash)}}),
		"included key naming another entity":       enc(map[string]any{"root": ent(root, root.ContentHash), "included": map[any]any{root.ContentHash: ent(inc, inc.ContentHash)}}),
		"included key that is not a hash":          enc(map[string]any{"root": ent(root, root.ContentHash), "included": map[any]any{"k": ent(inc, inc.ContentHash)}}),
	}
	for name, frame := range frames {
		_, err := wire.DecodeFrame(frame)
		if err == nil {
			// Decoded: serve() hands it to validateRecv, which continues on
			// every failure. Nothing here can reach a close.
			continue
		}
		switch d := classifyRecvError(err); d {
		case dispUndecodableContinue, dispNonCanonicalContinue:
		default:
			t.Errorf("%s: DecodeFrame error %q classifies as disposition %d, which closes the connection; a whole frame must keep it (§4.11 arm (f))", name, err, d)
		}
	}
}
