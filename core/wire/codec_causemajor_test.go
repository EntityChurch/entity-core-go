package wire

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// TestReceiveBoundaryIsCauseMajor is the amendment's D-4 leaning (a): a frame
// failing two receive-boundary causes answers the earlier cause's code, the
// same every time. Entry A has an empty type (the entity test, invalid_request);
// entry B is mis-keyed (a binding, hash_mismatch). Both used to be judged in
// ValidateAll in Go's randomised map order, so one frame drew either code.
// Classified as the serve loop's mapper does: a hash_mismatch error wins.
// Mutation: drop the causeMajor call in DecodeFrame → some of the 32 runs
// read hash_mismatch.
func TestReceiveBoundaryIsCauseMajor(t *testing.T) {
	raw, _ := ecf.Encode("x")
	root, err := entity.NewEntity("test/root", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := entity.NewEntity("test/b", cbor.RawMessage(raw))
	a, _ := entity.NewEntity("test/a", cbor.RawMessage(raw))
	ent := func(e entity.Entity, typ string) map[string]any {
		return map[string]any{"type": typ, "data": e.Data, "content_hash": e.ContentHash}
	}
	wrongKey := b.ContentHash
	wrongKey.Digest[0] ^= 0xff
	frame, err := ecf.Encode(map[string]any{
		"root": ent(root, root.Type),
		"included": map[any]any{
			cbor.ByteString(a.ContentHash.Bytes()): ent(a, ""),
			cbor.ByteString(wrongKey.Bytes()):      ent(b, b.Type),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		env, err := DecodeFrame(frame)
		if err == nil {
			err = env.ValidateAll()
		}
		if err == nil {
			t.Fatal("a frame failing two causes was accepted")
		}
		if errors.Is(err, ecerrors.ErrHashMismatch) || !errors.Is(err, ecerrors.ErrInvalidEntity) {
			t.Fatalf("run %d: %v — the entity test precedes every binding, so this frame is invalid_request", i, err)
		}
	}
}

// TestMalformedHashWinsInsideTheFormatCause is the amendment's D-12 (F154,
// PROPOSAL-POST-0.8.3.28 DRAFT 3): inside D-4's hash-format cause, the cause
// answers invalid_request if any hash is malformed (does not decode, or the
// wrong width for a format this peer runs) and unsupported_content_hash_
// format otherwise — whatever order the hashes come in, and whatever an
// unsupported hash's length. The two are carried as included keys, one of
// each, sorting either way. Mutation: return the first format error in
// causeMajor's last loop, whichever kind → the unsupported-first row reads
// unsupported_content_hash_format.
func TestMalformedHashWinsInsideTheFormatCause(t *testing.T) {
	raw, _ := ecf.Encode("x")
	root, _ := entity.NewEntity("test/root", cbor.RawMessage(raw))
	ent := func(e entity.Entity) map[string]any {
		return map[string]any{"type": e.Type, "data": e.Data, "content_hash": e.ContentHash}
	}
	a, _ := entity.NewEntity("test/a", cbor.RawMessage(raw))
	b, _ := entity.NewEntity("test/b", cbor.RawMessage(raw))
	// 0x7e is a one-byte format code nobody runs; written at a width no
	// format has, it is still unsupported (D-12: "whatever its length").
	unsupported := cbor.ByteString(append([]byte{0x7e}, make([]byte, 5)...))
	// 0x00 is SHA-256, which this peer runs, at the wrong width: malformed.
	wrongWidth := cbor.ByteString(append([]byte{0x00}, make([]byte, 7)...))
	frame := func(unsupportedKey, malformedKey cbor.ByteString) []byte {
		f, err := ecf.Encode(map[string]any{
			"root":     ent(root),
			"included": map[any]any{unsupportedKey: ent(a), malformedKey: ent(b)},
		})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, c := range []struct {
		name string
		f    []byte
	}{
		// ECF sorts map keys by their encoding, so a shorter byte string
		// sorts first: unsupported is 6 bytes.
		{"unsupported sorts first (malformed: SHA-256 at 8 bytes)", frame(unsupported, wrongWidth)},
		{"malformed sorts first (SHA-256 at 2 bytes)", frame(unsupported, cbor.ByteString([]byte{0x00, 0x01}))},
		{"unsupported sorts first (1 byte; malformed: a non-minimal varint)", frame(cbor.ByteString([]byte{0x7e}), cbor.ByteString([]byte{0x80, 0x00}))},
	} {
		for i := 0; i < 16; i++ {
			_, err := DecodeFrame(c.f)
			if err == nil {
				t.Fatalf("%s: a frame with a malformed hash was accepted", c.name)
			}
			if errors.Is(err, ecerrors.ErrUnknownAlgorithm) || !errors.Is(err, ecerrors.ErrInvalidEntity) {
				t.Fatalf("%s, run %d: %v — a malformed hash wins over an unsupported one", c.name, i, err)
			}
		}
	}
	only, err := ecf.Encode(map[string]any{"root": ent(root), "included": map[any]any{unsupported: ent(a)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFrame(only); !errors.Is(err, ecerrors.ErrUnknownAlgorithm) {
		t.Fatalf("control, the unsupported hash alone: %v, want unsupported_content_hash_format", err)
	}
}
