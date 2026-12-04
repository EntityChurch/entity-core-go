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
