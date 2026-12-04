package wire

import (
	"bytes"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// TestReadEnvelope_TagInEnvelopePosition pins 0.8.3.23: a CBOR tag anywhere in a
// frame — including WRAPPING THE WHOLE FRAME, outside every entity data field —
// is 400 non_canonical_ecf, not 200 and not 400 invalid_request. This is the
// envelope-position case arch measured a go peer answering 200: ForbidTags only
// walked entity data, so a tag in the envelope wrapper was invisible.
func TestReadEnvelope_TagInEnvelopePosition(t *testing.T) {
	// A canonical envelope frame.
	rootData, err := ecf.Encode(map[string]interface{}{"hello": uint64(1)})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity("test/thing", rootData)
	if err != nil {
		t.Fatal(err)
	}
	rawFrame, err := ecf.Encode(entity.NewEnvelope(root, nil))
	if err != nil {
		t.Fatal(err)
	}

	// Positive control: the canonical frame reads cleanly.
	var okBuf bytes.Buffer
	if err := WriteFrame(&okBuf, rawFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnvelope(&okBuf); err != nil {
		t.Fatalf("canonical frame must read cleanly, got %v", err)
	}

	// Wrap the WHOLE frame in a CBOR tag (tag 0) — a tag in "envelope position".
	tagged := append([]byte{0xc0}, rawFrame...)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, tagged); err != nil {
		t.Fatal(err)
	}
	_, rerr := ReadEnvelope(&buf)
	if !errors.Is(rerr, ecerrors.ErrNonCanonicalECF) {
		t.Fatalf("whole-frame-wrapping tag must be ErrNonCanonicalECF (400 non_canonical_ecf), got %v", rerr)
	}

	// Self-describe tag 55799 wrapping the frame — same disposition.
	tagged55799 := append([]byte{0xd9, 0xd9, 0xf7}, rawFrame...)
	var buf2 bytes.Buffer
	if err := WriteFrame(&buf2, tagged55799); err != nil {
		t.Fatal(err)
	}
	if _, rerr := ReadEnvelope(&buf2); !errors.Is(rerr, ecerrors.ErrNonCanonicalECF) {
		t.Fatalf("tag 55799 wrapping the frame must be ErrNonCanonicalECF, got %v", rerr)
	}
}
