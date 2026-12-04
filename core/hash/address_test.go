package hash

import (
	"bytes"
	"errors"
	"testing"
)

// TestDecodeAddressHoldsAnUnrunCode pins -41-B G4 (DRAFT 5): a hash under a
// code this build does not run DECODES as an address (member types passes it)
// and is held with Runs false; FromBytes still refuses it. Malformed wins:
// an empty digest, a truncated varint, a run code at the wrong width.
func TestDecodeAddressHoldsAnUnrunCode(t *testing.T) {
	d64 := bytes.Repeat([]byte{0xab}, 64)
	for _, tc := range []struct {
		name string
		b    []byte
	}{
		{"reserved 0x02 at its 65-byte width", append([]byte{0x02}, d64...)},
		{"unallocated 0x0A, short", []byte{0x0A, 1, 2, 3}},
		{"0x0A longer than 64", append([]byte{0x0A}, bytes.Repeat([]byte{1}, 80)...)},
		{"multi-byte code", append([]byte{0x81, 0x01}, d64[:32]...)},
	} {
		if _, err := FromBytes(tc.b); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Fatalf("%s: FromBytes = %v, want ErrUnknownAlgorithm (strict decode unchanged)", tc.name, err)
		}
		h, err := DecodeAddress(tc.b)
		if err != nil {
			t.Fatalf("%s: DecodeAddress = %v, want it to decode", tc.name, err)
		}
		if h.Runs() || h.IsZero() {
			t.Fatalf("%s: Runs=%v IsZero=%v, want an unrun non-zero hash", tc.name, h.Runs(), h.IsZero())
		}
		if DispatchContentHashFormat(h) == nil {
			t.Fatalf("%s: DispatchContentHashFormat passed an unrun code", tc.name)
		}
	}
	short := []byte{0x0A, 1, 2, 3}
	if h, _ := DecodeAddress(short); !bytes.Equal(h.Bytes(), short) {
		t.Fatalf("an unrun address re-emits %x, want %x", h.Bytes(), short)
	}
	a, _ := DecodeAddress([]byte{0x0A, 1, 2, 3})
	b, _ := DecodeAddress([]byte{0x0A, 1, 2, 3, 0})
	if a == b {
		t.Fatal("two unrun addresses of different widths compare equal")
	}
	for _, bad := range [][]byte{{0x02}, {0x00}, {0x81}, {0x81, 0x01}, append([]byte{0x00}, d64[:20]...)} {
		if _, err := DecodeAddress(bad); !errors.Is(err, ErrInvalidHash) {
			t.Fatalf("DecodeAddress(%x) = %v, want ErrInvalidHash (malformed wins)", bad, err)
		}
	}
	run := append([]byte{0x00}, d64[:32]...)
	if h, err := DecodeAddress(run); err != nil || !h.Runs() {
		t.Fatalf("a run hash: %v %v", h, err)
	}
	if !(Hash{}).Runs() {
		t.Fatal("the zero Hash must run (ZERO_HASH is under 0x00)")
	}
}
