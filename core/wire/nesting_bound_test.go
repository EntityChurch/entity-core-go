package wire

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

// -41-B G1 (DRAFT 6): the serve loop ends a session not yet established with
// no byte when a frame is refused for its nesting depth, whatever the frame,
// and asks ExceedsNestingBound which refusal it has. A frame one level past
// the bound must say so; one at the bound, and a frame refused for another
// well-formedness cause, must not.
func TestExceedsNestingBoundNamesOnlyTheDepthRefusal(t *testing.T) {
	nest := func(levels int) []byte { return append(bytes.Repeat([]byte{0x81}, levels), 0xf6) }
	if _, err := DecodeFrame(nest(ecf.MaxNestedLevels + 1)); !ExceedsNestingBound(err) {
		t.Fatalf("a frame one level past the bound: %v, want it named a nesting-depth refusal", err)
	}
	if _, err := DecodeFrame(nest(ecf.MaxNestedLevels)); ExceedsNestingBound(err) {
		t.Fatalf("a frame at the bound was named a nesting-depth refusal: %v", err)
	}
	if _, err := DecodeFrame([]byte{0x81}); err == nil || ExceedsNestingBound(err) {
		t.Fatalf("a truncated frame: %v, want refused and not for depth", err)
	}
}
