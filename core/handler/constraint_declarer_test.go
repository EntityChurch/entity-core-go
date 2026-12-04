package handler

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

type plainHandler struct{}

func (plainHandler) Handle(context.Context, *Request) (*Response, error) { return nil, nil }
func (plainHandler) Name() string                                        { return "plain" }

type declaringHandler struct{ plainHandler }

func (declaringHandler) ConstraintKeys() []string { return []string{"max_results"} }

// TestUndeclaredConstraintKey_K29 pins core rev 3 S-13's dispatch half: a
// grant `constraints` key the target handler does not declare is reported, so
// dispatch denies; a declared one is not; a handler that declares nothing
// (or an entity-native handler, h == nil) understands no constraint.
func TestUndeclaredConstraintKey_K29(t *testing.T) {
	enc := func(m map[string]any) cbor.RawMessage {
		b, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	declared := enc(map[string]any{"max_results": uint64(5)})
	unknown := enc(map[string]any{"max_results": uint64(5), "region": "eu"})
	for _, tc := range []struct {
		name string
		raw  cbor.RawMessage
		h    Handler
		want string
	}{
		{"no constraints", nil, plainHandler{}, ""},
		{"declared key", declared, declaringHandler{}, ""},
		{"undeclared key beside a declared one", unknown, declaringHandler{}, "region"},
		{"handler declares nothing", declared, plainHandler{}, "max_results"},
		{"entity-native (nil) handler", declared, nil, "max_results"},
		{"unreadable constraints", cbor.RawMessage{0x01}, declaringHandler{}, "<unreadable constraints>"},
	} {
		if got := UndeclaredConstraintKey(tc.raw, tc.h); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
