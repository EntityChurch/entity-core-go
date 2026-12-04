package tree

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.41-A: ZERO_HASH is exactly 0x00‖0x00×32, and a present
// expected_hash is always a condition. Until this, go read a present null as
// absent (fxamacker decodes null into a nil *hash.Hash), so
// `expected_hash: null` at a bound path was an unconditional overwrite, and
// read `h''` as CAS-create.

func zeroHashCases() map[string]interface{} {
	return map[string]interface{}{
		"ZERO_HASH": make([]byte, 33),
		"null":      nil,
	}
}

func malformedExpectedCases() map[string][]byte {
	return map[string][]byte{
		"h''":       {},
		"h'00'":     {0x00},
		"0x00‖0×31": make([]byte, 32),
		"0x00‖0×33": make([]byte, 34),
		// -41-C G9 / -41-A Z2: an unrun code with an empty digest is
		// malformed, not unsupported (malformed wins).
		"h'02'": {0x02},
	}
}

func encodePut(t *testing.T, ent entity.Entity, expected interface{}) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(ent)
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]interface{}{"entity": cbor.RawMessage(raw), "expected_hash": expected}
	data, err := ecf.Encode(params)
	if err != nil {
		t.Fatal(err)
	}
	reqEntity, err := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	return reqEntity
}

// Z-a: an unbound path, ZERO_HASH or null → 200, bound.
func TestZeroHash_ZaCreateAtUnboundPath(t *testing.T) {
	for name, expected := range zeroHashCases() {
		t.Run(name, func(t *testing.T) {
			h, cs, li, pid := setup(t)
			ent := makeEntity(t, "test/doc", map[string]string{"v": "fresh"})
			req := makeRequest(cs, li, pid, "system/tree", "put", encodePut(t, ent, expected),
				&types.ResourceTarget{Targets: []string{"local/files/fresh.txt"}})
			resp, err := h.Handle(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 200 {
				t.Fatalf("got %d, want 200", resp.Status)
			}
			if cur, ok := li.Get("local/files/fresh.txt"); !ok || cur != ent.ContentHash {
				t.Fatal("path must be bound to the new entity")
			}
		})
	}
}

// Z-b and Z-c: a bound path, ZERO_HASH or null → 409 hash_mismatch, binding
// unchanged. The null arm is the lost update.
func TestZeroHash_ZbZcCreateAtBoundPathRefuses(t *testing.T) {
	for name, expected := range zeroHashCases() {
		t.Run(name, func(t *testing.T) {
			h, cs, li, pid := setup(t)
			original := makeEntity(t, "test/doc", map[string]string{"v": "1"})
			cs.Put(original)
			li.Set("local/files/test.txt", original.ContentHash)
			ent := makeEntity(t, "test/doc", map[string]string{"v": "2"})
			req := makeRequest(cs, li, pid, "system/tree", "put", encodePut(t, ent, expected),
				&types.ResourceTarget{Targets: []string{"local/files/test.txt"}})
			resp, err := h.Handle(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 409 || errorCode(t, resp) != "hash_mismatch" {
				t.Fatalf("got %d/%q, want 409/hash_mismatch", resp.Status, errorCode(t, resp))
			}
			if cur, _ := li.Get("local/files/test.txt"); cur != original.ContentHash {
				t.Fatal("binding must be unchanged")
			}
		})
	}
}

// Z-d: no other byte string is the zero hash. Each is 400 invalid_params
// (DRAFT 3: params.data is the handler's to judge, §5.2), binding unchanged, at
// a bound path and at an unbound one.
func TestZeroHash_ZdOtherSpellingsAre400(t *testing.T) {
	for name, expected := range malformedExpectedCases() {
		for _, bound := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				h, cs, li, pid := setup(t)
				original := makeEntity(t, "test/doc", map[string]string{"v": "1"})
				if bound {
					cs.Put(original)
					li.Set("local/files/test.txt", original.ContentHash)
				}
				ent := makeEntity(t, "test/doc", map[string]string{"v": "2"})
				req := makeRequest(cs, li, pid, "system/tree", "put", encodePut(t, ent, expected),
					&types.ResourceTarget{Targets: []string{"local/files/test.txt"}})
				resp, err := h.Handle(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if resp.Status != 400 || errorCode(t, resp) != "invalid_params" {
					t.Fatalf("bound=%v: got %d/%q, want 400/invalid_params", bound, resp.Status, errorCode(t, resp))
				}
				cur, ok := li.Get("local/files/test.txt")
				if bound && cur != original.ContentHash || !bound && ok {
					t.Fatalf("bound=%v: binding must be unchanged", bound)
				}
			})
		}
	}
}

// Absent stays unconditional: the change is to presence, not to absence.
func TestZeroHash_AbsentIsStillUnconditional(t *testing.T) {
	h, cs, li, pid := setup(t)
	original := makeEntity(t, "test/doc", map[string]string{"v": "1"})
	cs.Put(original)
	li.Set("local/files/test.txt", original.ContentHash)
	ent := makeEntity(t, "test/doc", map[string]string{"v": "2"})
	raw, _ := ecf.Encode(ent)
	data, _ := ecf.Encode(map[string]interface{}{"entity": cbor.RawMessage(raw)})
	reqEntity, _ := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
	req := makeRequest(cs, li, pid, "system/tree", "put", reqEntity,
		&types.ResourceTarget{Targets: []string{"local/files/test.txt"}})
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("got %d, want 200", resp.Status)
	}
	if cur, _ := li.Get("local/files/test.txt"); cur != ent.ContentHash {
		t.Fatal("an absent expected_hash must overwrite")
	}
}

func errorCode(t *testing.T, resp *handler.Response) string {
	t.Helper()
	if resp.Status == 200 {
		return ""
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode error entity: %v", err)
	}
	return ed.Code
}

// Z2 (DRAFT 3): a well-formed expected_hash under a format this peer does not
// run is 400 unsupported_content_hash_format, binding unchanged.
func TestZeroHash_UnrunFormatIsUnsupported(t *testing.T) {
	h, cs, li, pid := setup(t)
	original := makeEntity(t, "test/doc", map[string]string{"v": "1"})
	cs.Put(original)
	li.Set("local/files/test.txt", original.ContentHash)
	expected := append([]byte{0x02}, make([]byte, 64)...)
	ent := makeEntity(t, "test/doc", map[string]string{"v": "2"})
	req := makeRequest(cs, li, pid, "system/tree", "put", encodePut(t, ent, expected),
		&types.ResourceTarget{Targets: []string{"local/files/test.txt"}})
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 400 || errorCode(t, resp) != "unsupported_content_hash_format" {
		t.Fatalf("got %d/%q, want 400/unsupported_content_hash_format", resp.Status, errorCode(t, resp))
	}
	if cur, _ := li.Get("local/files/test.txt"); cur != original.ContentHash {
		t.Fatal("binding must be unchanged")
	}
}
