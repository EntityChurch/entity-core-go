package tree

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// G-09p-1 (arch -09-q §6): `put` whose `entity` is CBOR null is a removal.
// ENTITY-CORE-PROTOCOL §3.9 put-request: "Absent or null: remove binding at
// path; 404 not_found if none (§6.3)"; §6.3: "When `entity` is absent or
// null: removes the binding at the path"; §1.3: a null optional field is
// "equivalent to absent for application logic, except where the field's
// definition says what null means" (and `entity`'s says it is a removal).
// Go decoded the member into a RawMessage and tested its length, so the
// one-byte null read as a write and failed admission 400 invalid_request.

// putParamsRaw builds a put-request whose `entity` member is exactly the
// CBOR given, or no member at all when raw is nil.
func putParamsRaw(t *testing.T, raw []byte) entity.Entity {
	t.Helper()
	m := map[string]cbor.RawMessage{}
	if raw != nil {
		m["entity"] = cbor.RawMessage(raw)
	}
	data, err := ecf.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var (
	cborNull     = []byte{0xf6}
	cborEmptyMap = []byte{0xa0}
)

// answer is status + code + message: the whole of a put's answer the caller
// sees, so "the same answer" compares the body too.
type putAnswer struct {
	status        uint
	code, message string
}

func answerOf(resp *handler.Response) putAnswer {
	a := putAnswer{status: resp.Status}
	if resp.Status >= 400 {
		e, _ := types.ErrorDataFromEntity(resp.Result)
		a.code, a.message = e.Code, e.Message
	}
	return a
}

// TestPut_NullEntityIsARemoval drives each removal case with the member
// absent and with it null, and requires one answer and one tree for both:
// a bound path → 200, unbound after; an unbound path → 404 not_found; a path
// the caller may not write → 403 whatever is bound there (§6.3's path check
// reads no part of `entity`). Control: an empty map is a present value (§1.3,
// "a zero value ... is a present value"), so it is a write and is refused at
// admission, 400 invalid_request, with the binding untouched.
//
// Shown red before the fix: every null arm answered 400 invalid_request.
func TestPut_NullEntityIsARemoval(t *testing.T) {
	for _, form := range []struct {
		name string
		raw  []byte
	}{{"absent", nil}, {"null", cborNull}} {
		t.Run(form.name, func(t *testing.T) {
			r := newA67Rig(t)
			caller := r.capOn("get", "put")
			put := func(path string) putAnswer {
				return answerOf(r.do(t, "put", putParamsRaw(t, form.raw), caller, &types.ResourceTarget{Targets: []string{path}}, nil))
			}

			bound := makeEntity(t, "test/doc", "bound, then removed by "+form.name)
			r.cs.Put(bound)
			r.li.Set("test/n/bound", bound.ContentHash)
			if got := put("test/n/bound"); got.status != 200 {
				t.Errorf("%s entity at a bound path: got %+v, want 200", form.name, got)
			}
			if _, still := r.li.Get("test/n/bound"); still {
				t.Errorf("%s entity at a bound path answered without removing the binding", form.name)
			}

			if got := put("test/n/never"); got.status != 404 || got.code != "not_found" {
				t.Errorf("%s entity at an unbound path: got %+v, want 404 not_found", form.name, got)
			}

			// private/note binds X; the caller writes only test/*.
			if got := put("private/note"); got.status != 403 {
				t.Errorf("%s entity at a path the caller may not write: got %+v, want 403", form.name, got)
			}
			if h, ok := r.li.Get("private/note"); !ok || h != r.x.ContentHash {
				t.Errorf("a refused %s removal changed private/note", form.name)
			}
		})
	}

	// The two forms are one request: every answer identical, message included.
	answers := map[string][]putAnswer{}
	for _, form := range []struct {
		name string
		raw  []byte
	}{{"absent", nil}, {"null", cborNull}} {
		r := newA67Rig(t)
		caller := r.capOn("get", "put")
		bound := makeEntity(t, "test/doc", "bound")
		r.cs.Put(bound)
		r.li.Set("test/n/bound", bound.ContentHash)
		for _, path := range []string{"test/n/bound", "test/n/never", "private/note"} {
			answers[form.name] = append(answers[form.name], answerOf(r.do(t, "put", putParamsRaw(t, form.raw), caller, &types.ResourceTarget{Targets: []string{path}}, nil)))
		}
	}
	for i := range answers["absent"] {
		if answers["absent"][i] != answers["null"][i] {
			t.Errorf("case %d: absent entity answers %+v, null entity %+v — §3.9 makes them one request", i, answers["absent"][i], answers["null"][i])
		}
	}

	// Control: an empty map is not null. It is a write, refused at admission.
	r := newA67Rig(t)
	bound := makeEntity(t, "test/doc", "bound, an empty-map write must not touch it")
	r.cs.Put(bound)
	r.li.Set("test/n/bound", bound.ContentHash)
	got := answerOf(r.do(t, "put", putParamsRaw(t, cborEmptyMap), r.capOn("get", "put"), &types.ResourceTarget{Targets: []string{"test/n/bound"}}, nil))
	if got.status != 400 || got.code != "invalid_request" {
		t.Errorf("control: entity {} answered %+v, want 400 invalid_request (a present zero value is a write, §1.3)", got)
	}
	if h, ok := r.li.Get("test/n/bound"); !ok || h != bound.ContentHash {
		t.Errorf("control: an entity {} write changed the binding")
	}
}

// TestPut_NullEntityRemovalIsTheSameMutation: what §6.3's phases and the
// registered consumers see. A null-entity removal is the same delete event,
// with the same previous hash, as an absent-entity removal, and an
// expected_hash precondition gates it as it gates the absent form (§3.9:
// "Applies to both write (entity present) and remove (entity absent/null)").
func TestPut_NullEntityRemovalIsTheSameMutation(t *testing.T) {
	type seen struct {
		change   store.ChangeType
		previous hash.Hash
		current  hash.Hash
	}
	run := func(raw []byte, expected interface{}) (putAnswer, []seen) {
		h, cs, notifying, li, pid := setupWithNotifying(t)
		var events []seen
		notifying.AddNamedSyncHook("observer", func(evt store.TreeChangeEvent) *store.ConsumerResult {
			events = append(events, seen{evt.ChangeType, evt.PreviousHash, evt.Hash})
			return nil
		})
		e := makeEntity(t, "test/doc", "removed")
		cs.Put(e)
		li.Set("local/n", e.ContentHash)
		events = nil
		m := map[string]interface{}{}
		if raw != nil {
			m["entity"] = cbor.RawMessage(raw)
		}
		if expected != nil {
			m["expected_hash"] = expected
		}
		data, _ := ecf.Encode(m)
		params, _ := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
		resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", params, &types.ResourceTarget{Targets: []string{"local/n"}}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status == 200 {
			if _, still := li.Get("local/n"); still {
				t.Errorf("a 200 removal left the binding")
			}
		}
		return answerOf(resp), events
	}

	absentAns, absentEv := run(nil, nil)
	nullAns, nullEv := run(cborNull, nil)
	if absentAns.status != 200 || nullAns != absentAns {
		t.Fatalf("removal answers: absent %+v, null %+v — want both 200 and identical", absentAns, nullAns)
	}
	if len(absentEv) != 1 || len(nullEv) != 1 || absentEv[0].change != nullEv[0].change ||
		absentEv[0].current != nullEv[0].current || absentEv[0].previous.IsZero() || absentEv[0].previous != nullEv[0].previous {
		t.Errorf("consumers saw absent %+v, null %+v — want one identical delete event each", absentEv, nullEv)
	}

	// The precondition gates a null removal: ZERO_HASH on a bound path is
	// 409 and removes nothing (§6.3), as for the absent form.
	zero := make([]byte, 33)
	absentZ, _ := run(nil, zero)
	nullZ, nullZEv := run(cborNull, zero)
	if nullZ.status != 409 || nullZ != absentZ || len(nullZEv) != 0 {
		t.Errorf("ZERO_HASH removal: absent %+v, null %+v (events %v) — want both 409 hash_mismatch, nothing removed", absentZ, nullZ, nullZEv)
	}
}
