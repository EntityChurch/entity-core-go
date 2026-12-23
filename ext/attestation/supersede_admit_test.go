package attestation

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSupersede_PreviousHashIsAdmittedNotHeld — arch -09-q §5 under core §6.8:
// previous_hash is admitted by supplied or readable, never by held, and an
// inadmissible one answers exactly as one not held. The readable arm is the
// one the wire row cannot reach under an open-access connection: A is bound
// at the resource path itself, and the principal may `put` there but not
// `get` it. Then A is not readable, and the answer is the not-held one.
//
// Shown red before the fix: the handler loaded previous_hash from the store,
// so every held arm answered 200.
func TestSupersede_PreviousHashIsAdmittedNotHeld(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := kp.PeerID()
	rig := func() (*Handler, store.ContentStore, store.LocationIndex, entity.Entity) {
		cs := store.NewMemoryContentStore()
		li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(pid))
		a := attestationEntity(t, "held")
		cs.Put(a)
		li.Set("att/a", a.ContentHash)
		return NewHandler(), cs, li, a
	}
	capFor := func(ops ...string) entity.Entity {
		c, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Operations: types.CapabilityScope{Include: ops},
				Resources:  types.CapabilityScope{Include: []string{"att/*"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/attestation"}},
				Operations: types.CapabilityScope{Include: []string{"supersede"}},
				Resources:  types.CapabilityScope{Include: []string{"att/*"}},
			},
		}, CreatedAt: 1000}.ToEntity()
		return c
	}
	type answer struct {
		status        uint
		code, message string
	}
	supersede := func(h *Handler, cs store.ContentStore, li store.LocationIndex, caller entity.Entity, path string, previous hash.Hash, inc map[hash.Hash]entity.Entity) answer {
		t.Helper()
		p, _ := types.AttestationSupersedeRequestData{PreviousHash: previous}.ToEntity()
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "supersede", Params: p, Context: &handler.HandlerContext{
			Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li,
			HandlerPattern: handlerPattern, CallerCapability: caller, Included: inc,
			Resource: &types.ResourceTarget{Targets: []string{path}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		a := answer{status: resp.Status}
		if resp.Status != 200 {
			var e types.ErrorData
			_ = ecf.Decode(resp.Result.Data, &e)
			a.code, a.message = e.Code, e.Message
		}
		return a
	}

	never := attestationEntity(t, "never held")
	{
		h, cs, li, _ := rig()
		notHeld := supersede(h, cs, li, capFor("get", "put"), "att/b", never.ContentHash, nil)
		if notHeld.status != 404 {
			t.Fatalf("not held: got %+v, want 404", notHeld)
		}

		// Held, bound only at att/a, named with resource att/b: inadmissible.
		if got := supersede(h, cs, li, capFor("get", "put"), "att/b", mustHash(t, li, "att/a"), nil); got != notHeld {
			t.Errorf("held, bound elsewhere: got %+v, want the not-held answer %+v", got, notHeld)
		}
		// Bound at the resource path, but the principal may not get it.
		if got := supersede(h, cs, li, capFor("put"), "att/a", mustHash(t, li, "att/a"), nil); got != notHeld {
			t.Errorf("bound at the resource, principal without get: got %+v, want the not-held answer %+v", got, notHeld)
		}
		// Not held, at a path the principal may not get: the same answer.
		if got := supersede(h, cs, li, capFor("put"), "att/b", never.ContentHash, nil); got != notHeld {
			t.Errorf("not held, principal without get: got %+v, want %+v", got, notHeld)
		}
		// A mis-keyed included entry supplies nothing.
		if got := supersede(h, cs, li, capFor("get", "put"), "att/b", mustHash(t, li, "att/a"), map[hash.Hash]entity.Entity{mustHash(t, li, "att/a"): never}); got != notHeld {
			t.Errorf("mis-keyed included: got %+v, want %+v", got, notHeld)
		}
	}

	// Controls: readable (bound at the resource, principal may get) and
	// supplied (carried in included) each admit A.
	if h, cs, li, a := rig(); supersede(h, cs, li, capFor("get", "put"), "att/a", a.ContentHash, nil).status != 200 {
		t.Errorf("readable control: supersede of A at its own binding was refused")
	}
	if h, cs, li, a := rig(); supersede(h, cs, li, capFor("put"), "att/b", a.ContentHash, map[hash.Hash]entity.Entity{a.ContentHash: a}).status != 200 {
		t.Errorf("supplied control: supersede of A carried in included was refused")
	}
	// Supplied admits what the peer never held.
	if h, cs, li, _ := rig(); supersede(h, cs, li, capFor("put"), "att/b", never.ContentHash, map[hash.Hash]entity.Entity{never.ContentHash: never}).status != 200 {
		t.Errorf("supplied control: supersede of an attestation the peer never held, carried, was refused")
	}
}

func attestationEntity(t *testing.T, tag string) entity.Entity {
	t.Helper()
	att := types.AttestationData{
		Attesting:  makeFakeHash(0x11),
		Attested:   makeFakeHash(0x22),
		Properties: map[string]cbor.RawMessage{"tag": mustEncodeString(t, tag)},
	}
	e, err := att.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mustEncodeString(t *testing.T, s string) cbor.RawMessage {
	t.Helper()
	b, err := ecf.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHash(t *testing.T, li store.LocationIndex, path string) hash.Hash {
	t.Helper()
	h, ok := li.Get(path)
	if !ok {
		t.Fatalf("rig: nothing bound at %s", path)
	}
	return h
}
