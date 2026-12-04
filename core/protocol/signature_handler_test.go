package protocol

import (
	"context"
	"encoding/hex"
	"errors"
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

// keepFixture is a peer that binds doc at app/docs/a, and a remote caller C
// whose presented capability (granted by the peer) carries grants.
type keepFixture struct {
	local, caller crypto.Keypair
	localID       entity.Entity
	callerID      entity.Entity
	doc           entity.Entity
	cs            store.ContentStore
	li            store.LocationIndex
}

func newKeepFixture(t *testing.T) *keepFixture {
	t.Helper()
	local, _ := crypto.Generate()
	caller, _ := crypto.Generate()
	localID, _ := local.IdentityEntity()
	callerID, _ := caller.IdentityEntity()
	doc, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	for _, e := range []entity.Entity{localID, doc} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := li.Set("app/docs/a", doc.ContentHash); err != nil {
		t.Fatal(err)
	}
	return &keepFixture{local: local, caller: caller, localID: localID, callerID: callerID, doc: doc, cs: cs, li: li}
}

func keepGrant(handlers, ops, resources []string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: handlers},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: ops},
	}
}

// remote is a handler context for an EXECUTE authored by C, presenting a
// capability with grants, naming targets as its resource.
func (f *keepFixture) remote(t *testing.T, grants []types.GrantEntry, targets ...string) *handler.HandlerContext {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{
		Grants:  grants,
		Granter: types.SingleSigGranter(f.localID.ContentHash),
		Grantee: f.callerID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	var res *types.ResourceTarget
	if len(targets) > 0 {
		res = &types.ResourceTarget{Targets: targets}
	}
	return &handler.HandlerContext{
		Origin: handler.OriginPeer,
		Store:  f.cs, LocationIndex: f.li,
		LocalPeerID: f.local.PeerID(), LocalIdentityHash: f.localID.ContentHash,
		Author: f.caller.PeerID(), AuthorHash: f.callerID.ContentHash,
		CallerCapability: capEnt, HandlerPattern: SignatureHandlerPattern,
		Resource:     res,
		ServeBoundOf: serveBounds(map[string][]types.GrantEntry{"system/tree": {treeServeAll}}),
	}
}

// treeServeAll is a system/tree serve bound that narrows nothing.
var treeServeAll = keepGrant([]string{"system/tree"}, []string{"get", "put", "list"}, []string{"/*/*"})

// serveBounds is a HandlerContext.ServeBoundOf over a fixed table; a pattern
// not in it does not resolve.
func serveBounds(bounds map[string][]types.GrantEntry) func(string) ([]types.GrantEntry, error) {
	return func(pattern string) ([]types.GrantEntry, error) {
		b, ok := bounds[pattern]
		if !ok {
			return nil, errors.New("no handler at " + pattern)
		}
		return b, nil
	}
}

func signOver(t *testing.T, kp crypto.Keypair, over entity.Entity) (sig, id entity.Entity) {
	t.Helper()
	id, _ = kp.IdentityEntity()
	sig, err := types.SignatureData{Target: over.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(over.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return sig, id
}

type keepAnswer struct {
	status uint
	code   string
	out    types.SignatureKeepResultData
}

func sendKeep(t *testing.T, hctx *handler.HandlerContext, sig, id entity.Entity) keepAnswer {
	t.Helper()
	sd, _ := types.SignatureDataFromEntity(sig)
	pd, _ := types.PeerDataFromEntity(id)
	raw, err := ecf.Encode(types.SignatureKeepRequestData{Signature: sd, Identity: &pd})
	if err != nil {
		t.Fatal(err)
	}
	params, err := entity.NewEntity(types.TypeSignatureKeepRequest, raw)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewSignatureHandler().Handle(context.Background(), &handler.Request{
		Path: SignatureHandlerPattern, Operation: "keep", Params: params, Context: hctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := keepAnswer{status: resp.Status}
	if resp.Status == 200 {
		if err := ecf.Decode(resp.Result.Data, &a.out); err != nil {
			t.Fatal(err)
		}
		return a
	}
	var ed types.ErrorData
	if err := ecf.Decode(resp.Result.Data, &ed); err != nil {
		t.Fatal(err)
	}
	a.code = ed.Code
	return a
}

var (
	keepOnly  = keepGrant([]string{"system/signature"}, []string{"keep"}, []string{"/*/*"})
	getAppAll = keepGrant([]string{"system/tree"}, []string{"get"}, []string{"app/*"})
)

// TestRemoteKeepAnswersOnlyWhatTheCallerCouldRead pins DRAFT 1 §2.4 (X-2):
// a remote caller's keep names one concrete path P, signs as its author, may
// `get` P, and is answered held only when T is bound at P. Each arm is §5's
// X-2 requirement.
func TestRemoteKeepAnswersOnlyWhatTheCallerCouldRead(t *testing.T) {
	const p = "app/docs/a"

	t.Run("keep and no get on P: 403, nothing bound", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly}, p), sig, id)
		if got.status != 403 || got.code != "capability_denied" {
			t.Fatalf("keep with no get on P = %d/%q, want 403 capability_denied", got.status, got.code)
		}
		if f.li.Has(types.InvariantSignaturePath(string(f.caller.PeerID()), f.doc.ContentHash)) {
			t.Fatal("a refused keep bound the pointer")
		}
	})

	t.Run("keep and get, T bound at P: 200 stored at the author's pointer", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p), sig, id)
		want := "/" + string(f.caller.PeerID()) + "/system/signature/" + hex.EncodeToString(f.doc.ContentHash.Bytes())
		if got.status != 200 || !got.out.Stored || got.out.Path != want {
			t.Fatalf("keep = %d/%q %+v, want 200 stored:true at %s", got.status, got.code, got.out, want)
		}
		if h, ok := f.li.Get(want); !ok || h != sig.ContentHash {
			t.Fatal("the pointer does not hold the kept signature")
		}
	})

	t.Run("T not bound at P: 404, even though T is bound elsewhere", func(t *testing.T) {
		f := newKeepFixture(t)
		other, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x01})
		_, _ = f.cs.Put(other)
		_ = f.li.Set("app/docs/b", other.ContentHash)
		sig, id := signOver(t, f.caller, f.doc)
		for _, at := range []string{"app/docs/b", "app/docs/none"} {
			got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, at), sig, id)
			if got.status != 404 || got.code != "target_not_held" {
				t.Fatalf("keep at %s = %d/%q, want 404 target_not_held", at, got.status, got.code)
			}
		}
	})

	t.Run("T held only as a retention is not held for a remote caller", func(t *testing.T) {
		f := newKeepFixture(t)
		retained, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x02})
		_, _ = f.cs.Put(retained)
		if err := store.Retain(f.cs, retained.ContentHash, "test-effect"); err != nil {
			t.Fatal(err)
		}
		sig, id := signOver(t, f.caller, retained)
		got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p), sig, id)
		if got.status != 404 || got.code != "target_not_held" {
			t.Fatalf("keep of a retained-only target = %d/%q, want 404 target_not_held", got.status, got.code)
		}
	})

	t.Run("signer is not the author: 400 invalid_params", func(t *testing.T) {
		f := newKeepFixture(t)
		fresh, _ := crypto.Generate()
		sig, id := signOver(t, fresh, f.doc)
		got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p), sig, id)
		if got.status != 400 || got.code != "invalid_params" {
			t.Fatalf("keep of a fresh signer's signature = %d/%q, want 400 invalid_params", got.status, got.code)
		}
		if f.li.Has(types.InvariantSignaturePath(string(fresh.PeerID()), f.doc.ContentHash)) {
			t.Fatal("a refused keep bound the pointer")
		}
	})

	t.Run("P under system/signature/: 400 invalid_params", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		all := keepGrant([]string{"system/tree"}, []string{"get"}, []string{"/*/*"})
		first := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, all}, p), sig, id)
		if first.status != 200 {
			t.Fatalf("setup keep = %d/%q", first.status, first.code)
		}
		ptr := first.out.Path
		sigEnt, _ := f.cs.Get(sig.ContentHash)
		over, _ := signOver(t, f.caller, sigEnt)
		for _, at := range []string{ptr, "system/signature/" + hex.EncodeToString(f.doc.ContentHash.Bytes())} {
			got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, all}, at), over, id)
			if got.status != 400 || got.code != "invalid_params" {
				t.Fatalf("keep at %s = %d/%q, want 400 invalid_params", at, got.status, got.code)
			}
		}
	})

	t.Run("resource cardinality: §3.3 codes", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		for _, c := range []struct {
			targets []string
			code    string
		}{
			{nil, "path_required"},
			{[]string{"app/docs/a", "app/docs/b"}, "ambiguous_resource"},
			{[]string{"app/docs/*"}, "malformed_resource"},
		} {
			got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, c.targets...), sig, id)
			if got.status != 400 || got.code != c.code {
				t.Errorf("targets %v = %d/%q, want 400 %s", c.targets, got.status, got.code, c.code)
			}
		}
	})

	// DRAFT 2 §2.4: the reach check IS get P's check_caller_path, so
	// system/tree's serve bound narrows it exactly as it narrows get.
	t.Run("system/tree's serve bound excludes P: 403, though the capability covers it", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		hctx := f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p)
		hctx.ServeBoundOf = serveBounds(map[string][]types.GrantEntry{
			"system/tree": {keepGrant([]string{"system/tree"}, []string{"get"}, []string{"public/*"})},
		})
		got := sendKeep(t, hctx, sig, id)
		if got.status != 403 || got.code != "capability_denied" {
			t.Fatalf("keep past system/tree's serve bound = %d/%q, want 403 capability_denied", got.status, got.code)
		}
		if f.li.Has(types.InvariantSignaturePath(string(f.caller.PeerID()), f.doc.ContentHash)) {
			t.Fatal("a refused keep bound the pointer")
		}
	})

	t.Run("system/tree's serve bound is empty: 403", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		hctx := f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p)
		hctx.ServeBoundOf = serveBounds(map[string][]types.GrantEntry{"system/tree": {}})
		if got := sendKeep(t, hctx, sig, id); got.status != 403 || got.code != "capability_denied" {
			t.Fatalf("keep under an empty system/tree serve bound = %d/%q, want 403", got.status, got.code)
		}
	})

	// A control fails closed on its own configuration: no way to read
	// system/tree's bound, or a system/tree that does not resolve, refuses —
	// never reads as "no ceiling".
	t.Run("system/tree's serve bound unknown: 403", func(t *testing.T) {
		for name, of := range map[string]func(string) ([]types.GrantEntry, error){
			"no resolver":            nil,
			"system/tree unresolved": serveBounds(nil),
		} {
			f := newKeepFixture(t)
			sig, id := signOver(t, f.caller, f.doc)
			hctx := f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p)
			hctx.ServeBoundOf = of
			if got := sendKeep(t, hctx, sig, id); got.status != 403 || got.code != "capability_denied" {
				t.Errorf("%s: keep = %d/%q, want 403 capability_denied", name, got.status, got.code)
			}
		}
	})

	t.Run("order: a bad signature is 400 before the get check is 403", func(t *testing.T) {
		f := newKeepFixture(t)
		sig, id := signOver(t, f.caller, f.doc)
		sd, _ := types.SignatureDataFromEntity(sig)
		sd.Signature = append([]byte(nil), sd.Signature...)
		sd.Signature[0] ^= 1
		bad, _ := sd.ToEntity()
		got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly}, p), bad, id)
		if got.status != 400 || got.code != "signature_unverified" {
			t.Fatalf("tampered keep without get = %d/%q, want 400 signature_unverified", got.status, got.code)
		}
	})

	t.Run("fifty self-chained keeps: each refused after the first", func(t *testing.T) {
		f := newKeepFixture(t)
		all := keepGrant([]string{"system/tree"}, []string{"get"}, []string{"/*/*"})
		before := f.li.LenPrefix("")
		target, at := f.doc, p
		stored := 0
		for i := 0; i < 50; i++ {
			sig, id := signOver(t, f.caller, target)
			got := sendKeep(t, f.remote(t, []types.GrantEntry{keepOnly, all}, at), sig, id)
			if got.status == 200 && got.out.Stored {
				stored++
				at = got.out.Path
			} else if got.status != 400 || got.code != "invalid_params" {
				t.Fatalf("keep %d = %d/%q, want 400 invalid_params", i, got.status, got.code)
			}
			target = sig
		}
		if stored != 1 || f.li.LenPrefix("") != before+1 {
			t.Fatalf("stored %d, bindings %d→%d; want 1 and +1", stored, before, f.li.LenPrefix(""))
		}
	})
}

// TestOwnKeepRoadIsUnchanged pins DRAFT 1 §2.3's first road: the peer's own
// keep (no author, or the peer's own) takes any signer, the signer's pointer,
// and held in its full meaning — retained as a declared effect included — and
// needs no resource.
func TestOwnKeepRoadIsUnchanged(t *testing.T) {
	f := newKeepFixture(t)
	retained, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x03})
	_, _ = f.cs.Put(retained)
	if err := store.Retain(f.cs, retained.ContentHash, "test-effect"); err != nil {
		t.Fatal(err)
	}
	fresh, _ := crypto.Generate()
	for name, author := range map[string]bool{"no author": false, "the peer itself": true} {
		hctx := &handler.HandlerContext{Origin: handler.OriginPeer, Store: f.cs, LocationIndex: f.li, LocalPeerID: f.local.PeerID(), LocalIdentityHash: f.localID.ContentHash, HandlerPattern: SignatureHandlerPattern}
		if author {
			hctx.Author, hctx.AuthorHash = f.local.PeerID(), f.localID.ContentHash
		}
		for _, over := range []entity.Entity{f.doc, retained} {
			sig, id := signOver(t, fresh, over)
			got := sendKeep(t, hctx, sig, id)
			if got.status != 200 || got.out.Path != types.InvariantSignaturePath(string(fresh.PeerID()), over.ContentHash) {
				t.Errorf("%s: own keep of a fresh signer over %s = %d/%q %+v, want 200 at the signer's pointer", name, over.ContentHash, got.status, got.code, got.out)
			}
		}
	}
}

// TestDispatcherServeBoundOf pins the resolver behind the remote keep's
// reach check: a resolved handler's bound is what dispatch would give it
// (capability.ServeBound over its seeded grant), never nil; a handler that
// does not resolve is an error, never "no ceiling".
func TestDispatcherServeBoundOf(t *testing.T) {
	kp, _ := crypto.Generate()
	reg := handler.NewRegistry()
	reg.Register(SignatureHandlerPattern, NewSignatureHandler())
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, kp, nil)

	got, err := d.serveBoundOf(SignatureHandlerPattern)
	if err != nil || got == nil {
		t.Fatalf("serveBoundOf(%s) = %v, %v; want a non-nil bound", SignatureHandlerPattern, got, err)
	}
	// system/signature declares no scope (rev 14: no default self-grant),
	// so dispatch gives it no grant and the empty bound.
	if _, gErr := d.loadValidatedGrant(SignatureHandlerPattern); gErr == nil {
		t.Fatal("fixture: system/signature was seeded a grant; this arm wants the declared absence")
	}
	if len(got) != 0 {
		t.Fatalf("a no-scope handler's bound = %v, want empty (admits nothing)", got)
	}

	// A handler WITH a grant: its bound is that grant.
	grantees := types.CapabilityTokenData{Grants: []types.GrantEntry{treeServeAll}, Granter: types.SingleSigGranter(hashOfIdentity(t, kp))}
	gEnt, err := grantees.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cs.Put(gEnt)
	if err := li.Set("system/capability/grants/"+SignatureHandlerPattern, gEnt.ContentHash); err != nil {
		t.Fatal(err)
	}
	if got, err := d.serveBoundOf(SignatureHandlerPattern); err != nil || len(got) != 1 {
		t.Fatalf("serveBoundOf with a grant = %v, %v; want the grant's one entry", got, err)
	}

	if b, err := d.serveBoundOf("system/no-such-handler"); err == nil {
		t.Fatalf("an unresolved handler's bound = %v, nil error; want an error", b)
	}
}

func hashOfIdentity(t *testing.T, kp crypto.Keypair) hash.Hash {
	t.Helper()
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	return id.ContentHash
}
