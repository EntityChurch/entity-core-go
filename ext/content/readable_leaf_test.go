package content

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// getAs runs system/content:get against ns as a caller holding capEnt (a
// zero entity means no principal: the peer's own in-process act). The
// serve bound is computed as the dispatcher computes it (core/protocol
// execute.go: capability.ServeBound over max_scope and the own grant).
func (e *testEnv) getAs(t *testing.T, capEnt entity.Entity, ns string, hs ...hash.Hash) (*handler.Response, types.ContentGetResponseData) {
	t.Helper()
	p, err := types.ContentGetRequestData{Hashes: hs}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := e.hctx()
	hctx.Resource = &types.ResourceTarget{Targets: []string{ns}}
	hctx.CallerCapability = capEnt
	m := e.handler.Manifest()
	hctx.ServeBound = capability.ServeBound(m.MaxScope, types.CapabilityTokenData{Grants: m.InternalScope}).Grants
	resp, err := e.handler.Handle(context.Background(), &handler.Request{Operation: "get", Params: p, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var data types.ContentGetResponseData
	if resp.Status == 200 {
		if err := ecf.Decode(resp.Result.Data, &data); err != nil {
			t.Fatal(err)
		}
	}
	return resp, data
}

func leafOf(ns string, h hash.Hash) string { return ns + "/" + hex.EncodeToString(h.Bytes()) }

// probeOnlyCap is CONTENT §6.4.3's probe-only row: system/content:get on
// {ns}/*, with the given leaves excluded.
func probeOnlyCap(t *testing.T, ns string, exclude ...string) entity.Entity {
	t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{ns + "/*"}, Exclude: exclude},
		}},
		CreatedAt: 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// TestContentGet_ALeafTheCallerIsExcludedFromIsAnsweredAsNotHeld — core -L
// "Readable": an entity is admitted when it is bound at a path the operation
// names AND a `get` of that path by the principal would pass
// check_caller_path (§6.3), in the system/content frame (core §6.3; CONTENT
// §6.4.3 probe-only row). go checked the binding only, so a capability
// exclude on {ns}/{hex(H)} was not honoured. Same reading as py SA-PY-133.
func TestContentGet_ALeafTheCallerIsExcludedFromIsAnsweredAsNotHeld(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content/public"

	secret, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 's'})
	env.cs.Put(secret)
	env.bindInNamespace(t, ns, secret.ContentHash)

	sibling, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'o'})
	env.cs.Put(sibling)
	env.bindInNamespace(t, ns, sibling.ContentHash)

	absent, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'a'})

	capEnt := probeOnlyCap(t, ns, leafOf(ns, secret.ContentHash))

	// The excluded leaf: in missing, nothing included.
	resp, d := env.getAs(t, capEnt, ns, secret.ContentHash)
	if resp.Status != 200 || len(d.Found) != 0 || len(d.Missing) != 1 || d.Missing[0] != secret.ContentHash {
		t.Fatalf("excluded leaf: status=%d found=%d missing=%d, want 200 / 0 / [H]", resp.Status, len(d.Found), len(d.Missing))
	}
	if len(resp.Included) != 0 {
		t.Fatalf("excluded leaf: included carries %d entities, want 0", len(resp.Included))
	}

	// Indistinguishable from a hash not held: same status, same result bytes
	// modulo the hash named.
	nResp, nd := env.getAs(t, capEnt, ns, absent.ContentHash)
	if nResp.Status != resp.Status || len(nd.Found) != len(d.Found) || len(nd.Missing) != len(d.Missing) || len(nResp.Included) != len(resp.Included) {
		t.Fatalf("an excluded leaf answers differently from a hash not held")
	}

	// A sibling leaf the grant does not exclude is still served.
	_, sd := env.getAs(t, capEnt, ns, sibling.ContentHash)
	if len(sd.Found) != 1 || sd.Found[0] != sibling.ContentHash {
		t.Fatalf("sibling leaf: found=%d missing=%d, want it found", len(sd.Found), len(sd.Missing))
	}

	// Mixed request: only the readable one is found.
	_, md := env.getAs(t, capEnt, ns, secret.ContentHash, sibling.ContentHash)
	if len(md.Found) != 1 || md.Found[0] != sibling.ContentHash || len(md.Missing) != 1 || md.Missing[0] != secret.ContentHash {
		t.Fatalf("mixed: found=%v missing=%v", md.Found, md.Missing)
	}

	// No principal (the peer's own act): everything bound is served.
	_, od := env.getAs(t, entity.Entity{}, ns, secret.ContentHash, sibling.ContentHash)
	if len(od.Found) != 2 {
		t.Fatalf("no principal: found=%d, want 2", len(od.Found))
	}
}

// TestContentGet_AnExcludedChunkDoesNotRideInlineWithItsBlob — the §4.3
// inline-include path admits each chunk the same way (core -L Readable): a
// chunk whose leaf the caller is excluded from is left out, exactly as a
// chunk not held, while the blob itself is still served.
func TestContentGet_AnExcludedChunkDoesNotRideInlineWithItsBlob(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content"
	blobHash := env.makeBlobWithSize(t, 1024)
	blobEnt, _ := env.cs.Get(blobHash)
	var blob types.ContentBlobData
	if err := ecf.Decode(blobEnt.Data, &blob); err != nil {
		t.Fatal(err)
	}
	chunk := blob.Chunks[0]

	resp, d := env.getAs(t, probeOnlyCap(t, ns, leafOf(ns, chunk)), ns, blobHash)
	if len(d.Found) != 1 || d.Found[0] != blobHash {
		t.Fatalf("blob: found=%d, want it found", len(d.Found))
	}
	if _, ok := resp.Included[chunk]; ok {
		t.Fatalf("an excluded chunk rode inline with its blob")
	}

	// Control: without the exclude the chunk rides inline.
	resp, _ = env.getAs(t, probeOnlyCap(t, ns), ns, blobHash)
	if _, ok := resp.Included[chunk]; !ok {
		t.Fatalf("control: the chunk must ride inline when readable")
	}
}

// everyHashSource is a substitute chain that finds every hash it is asked
// for, standing in for a source elsewhere that holds H.
type everyHashSource struct {
	ents  map[hash.Hash]entity.Entity
	asked []hash.Hash
}

func (s *everyHashSource) Resolve(_ context.Context, _ *handler.HandlerContext, h hash.Hash) MissResult {
	s.asked = append(s.asked, h)
	if e, ok := s.ents[h]; ok {
		return MissResult{Found: true, Entity: e}
	}
	return MissResult{}
}

// TestContentGet_AnExcludedLeafIsNotFetchedFromASubstituteSource — the
// exclude is not routed around: a leaf the caller is refused does not take
// the miss branch's substitute chain, which would return H from a source
// elsewhere. A hash this peer does not bind still does (the control).
func TestContentGet_AnExcludedLeafIsNotFetchedFromASubstituteSource(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content/public"

	secret, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 's'})
	env.cs.Put(secret)
	env.bindInNamespace(t, ns, secret.ContentHash)
	elsewhere, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'e'})

	src := &everyHashSource{ents: map[hash.Hash]entity.Entity{
		secret.ContentHash:    secret,
		elsewhere.ContentHash: elsewhere,
	}}
	env.handler.missResolver = src

	capEnt := probeOnlyCap(t, ns, leafOf(ns, secret.ContentHash))

	resp, d := env.getAs(t, capEnt, ns, secret.ContentHash)
	if resp.Status != 200 || len(d.Found) != 0 || len(d.Missing) != 1 || len(resp.Included) != 0 {
		t.Fatalf("excluded leaf with a substitute source: status=%d found=%d missing=%d included=%d, want 200 / 0 / 1 / 0",
			resp.Status, len(d.Found), len(d.Missing), len(resp.Included))
	}
	for _, h := range src.asked {
		if h == secret.ContentHash {
			t.Fatal("the substitute chain was asked for a leaf the caller is excluded from")
		}
	}

	// Control: the chain is live, and a hash not bound here is fetched.
	_, cd := env.getAs(t, capEnt, ns, elsewhere.ContentHash)
	if len(cd.Found) != 1 || cd.Found[0] != elsewhere.ContentHash {
		t.Fatalf("control: found=%d missing=%d, want the substitute's hash found", len(cd.Found), len(cd.Missing))
	}
}

// TestContentGet_TheCallersCheckRunsBeforeTheBindingLookup — A-67 §15.6
// (CONTENT get, check order; arch -22-a A-L21-1): the caller's
// check_caller_path on {ns}/{hex(H)} runs before the binding lookup, so an
// unauthorized caller gets the identical answer whether or not the leaf is
// bound. go looked the binding up first: an unbound leaf the caller is
// excluded from took the miss branch and the substitute chain served it,
// while a bound one did not — the difference disclosed the binding.
func TestContentGet_TheCallersCheckRunsBeforeTheBindingLookup(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content/public"

	bound, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'b'})
	env.cs.Put(bound)
	env.bindInNamespace(t, ns, bound.ContentHash)
	unbound, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'u'})

	src := &everyHashSource{ents: map[hash.Hash]entity.Entity{
		bound.ContentHash:   bound,
		unbound.ContentHash: unbound,
	}}
	env.handler.missResolver = src

	capEnt := probeOnlyCap(t, ns, leafOf(ns, bound.ContentHash), leafOf(ns, unbound.ContentHash))

	bResp, bd := env.getAs(t, capEnt, ns, bound.ContentHash)
	uResp, ud := env.getAs(t, capEnt, ns, unbound.ContentHash)
	if bResp.Status != uResp.Status || len(bd.Found) != len(ud.Found) || len(bd.Missing) != len(ud.Missing) ||
		len(bResp.Included) != len(uResp.Included) {
		t.Fatalf("bound vs unbound leaf the caller is refused: status %d/%d found %d/%d missing %d/%d included %d/%d, want identical",
			bResp.Status, uResp.Status, len(bd.Found), len(ud.Found), len(bd.Missing), len(ud.Missing),
			len(bResp.Included), len(uResp.Included))
	}
	if uResp.Status != 200 || len(ud.Found) != 0 || len(ud.Missing) != 1 || len(uResp.Included) != 0 {
		t.Fatalf("unbound refused leaf: status=%d found=%d missing=%d included=%d, want 200 / 0 / 1 / 0",
			uResp.Status, len(ud.Found), len(ud.Missing), len(uResp.Included))
	}
	if len(src.asked) != 0 {
		t.Fatalf("the substitute chain was asked for %d leaves the caller is refused, want 0", len(src.asked))
	}

	// Control: a caller whose grant covers the unbound leaf still reaches
	// the chain, and the bound one is served from the binding.
	open := probeOnlyCap(t, ns)
	_, od := env.getAs(t, open, ns, bound.ContentHash, unbound.ContentHash)
	if len(od.Found) != 2 {
		t.Fatalf("control: found=%d, want both (binding + substitute)", len(od.Found))
	}
}
