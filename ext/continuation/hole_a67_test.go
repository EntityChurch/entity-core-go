package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_ContinuationInstallCapabilityNamedByHash — EXTENSION-CONTINUATION
// install `dispatch_capability` (A-67 DRAFT 2 §4 row "CONTINUATION §1.1, §3.2
// step 4": 404 dispatch_capability_not_found and 403 embedded_cap_unauthorized
// merge; core §6.5 "a capability that is not carried and is named only by hash
// is not presented", restated by -L L5).
//
// The hole: resolveCap reads `included`, then falls back to the content store,
// so a writer names a capability it does not carry and the install proceeds:
//  1. a held capability whose chain the writer appears in is armed (200);
//  2. a held capability whose chain the writer is not in answers 403
//     embedded_cap_unauthorized, where a hash not held answers 404
//     dispatch_capability_not_found: the refusal says the peer holds it.
//
// What the fix must make true: the dispatch capability is admitted only when
// carried in this request; a held one that is not carried answers exactly as
// a hash not held (404 dispatch_capability_not_found) and nothing is bound.
func TestHoleA67_ContinuationInstallCapabilityNamedByHash(t *testing.T) {
	run := func(name string, prep func(env *installTestEnv) hash.Hash) (uint, string) {
		env := newInstallEnv(t)
		h := prep(env)
		cont := makeForward(t, "/peer/system/tree", "put", h)
		resp, err := env.h.handleInstall(context.Background(),
			makeInstallRequest(t, env.hctx, "/peer/system/continuation/"+name, cont))
		if err != nil {
			t.Fatal(err)
		}
		code := ""
		if resp.Status != 200 {
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			code = ed.Code
		}
		return resp.Status, code
	}
	held := func(granterIsWriter bool) func(env *installTestEnv) hash.Hash {
		return func(env *installTestEnv) hash.Hash {
			granter := env.other.ContentHash
			if granterIsWriter {
				granter = env.writer.ContentHash
			}
			c := env.makeCap(t, granter, env.handler.ContentHash, nil)
			delete(env.hctx.Included, c.ContentHash)
			env.hctx.Store.Put(c)
			return c.ContentHash
		}
	}

	nSt, nCode := run("absent", func(env *installTestEnv) hash.Hash {
		c := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, nil)
		delete(env.hctx.Included, c.ContentHash)
		return c.ContentHash
	})
	if nSt != 404 {
		t.Fatalf("rig: a capability not held must be 404, got %d %q", nSt, nCode)
	}
	if st, code := run("held-in-chain", held(true)); st != nSt || code != nCode {
		t.Errorf("held, not carried, writer in its chain: %d %q; not held: %d %q: they must be identical", st, code, nSt, nCode)
	}
	if st, code := run("held-not-in-chain", held(false)); st != nSt || code != nCode {
		t.Errorf("held, not carried, writer not in its chain: %d %q; not held: %d %q: they must be identical", st, code, nSt, nCode)
	}
}
