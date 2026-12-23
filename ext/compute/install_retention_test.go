package compute

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestInstallRetentionEndsAtItsEvent is the in-process evidence that a
// COMPUTE installation's retention of its grant's chain is released at each
// event that ends the installation's authority (companion DRAFT 9 item 6;
// post-0.8.3.31 A DRAFT 2 X-2, whose §5 row makes retention release
// in-process evidence by design: over the wire, `keep` answers 404 for a
// target the caller cannot read whether or not it is held).
//
// The installation grant L is a delegated link nothing else holds. Before any
// install L is not held (control). Each ending road is driven from a fresh
// install under L, which holds L:
//
//   - uninstall (EXTENSION-COMPUTE §3.4) → not held, with no commit observer
//     wired, so the handler's own release is what is measured;
//   - replacement: an install at the same root under a grant without L →
//     not held (BoundRetention.Bound, the install's own half), and a
//     re-install under L itself keeps L held (the same authority);
//   - plain removal of the subgraph binding (a tree write, not uninstall) →
//     not held, through the peer's commit observer (RetentionEndObserver).
//
// The pre-generation effect name (EffectAt "compute") a store written before
// DRAFT 9 holds is released by uninstall too.
func TestInstallRetentionEndsAtItsEvent(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	mid, _ := crypto.Generate()
	midID, _ := mid.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	peer := string(kp.PeerID())
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/compute"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put", "install", "uninstall"}},
	}, {
		// install's reads and result write are tree accesses (arch -07-h §2 item 1)
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	}}
	token := func(granter, grantee hash.Hash, parent *hash.Hash, nonce uint64) entity.Entity {
		e, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(granter),
			Grantee: grantee, Parent: parent, CreatedAt: now - 1000 - nonce, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := token(identity.ContentHash, midID.ContentHash, nil, 0)
	l := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 0)  // L
	l2 := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 1) // a chain without L

	exprPath := "/" + peer + "/app/expr"
	// Uninstall names the subgraph peer-relative, as install's result does
	// (subgraph_path); the binding, and so the retention, is absolute.
	subgraphRel := subgraphPrefix + deterministicID(exprPath)
	subgraph := store.QualifyPath(peer, subgraphRel)

	// observed: whether the peer's commit observer is wired, as the peer
	// wires it. Without it, only the compute handler's own release ends a
	// retention.
	rig := func(t *testing.T, observed bool) (held func() bool, call func(op string, presented entity.Entity), remove func(), cs *store.MemoryContentStore, li store.LocationIndex) {
		cs = store.NewMemoryContentStore()
		cs.Put(identity)
		cs.Put(midID)
		nli := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
		if observed {
			nli.AddCommitObserver(handler.RetentionEndObserver(cs))
		}
		li = store.NewNamespacedIndex(nli, peer)
		expr := mustE(types.ComputeLiteralData{Value: uint64(7)}.ToEntity())
		cs.Put(expr)
		li.Set(exprPath, expr.ContentHash)

		engine := NewEngine(cs, li, nil)
		engine.SetLocalPeerID(peer)
		h := NewHandler(engine)
		hctxFor := func(presented entity.Entity, target string) *handler.HandlerContext {
			return &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
				HandlerPattern: "system/compute",
				Resource:       &types.ResourceTarget{Targets: []string{target}},
				AuthorHash:     callerID.ContentHash, CallerCapability: presented,
				Included: map[hash.Hash]entity.Entity{root.ContentHash: root}}
		}
		held = func() bool { return noStoreErr(store.Held(cs, store.DurableIndex(li), l.ContentHash)) }
		call = func(op string, presented entity.Entity) {
			t.Helper()
			target, params := exprPath, entity.Entity{}
			if op == "install" {
				params = mustE(types.ComputeInstallRequestData{}.ToEntity())
			} else {
				target = subgraphRel
			}
			resp, err := h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: hctxFor(presented, target)})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 200 {
				e, _ := types.ErrorDataFromEntity(resp.Result)
				t.Fatalf("%s: %d %s %s, want 200", op, resp.Status, e.Code, e.Message)
			}
		}
		remove = func() {
			t.Helper()
			if _, ok, _, _ := hctxFor(entity.Entity{}, subgraph).TreeRemove(subgraph, "tree-put"); !ok {
				t.Fatalf("no subgraph bound at %s to remove", subgraph)
			}
		}
		return held, call, remove, cs, li
	}

	t.Run("uninstall", func(t *testing.T) {
		held, call, _, cs, _ := rig(t, false)
		if held() {
			t.Fatal("control: before any install, L is held")
		}
		call("install", l)
		if !held() {
			t.Fatal("control: after an install under L, L is not held")
		}
		// A store written before DRAFT 9 retained under the pre-generation name.
		if err := cs.Retain(l.ContentHash, store.EffectAt("compute", subgraph)); err != nil {
			t.Fatal(err)
		}
		call("uninstall", l)
		if held() {
			t.Fatal("after uninstall, L is still held")
		}
	})

	// ARM-REPLAY-1 at uninstall, through a rebuild (binding-admission §24.1,
	// §25.1, enumerated by enders): the subgraph record uninstall ended, its
	// old bytes bound back, is not registered by the next start's rebuild.
	// The running engine forgot it at uninstall, so the rebuild is the only
	// road on which the proof decides; no wire row reaches it. No commit
	// observer: uninstall's own release must end the proof. Control: an
	// installation left in place is registered. Mutation, executed
	// 2026-12-13: HandleUninstall without its ReleaseBound → red.
	t.Run("arm-replay-1 uninstall then a rebuild", func(t *testing.T) {
		for _, uninstall := range []bool{false, true} {
			_, call, _, cs, li := rig(t, false)
			call("install", l)
			old, ok := li.Get(subgraph)
			if !ok {
				t.Fatalf("rig: install bound no subgraph at %s", subgraph)
			}
			if uninstall {
				call("uninstall", l)
				if _, ok := li.Get(subgraph); ok {
					t.Fatal("rig: uninstall left the subgraph bound")
				}
				li.Set(subgraph, old) // the old bytes, bound back
			}
			restarted := NewEngine(cs, li, nil)
			restarted.SetLocalPeerID(peer)
			restarted.RebuildDependencyIndex()
			restarted.mu.Lock()
			registered := len(restarted.dependencyIndex[exprPath]) > 0
			restarted.mu.Unlock()
			switch {
			case !uninstall && !registered:
				t.Fatal("control: an installation left in place was not registered by the rebuild")
			case uninstall && registered:
				t.Fatal("a subgraph record uninstall ended, its old bytes bound back, was registered again by the rebuild: the proof outlived its record")
			}
		}
	})

	t.Run("replacement", func(t *testing.T) {
		held, call, _, _, _ := rig(t, false)
		call("install", l)
		call("install", l)
		if !held() {
			t.Fatal("a re-install under the same grant ended the retention of L")
		}
		call("install", l2)
		if held() {
			t.Fatal("an install at the same root under a grant without L replaced the installation, and L is still held")
		}
		call("install", l)
		if !held() {
			t.Fatal("control: an install under L replacing one without it, and L is not held")
		}
	})

	t.Run("removal", func(t *testing.T) {
		held, call, remove, _, _ := rig(t, true)
		call("install", l)
		if !held() {
			t.Fatal("control: after an install under L, L is not held")
		}
		remove()
		if held() {
			t.Fatal("after the subgraph's binding was removed by a plain tree write, L is still held")
		}
	})
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
