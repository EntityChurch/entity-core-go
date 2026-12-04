package handler

import (
	"errors"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// failingWrites is a tree whose writes at failPath fail while armed: the
// replacing write that does not commit. Every other write commits.
type failingWrites struct {
	*store.NamespacedIndex
	armed    bool
	failPath string
}

var errWriteFailed = errors.New("write failed")

func (f *failingWrites) Set(path string, h hash.Hash) error {
	if f.armed && path == f.failPath {
		return errWriteFailed
	}
	return f.NamespacedIndex.Set(path, h)
}

func (f *failingWrites) SetWithContext(path string, h hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	if f.armed && path == f.failPath {
		return nil, errWriteFailed
	}
	return f.NamespacedIndex.SetWithContext(path, h, ctx)
}

// TestARetentionEndsWhenItsAuthorityIsNoLongerBound pins companion DRAFT 9
// item 6 and §4 "a retention ends at its event", at the mechanism every
// stored-authority keeper uses (COMPUTE, SUBSCRIPTION, CONTINUATION): a
// retention ends when its authority is no longer bound — by a replacement, by
// a plain removal of the binding, by any write that binds something else —
// and the release follows the write. A replacing write that fails leaves the
// bound authority holding what it held; a link the new chain also holds
// stays held; a rebind of the same authority (a status change) keeps it.
// Each arm checks keep's own answer, 404 target_not_held, as the oracle row
// does. Run over the memory store and SQLite.
func TestARetentionEndsWhenItsAuthorityIsNoLongerBound(t *testing.T) {
	local, _ := crypto.Generate()
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	c, _ := crypto.Generate()
	aID, _ := a.IdentityEntity()
	bID, _ := b.IdentityEntity()
	cID, _ := c.IdentityEntity()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"app/x"}}}}
	root, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(aID.ContentHash), Grantee: bID.ContentHash, Grants: grants}.ToEntity()
	parent := root.ContentHash
	leaf := func(n uint64) entity.Entity {
		e, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(bID.ContentHash), Grantee: cID.ContentHash, Grants: grants, Parent: &parent, CreatedAt: n}.ToEntity()
		return e
	}
	L, M := leaf(1), leaf(2)
	sigOver := func(kp crypto.Keypair, id, over entity.Entity) CarriedSignature {
		sig, _ := types.SignatureData{Target: over.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(over.ContentHash.Bytes())}.ToEntity()
		return CarriedSignature{Signature: sig, Signer: id}
	}
	rootSig, lSig, mSig := sigOver(a, aID, root), sigOver(b, bID, L), sigOver(b, bID, M)
	const path = "app/continuations/one"

	type peerState struct {
		cs   store.ContentStore
		tree *failingWrites
		hctx *HandlerContext
	}
	stores := map[string]func(t *testing.T) (store.ContentStore, store.LocationIndex){
		"memory": func(t *testing.T) (store.ContentStore, store.LocationIndex) {
			return store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		},
		"sqlite": func(t *testing.T) (store.ContentStore, store.LocationIndex) {
			s, err := store.NewSqliteStore(filepath.Join(t.TempDir(), "r.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s.ContentStore(), s.LocationIndex()
		},
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			fresh := func(t *testing.T) peerState {
				cs, raw := open(t)
				notifying := store.NewNotifyingLocationIndex(raw, make(chan store.TreeChangeEvent, 256), nil)
				notifying.SetEmitSuppressed(true)
				notifying.AddCommitObserver(RetentionEndObserver(cs))
				tree := &failingWrites{NamespacedIndex: store.NewNamespacedIndex(notifying, string(local.PeerID())), failPath: path}
				hctx := &HandlerContext{Store: cs, LocationIndex: tree, LocalPeerID: local.PeerID(),
					Included: map[hash.Hash]entity.Entity{root.ContentHash: root, aID.ContentHash: aID, bID.ContentHash: bID},
					CarriedSignatures: map[hash.Hash][]CarriedSignature{
						root.ContentHash: {rootSig}, L.ContentHash: {lSig}, M.ContentHash: {mSig}}}
				return peerState{cs, tree, hctx}
			}
			// install is a stored-authority keeper's whole sequence: begin the
			// generation, keep the chain under it, bind, and settle.
			install := func(t *testing.T, p peerState, cap entity.Entity, remaining uint64) error {
				data := types.ContinuationData{Target: "/x/app/y", Operation: "z", DispatchCapability: cap.ContentHash, RemainingExecutions: &remaining}
				ent, err := data.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				authority, ok := BoundAuthority(ent)
				if !ok {
					t.Fatal("a continuation names its dispatch_capability")
				}
				r, err := p.hctx.BeginBoundRetention(path, authority)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Abandon()
				if err := p.hctx.KeepChain([]entity.Entity{root, cap}, r.Effect()); err != nil {
					t.Fatal(err)
				}
				if _, err := p.cs.Put(ent); err != nil {
					t.Fatal(err)
				}
				if _, err := p.hctx.TreeSet(path, ent.ContentHash, "install"); err != nil {
					return err
				}
				return r.Bound()
			}
			// held asks keep, as the oracle does: 200, or 404 target_not_held.
			held := func(t *testing.T, p peerState, s CarriedSignature) bool {
				_, err := p.hctx.KeepSignature(s.Signature, s.Signer)
				if err != nil && !errors.Is(err, ErrTargetNotHeld) {
					t.Fatalf("keep: %v", err)
				}
				return err == nil
			}

			// E-14 (arch ROUTING-2026-11-07-b Q3, CONTINUATION v1.30): one hold,
			// continuous across the bind — held before the bind commits, still
			// held after Bound() with no second keep — and an exit without the
			// bind, at a path that held nothing, releases it.
			t.Run("the hold is continuous across the bind", func(t *testing.T) {
				p := fresh(t)
				ent, _ := types.ContinuationData{Target: "/x/app/y", Operation: "z", DispatchCapability: L.ContentHash}.ToEntity()
				authority, _ := BoundAuthority(ent)
				r, err := p.hctx.BeginBoundRetention(path, authority)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Abandon()
				if err := p.hctx.KeepChain([]entity.Entity{root, L}, r.Effect()); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) {
					t.Fatal("before the bind: the operation's retention does not hold L")
				}
				_, _ = p.cs.Put(ent)
				if _, err := p.hctx.TreeSet(path, ent.ContentHash, "install"); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) {
					t.Fatal("between the bind and Bound(): L is not held — a gap")
				}
				if err := r.Bound(); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) || !held(t, p, rootSig) {
					t.Fatal("after Bound(): the bound authority does not hold its chain")
				}
			})
			t.Run("an exit without the bind releases the hold", func(t *testing.T) {
				p := fresh(t)
				ent, _ := types.ContinuationData{Target: "/x/app/y", Operation: "z", DispatchCapability: L.ContentHash}.ToEntity()
				authority, _ := BoundAuthority(ent)
				r, err := p.hctx.BeginBoundRetention(path, authority)
				if err != nil {
					t.Fatal(err)
				}
				if err := p.hctx.KeepChain([]entity.Entity{root, L}, r.Effect()); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) {
					t.Fatal("control: the retention did not hold L before the exit")
				}
				r.Abandon()
				if held(t, p, lSig) || held(t, p, rootSig) {
					t.Fatal("the operation exited without binding: its chain is still held (a leak)")
				}
			})
			t.Run("a replacement releases the link it drops, and keeps a link both chains hold", func(t *testing.T) {
				p := fresh(t)
				if err := install(t, p, L, 3); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) {
					t.Fatal("installed: L is not held")
				}
				if err := install(t, p, M, 3); err != nil {
					t.Fatal(err)
				}
				if held(t, p, lSig) {
					t.Fatal("replaced by a chain without L: L is still held (the replaced authority was never released)")
				}
				if !held(t, p, mSig) || !held(t, p, rootSig) {
					t.Fatal("the replacing chain, and the root both chains hold, must stay held")
				}
			})
			t.Run("a re-install whose chain holds the link keeps it", func(t *testing.T) {
				p := fresh(t)
				if err := install(t, p, L, 3); err != nil {
					t.Fatal(err)
				}
				// The same authority rebound with a new state (a decremented
				// remaining_executions): the same generation, still held.
				if err := install(t, p, L, 2); err != nil {
					t.Fatal(err)
				}
				if !held(t, p, lSig) || !held(t, p, rootSig) {
					t.Fatal("the same authority rebound: its chain must stay held")
				}
			})
			t.Run("a failed replacing write leaves the bound authority holding what it held", func(t *testing.T) {
				p := fresh(t)
				if err := install(t, p, L, 3); err != nil {
					t.Fatal(err)
				}
				p.tree.armed = true
				if err := install(t, p, M, 3); !errors.Is(err, errWriteFailed) {
					t.Fatalf("the replacing write = %v, want it to fail", err)
				}
				p.tree.armed = false
				if !held(t, p, lSig) || !held(t, p, rootSig) {
					t.Fatal("the replacing write failed: the bound authority's chain was released before it")
				}
				if held(t, p, mSig) {
					t.Fatal("the replacing write failed: its own chain is still retained")
				}
			})
			t.Run("a plain removal of the binding releases", func(t *testing.T) {
				p := fresh(t)
				if err := install(t, p, L, 3); err != nil {
					t.Fatal(err)
				}
				if _, ok, _ := p.tree.Remove(path); !ok {
					t.Fatal("not bound")
				}
				if held(t, p, lSig) || held(t, p, rootSig) {
					t.Fatal("the binding was removed by a plain tree write: the chain is still held")
				}
			})
			t.Run("a plain write that binds something else releases", func(t *testing.T) {
				p := fresh(t)
				if err := install(t, p, L, 3); err != nil {
					t.Fatal(err)
				}
				doc, _ := entity.NewEntity("app/doc", []byte{0xa0})
				_, _ = p.cs.Put(doc)
				if err := p.tree.Set(path, doc.ContentHash); err != nil {
					t.Fatal(err)
				}
				if held(t, p, lSig) {
					t.Fatal("the authority's binding was replaced by a plain write: L is still held")
				}
			})
		})
	}
}
