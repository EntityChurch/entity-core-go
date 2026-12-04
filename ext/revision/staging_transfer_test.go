package revision

// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// §14.1's staging row at its two transfer sites, `pull` and `fetch`'s client
// half (arch -22-a G-21b-2, G-21b-5): what a transfer receives is staged and
// supplied to that operation; only the bound set is persisted, as one step,
// before the first binding (the remote-tracking reference). §15.1: an
// incomplete transfer is a refused operation and persists nothing it
// received. §15.2: the bound set includes what a hook binds as the
// operation's effect, so a signature the remote sent over a statement the
// transfer binds is found carried.

import (
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// remoteNamed is every entity the remote's version v names: the entry, its
// trie nodes and leaves.
func remoteNamed(t *testing.T, p *revPair, v hash.Hash) []hash.Hash {
	t.Helper()
	ver, ok := loadVersion(p.remote, v)
	if !ok {
		t.Fatal("remote version not held")
	}
	reach := map[hash.Hash]bool{}
	tree.CollectReachableHashes(p.remote.Store, ver.Root, reach)
	out := []hash.Hash{v}
	for h := range reach {
		out = append(out, h)
	}
	return out
}

func (p *revPair) transferOp(t *testing.T, op string) *handler.Response {
	t.Helper()
	if op == "pull" {
		return p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	}
	return p.fetch(t)
}

// TestTransfer_AnIncompleteTransferPersistsNothingItReceived — §15.1. The
// remote answers the first fetch-entities round with all but one leaf, and
// the next round with nothing: the transfer ends 502 with progress made. No
// version entry, no trie node and no leaf the remote sent is held afterwards,
// and no reference is written. Before staging, every page and round was
// Store.Put as it arrived ("harmless", a sentence §15.1 withdraws).
func TestTransfer_AnIncompleteTransferPersistsNothingItReceived(t *testing.T) {
	for _, op := range []string{"pull", "fetch"} {
		t.Run(op, func(t *testing.T) {
			p := newRevPair(t)
			for i := 0; i < 6; i++ {
				storeEntity(t, p.remote, fmt.Sprintf("data/d%d/leaf", i), "test/document", map[string]int{"n": i})
			}
			head := p.commitRemote(t)
			named := remoteNamed(t, p, head)
			rounds := 0
			p.wrap = func(o string, _ entity.Entity, resp *handler.Response) *handler.Response {
				if o != "fetch-entities" || resp.Status != 200 {
					return resp
				}
				rounds++
				root, inc := unwrapEnvelope(t, resp)
				kept := map[hash.Hash]entity.Entity{}
				if rounds == 1 {
					dropped := false
					for h, e := range inc {
						if !dropped && e.Type != types.TypeTreeSnapshotNode {
							dropped = true
							continue
						}
						kept[h] = e
					}
				}
				env, _ := entity.Envelope{Root: root, Included: kept}.ToEntity()
				return &handler.Response{Status: 200, Result: env}
			}
			resp := p.transferOp(t, op)
			if resp.Status < 400 {
				t.Fatalf("%s whose trie never completes: %d, want a refusal", op, resp.Status)
			}
			if rounds < 2 {
				t.Fatalf("the remote answered %d fetch-entities round(s); the test needs progress then none", rounds)
			}
			if got := heldOf(p.local.Store, named); got != 0 {
				t.Errorf("an incomplete %s persisted %d of the %d entities the remote's version names", op, got, len(named))
			}
			if _, ok := p.remoteRef(t); ok {
				t.Error("a reference was written")
			}
		})
	}
}

// TestTransfer_ACompleteTransferPersistsOnlyWhatItBinds — §14.1: "a supplied
// entity staged but not bound is discarded when the operation ends." The
// remote adds padding no version names to every fetch-entities answer; after
// a complete transfer the version's whole trie is held and the padding is
// not.
func TestTransfer_ACompleteTransferPersistsOnlyWhatItBinds(t *testing.T) {
	for _, op := range []string{"pull", "fetch"} {
		t.Run(op, func(t *testing.T) {
			p := newRevPair(t)
			storeEntity(t, p.remote, "data/a/leaf", "test/document", map[string]string{"k": "a"})
			storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "b"})
			head := p.commitRemote(t)
			named := remoteNamed(t, p, head)
			var junk []hash.Hash
			p.wrap = func(o string, _ entity.Entity, resp *handler.Response) *handler.Response {
				if (o != "fetch-entities" && o != "fetch") || resp.Status != 200 {
					return resp
				}
				root, inc := unwrapEnvelope(t, resp)
				e, _ := entity.NewEntity("test/padding", cbor.RawMessage(fmt.Appendf(nil, "\x6c%012d", len(junk))))
				junk = append(junk, e.ContentHash)
				inc[e.ContentHash] = e
				env, _ := entity.Envelope{Root: root, Included: inc}.ToEntity()
				return &handler.Response{Status: 200, Result: env}
			}
			if resp := p.transferOp(t, op); resp.Status != 200 {
				t.Fatalf("%s: %d %s", op, resp.Status, errCode(t, resp))
			}
			if got := heldOf(p.local.Store, named); got != len(named) {
				t.Errorf("a complete %s holds %d of the %d entities its reference reaches", op, got, len(named))
			}
			if got := heldOf(p.local.Store, junk); got != 0 {
				t.Errorf("a complete %s persisted %d of %d received entities it binds nowhere", op, got, len(junk))
			}
		})
	}
}

// TestPull_ASignatureTheRemoteSentIsCarriedToTheMerge — §15.1's last
// paragraph, §15.2: a signature the remote sent over a statement the pull
// binds is carried, as one in `included` is, so the hook that keeps a
// statement's signature before binding it (store.NamedPreBindHook, the
// identity sync hook's shape) finds it through MutationContext.KeepCarried,
// and keeps it. A signature no binding relies on is discarded.
func TestPull_ASignatureTheRemoteSentIsCarriedToTheMerge(t *testing.T) {
	p := newRevPair(t)
	pid := string(p.local.LocalPeerID)
	notifying := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 1024), make(chan struct{}))
	p.local.LocationIndex = store.NewNamespacedIndex(notifying, pid)

	stmt := storeEntity(t, p.remote, "data/statement", "test/statement", map[string]string{"says": "x"})
	other := storeEntity(t, p.remote, "data/other", "test/statement", map[string]string{"says": "y"})
	head := p.commitRemote(t)

	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(target hash.Hash) entity.Entity {
		e, err := types.SignatureData{Target: target, Signer: signer.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	sig, unrelied := sign(stmt), sign(other)

	var found, kept bool
	notifying.AddPreBindHook("test-keeper", func(evt store.TreeChangeEvent) func() {
		if evt.Hash != stmt || evt.Context == nil {
			return nil
		}
		found = evt.Context.KeepCarried != nil
		if !found {
			return nil
		}
		// Retain, keep, bind, release — identity's KeepBeforeBind.
		release, err := handler.RetainAhead(store.DurableContent(p.local.Store), stmt)
		if err != nil {
			t.Errorf("retain the statement ahead of its binding: %v", err)
			return release
		}
		var kerr error
		if kept, kerr = evt.Context.KeepCarried(stmt, signer.ContentHash); kerr != nil {
			t.Errorf("keep: %v", kerr)
		}
		return release
	})
	p.wrap = func(o string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if o != "fetch-entities" || resp.Status != 200 {
			return resp
		}
		root, inc := unwrapEnvelope(t, resp)
		inc[sig.ContentHash], inc[unrelied.ContentHash], inc[signer.ContentHash] = sig, unrelied, signer
		env, _ := entity.Envelope{Root: root, Included: inc}.ToEntity()
		return &handler.Response{Status: 200, Result: env}
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull: %d %s", resp.Status, errCode(t, resp))
	}
	if got, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); got != head {
		t.Fatal("the pull did not reach the remote head")
	}
	if !found {
		t.Fatal("binding the statement carried no signature: what the transfer received was not supplied to the merge")
	}
	if !kept {
		t.Fatal("the signature the remote sent over the statement was not found carried")
	}
	durable := store.DurableContent(p.local.Store)
	if !durable.Has(sig.ContentHash) {
		t.Error("the kept signature is not held: staging dropped what a hook bound as the operation's effect")
	}
	if durable.Has(unrelied.ContentHash) {
		t.Error("a carried signature no hook kept was persisted")
	}
}
