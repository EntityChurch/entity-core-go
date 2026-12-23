package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// TestArrivalUnbindsTheBindingItJudged — the fail-closed unbind (§6.8,
// §9.4) removes the statement it refused, at the path it was bound, and only
// while that path still binds it. The hook sees every namespace; before this,
// a statement refused at /{X}/system/identity/public/cert/{h} unbound THIS
// peer's binding at the same relative path and left the refused one bound
// (go -10-h). Both write roads: one binding, and a multi-binding write's
// fixed point. Control: the same refused statement bound in the local
// namespace is unbound there.
func TestArrivalUnbindsTheBindingItJudged(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		name := map[bool]string{false: "one binding", true: "multi-binding write"}[scoped]
		t.Run(name, func(t *testing.T) {
			var seed [32]byte
			seed[0] = 0xa1
			member := crypto.FromSeed(seed)
			memberID, _ := member.IdentityEntity()
			seed[0] = 0xa2
			ctrlID, _ := crypto.FromSeed(seed).IdentityEntity()
			local, _ := crypto.Generate()
			foreign, _ := crypto.Generate()

			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil), string(local.PeerID()))
			att := attestation.NewHandler()
			att.SetupStore(cs, li, "")
			q := quorum.NewHandler()
			q.SetupStore(cs, li, "")
			q.SetupAttestation(att)
			h := NewHandler()
			h.SetupStore(cs, li, local.PeerID())
			if err := h.SetupSubstrate(att, q); err != nil {
				t.Fatal(err)
			}
			localID, _ := local.IdentityEntity()
			cs.Put(localID)
			h.SetupAuthority(local, localID)
			installOwnGrant(t, h)

			// A cert no quorum member signed: refused wherever it is judged.
			cs.Put(memberID)
			cs.Put(ctrlID)
			qEnt, _ := types.QuorumData{Signers: []hash.Hash{memberID.ContentHash}, Threshold: 1}.ToEntity()
			cs.Put(qEnt)
			cert := makeIdentityCert(qEnt.ContentHash, ctrlID.ContentHash, types.FunctionController, types.ModePublic)
			certEnt, _ := cert.ToEntity()
			cs.Put(certEnt)
			att.Index().Add(certEnt.ContentHash, cert)
			bare := PublicCertPath(certEnt.ContentHash)
			localPath := "/" + string(local.PeerID()) + "/" + bare
			foreignPath := "/" + string(foreign.PeerID()) + "/" + bare

			// This peer's binding at the same relative path, bound before
			// the hook is wired, so it is not judged here.
			if err := li.Set(bare, certEnt.ContentHash); err != nil {
				t.Fatal(err)
			}
			notifying := li.Inner().(*store.NotifyingLocationIndex)
			notifying.AddNamedSyncHook("identity/process-attestation", h.OnTreeChange)

			write := func(p string) {
				t.Helper()
				if !scoped {
					if err := li.Set(p, certEnt.ContentHash); err != nil {
						t.Fatal(err)
					}
					return
				}
				scope := &store.WriteScope{}
				if _, err := li.SetWithContext(p, certEnt.ContentHash, &store.MutationContext{Operation: "merge", Scope: scope}); err != nil {
					t.Fatal(err)
				}
				scope.Finish()
			}

			write(foreignPath)
			if got, ok := li.Get(localPath); !ok || got != certEnt.ContentHash {
				t.Errorf("a statement refused at %s unbound this peer's binding at %s", foreignPath, localPath)
			}
			if _, ok := li.Get(foreignPath); ok {
				t.Errorf("the statement refused at %s is still bound there", foreignPath)
			}

			// Control: refused in the local namespace, it is unbound there.
			li.Remove(bare)
			write(localPath)
			if _, ok := li.Get(localPath); ok {
				t.Error("control: the statement refused at the local path is still bound")
			}
		})
	}
}
