package protocol

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// arch ROUTING-2026-11-29-h (K-29b-2): §4.2's "in the same step" is both or
// neither. A mint whose record, signature, slot or revocation write fails
// leaves the granter as it was: no fresh record stays bound, the earlier
// token is not revoked, and the slot still names it. Until this, every
// failure after RecordIssuance returned with the record bound, and a slot or
// signature failure came after the earlier token was already revoked.

var errInjected = errors.New("injected store fault")

// faultIndex fails Set (and SetWithContext) on the first path containing
// `match` while armed, and passes everything else through.
type faultIndex struct {
	store.LocationIndex
	match string
	armed atomic.Bool
	hit   atomic.Int32
}

func (f *faultIndex) fault(path string) bool {
	if f.armed.Load() && strings.Contains(path, f.match) {
		f.hit.Add(1)
		return true
	}
	return false
}

func (f *faultIndex) Set(path string, h hash.Hash) error {
	if f.fault(path) {
		return errInjected
	}
	return f.LocationIndex.Set(path, h)
}

func (f *faultIndex) SetWithContext(path string, h hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	if f.fault(path) {
		return nil, errInjected
	}
	if cw, ok := f.LocationIndex.(store.ContextualWriter); ok {
		return cw.SetWithContext(path, h, ctx)
	}
	return nil, f.LocationIndex.Set(path, h)
}

func (f *faultIndex) RemoveWithContext(path string, ctx *store.MutationContext) (hash.Hash, bool, *store.CascadeResult, error) {
	if cw, ok := f.LocationIndex.(store.ContextualWriter); ok {
		return cw.RemoveWithContext(path, ctx)
	}
	h, ok, err := f.LocationIndex.Remove(path)
	return h, ok, nil, err
}

func newFaultRig(t *testing.T, match string) (*pRig, *faultIndex) {
	t.Helper()
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	ch, err := NewConnectHandler(localKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register("system/protocol/connect", ch)
	cs := store.NewMemoryContentStore()
	fi := &faultIndex{LocationIndex: store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID())), match: match}
	if err := SeedHandlersFromRegistry(cs, fi, reg); err != nil {
		t.Fatal(err)
	}
	return &pRig{t: t, remoteKP: remoteKP, cs: cs, li: fi, d: NewDispatcher(reg, cs, fi, localKP, nil)}, fi
}

// failedHandshake runs an authenticate that must not answer 200.
func (r *pRig) failedHandshake() {
	r.t.Helper()
	helloEnv, _, _ := CreateHelloExecute(r.remoteKP, nil)
	cstate := NewConnectionState()
	if _, err := r.d.DispatchEnvelope(context.Background(), helloEnv, cstate); err != nil {
		r.t.Fatal(err)
	}
	authEnv, _ := CreateAuthenticateExecute(r.remoteKP, cstate.OurNonce)
	respEnv, err := r.d.DispatchEnvelope(context.Background(), authEnv, cstate)
	if err != nil {
		return
	}
	if rd, derr := types.ExecuteResponseDataFromEntity(respEnv.Root); derr == nil && rd.Status == 200 {
		r.t.Fatal("setup: the faulted authenticate answered 200, so the fault never fired on the mint")
	}
}

func issuanceRecords(li store.LocationIndex) int {
	n := 0
	for _, e := range li.List("") {
		if capability.IsIssuancePath(e.Path) {
			n++
		}
	}
	return n
}

func TestFailedMint_LeavesTheStateBeforeIt(t *testing.T) {
	cases := []struct {
		name  string
		match string
	}{
		{"the signature bind fails", "/system/signature/"},
		{"the slot write fails", "/" + types.TypePeerSession + "/"},
		{"the revocation marker fails", capability.RevocationsRoot + "/"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, fi := newFaultRig(t, c.match)
			wide := append(DefaultConnectionGrants(), types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"app/*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			})
			r.setEntry(wide, nil)
			t1 := r.handshake()
			records := issuanceRecords(r.li)

			// Narrow the entry so the next authenticate mints fresh, then
			// fail one of its writes.
			r.setEntry(DefaultConnectionGrants(), nil)
			fi.armed.Store(true)
			r.failedHandshake()
			fi.armed.Store(false)
			if fi.hit.Load() == 0 {
				t.Fatal("setup: the fault never fired")
			}

			if got := issuanceRecords(r.li); got != records {
				t.Errorf("a failed mint left %d issuance record(s) bound beyond the %d before it: an orphaned record is a token the granter MAY return, a second live one (-29-h)", got-records, records)
			}
			if r.revoked(t1) {
				t.Error("a failed mint revoked the token it would have replaced: a refused operation narrowed the remote's authority (-29-h)")
			}
			slot, ok := ReadMintedCapability(r.cs, r.li, string(r.d.LocalPeerID), mustIdentityHash(t, r.remoteKP))
			if !ok || slot.ContentHash != t1.ContentHash {
				t.Error("after a failed mint the slot must still name the earlier token")
			}

			// Control: with the fault gone, the same authenticate mints,
			// records one more token, and revokes T1.
			t2 := r.handshake()
			if t2.ContentHash == t1.ContentHash {
				t.Fatal("control: a narrowed entry must mint fresh")
			}
			if got := issuanceRecords(r.li); got != records+1 {
				t.Errorf("control: a successful mint records one token, got %d more", got-records)
			}
			if !r.revoked(t1) {
				t.Error("control: a successful mint revokes the token it replaces")
			}
		})
	}
}
