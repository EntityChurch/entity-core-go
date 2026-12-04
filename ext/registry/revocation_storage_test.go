package registry

import (
	"strings"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// bindingBackend resolves every name to a fixed binding hash, so Resolve
// reaches the §3.1 revocation check.
type bindingBackend struct{ binding hash.Hash }

func (bindingBackend) Kind() string { return types.BackendKindLocalName }
func (bindingBackend) ID() string   { return "local" }
func (b bindingBackend) Resolve(_ *handler.HandlerContext, _ string, _ *uint64) (types.ResolveResultData, error) {
	bh := b.binding
	return types.ResolveResultData{Status: types.ResolutionStatusResolved, PeerID: "p", Binding: &bh}, nil
}

// revocationListFails is a location index whose listing of the revocation
// prefix fails, as a real store failure would.
type revocationListFails struct{ store.LocationIndex }

func (r revocationListFails) ListErr(prefix string) ([]store.LocationEntry, error) {
	if strings.Contains(prefix, "registry/revocation") {
		return nil, ecerrors.ErrStorage
	}
	return store.ListChecked(r.LocationIndex, prefix)
}

// TestRevocationForRefusesWhatItCouldNotRead: S-2's class at REGISTRY §3.1.
// A revocation listing the store could not complete must never read as "no
// revocation": resolve answers 500 storage_error, never the binding.
func TestRevocationForRefusesWhatItCouldNotRead(t *testing.T) {
	h := NewHandler()
	h.RegisterBackend(bindingBackend{binding: hash.Hash{Digest: [64]byte{7}}})
	hctx := newFilterHctx(t)
	writeResolverConfig(t, hctx, types.ResolverConfigData{
		ResolverChain: []types.ResolverChainEntry{{BackendKind: types.BackendKindLocalName, BackendID: "local"}},
	})
	if got, _ := h.Resolve(hctx, "alice", false); got.Status != types.ResolutionStatusResolved {
		t.Fatalf("control: an unrevoked binding must resolve, got %q", got.Status)
	}
	hctx.LocationIndex = revocationListFails{hctx.LocationIndex}
	got, reason := h.Resolve(hctx, "alice", false)
	if reason != ReasonStorageError || got.Status == types.ResolutionStatusResolved {
		t.Fatalf("revocation listing failed: Resolve = (%q, %q), want an empty result with reason %q",
			got.Status, reason, ReasonStorageError)
	}
}
