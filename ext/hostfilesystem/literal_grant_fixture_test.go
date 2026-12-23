package hostfilesystem

import (
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// fixturePeers is the peer each test handler stands for: its key names the
// local peer, issues the caller's literal grant, and holds the handler's own
// grant, so all three read in one frame.
var fixturePeers sync.Map // *Handler → crypto.Keypair

func fixturePeer(t testing.TB, h *Handler) crypto.Keypair {
	t.Helper()
	if v, ok := fixturePeers.Load(h); ok {
		return v.(crypto.Keypair)
	}
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fixturePeers.Store(h, kp)
	t.Cleanup(func() { fixturePeers.Delete(h) })
	h.mu.Lock()
	if h.localNS == "" {
		h.localNS = string(kp.PeerID())
	}
	h.mu.Unlock()
	return kp
}

// literalFilesEntry is an entry naming host/filesystem: the whole
// namespace in the granter's frame (the bare name and its subtree, core §5.4),
// and ops.
func literalFilesEntry(ops ...string) types.GrantEntry {
	if len(ops) == 0 {
		ops = []string{"read", "write", "list", "delete", "watch", "get-request"}
	}
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{handlerPattern, handlerPattern + "/*"}},
		Operations: types.CapabilityScope{Include: ops},
	}
}

// granted is hctx with a caller presenting a root capability this peer
// issued, carrying entries (literalFilesEntry() when none): the caller a
// conformant dispatch has already admitted.
func granted(t testing.TB, h *Handler, hctx *handler.HandlerContext, entries ...types.GrantEntry) *handler.HandlerContext {
	t.Helper()
	if len(entries) == 0 {
		entries = []types.GrantEntry{literalFilesEntry()}
	}
	kp := fixturePeer(t, h)
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	caller, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	callerID, _ := caller.IdentityEntity()
	if _, err := hctx.Store.Put(id); err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(callerID); err != nil {
		t.Fatal(err)
	}
	c := issued(t, entries, id, callerID, nil)
	cp := *hctx
	cp.LocalPeerID = kp.PeerID()
	cp.CallerCapability = c
	cp.Author = caller.PeerID()
	cp.AuthorHash = callerID.ContentHash
	return &cp
}

// issued is a capability granter issues grantee, under parent when one is
// given.
func issued(t testing.TB, entries []types.GrantEntry, granter, grantee entity.Entity, parent *entity.Entity) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	d := types.CapabilityTokenData{Grants: entries, Granter: types.SingleSigGranter(granter.ContentHash),
		Grantee: grantee.ContentHash, CreatedAt: now - 2000, ExpiresAt: &exp}
	if parent != nil {
		ph := parent.ContentHash
		d.Parent = &ph
		d.CreatedAt = now - 1000
	}
	c, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
