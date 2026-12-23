package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHFS2_AGrantMeansWhatItSays is HFS-2 as Amendment 3 (14.6) replaces it:
// the handler adds no admission rule to the core's (core §5.2: a handler
// never decides from a caller's grants by matching grant fields itself). A
// wildcard grant {*, /*/*, *} admits read under a configured root, and so
// does a literal entry its holder delegated itself under that wildcard. A
// `*` peer segment admits too: an inbound request reaches only this peer's
// host (core §1.4), so the segment selects nothing here.
//
// Mutation: re-add a handler-side check that refuses a wildcard (0.1's §7.1,
// handler.LiteralChain) → every arm here is refused, red.
func TestHFS2_AGrantMeansWhatItSays(t *testing.T) {
	h, base, dir := newTestHandler(t)
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	kp := fixturePeer(t, h)
	peerID, _ := kp.IdentityEntity()
	w, _ := crypto.Generate()
	wID, _ := w.IdentityEntity()
	if _, err := base.Store.Put(wID); err != nil {
		t.Fatal(err)
	}
	read := func(c entity.Entity, parents ...entity.Entity) *handler.Response {
		t.Helper()
		hc := *withResource(base, "host/filesystem/test/a.txt")
		hc.CallerCapability = c
		hc.Author, hc.AuthorHash = w.PeerID(), wID.ContentHash
		hc.Included = map[hash.Hash]entity.Entity{}
		for _, p := range parents {
			hc.Included[p.ContentHash] = p
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: &hc})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	wildcard := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	starPeer := literalFilesEntry("read")
	starPeer.Resources.Include = []string{"/*/host/filesystem/*"}
	for name, e := range map[string]types.GrantEntry{"a wildcard grant": wildcard, "a * peer segment": starPeer} {
		if resp := read(issued(t, []types.GrantEntry{e}, peerID, wID, nil)); resp.Status != 200 {
			t.Errorf("%s read: %d %q, want 200 (a grant means what it says)", name, resp.Status, errCode(resp))
		}
	}
	// The leaf is W's own mint, and a relative resource reads in its
	// granter's frame (core §5.5a), so it names this peer absolutely.
	local := "/" + string(kp.PeerID()) + "/"
	leafRead := literalFilesEntry("read")
	leafRead.Resources.Include = []string{local + "host/filesystem", local + "host/filesystem/*"}
	parent := issued(t, []types.GrantEntry{wildcard}, peerID, wID, nil)
	leaf := issued(t, []types.GrantEntry{leafRead}, wID, wID, &parent)
	if resp := read(leaf, parent); resp.Status != 200 {
		t.Errorf("a literal leaf delegated under a wildcard parent: %d %q, want 200", resp.Status, errCode(resp))
	}
}
