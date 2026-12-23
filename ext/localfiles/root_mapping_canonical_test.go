package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"

	"github.com/fxamacker/cbor/v2"
)

// TestRootMappingMatchesInCanonicalAbsoluteForm is arch A-28i-3 (workbench
// §2.2): a root-mapping prefix and a target are compared in canonical
// absolute form, /{local}/rest, on components (invariant 4, LOCAL-FILES
// §8.1). A handler sub-dispatch passes a relative target and a top-level
// dispatch an absolute one, so a mount registered relative must be reached
// from both roads, and one registered absolute from both as well, the
// reverse-write road's namespace-stripped path included.
//
// Mutation: restore findRootMapping's verbatim strings.HasPrefix → the
// absolute target on the relative mount, and the relative target on the
// absolute mount, read 404 root_mapping_not_found (DOMAIN-LOCAL-FILES Appendix A).
func TestRootMappingMatchesInCanonicalAbsoluteForm(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	local := string(kp.PeerID())
	other, _ := crypto.Generate()
	rel, abs := t.TempDir(), t.TempDir()
	for _, d := range []string{rel, abs} {
		if err := os.WriteFile(filepath.Join(d, "a.txt"), []byte("bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("rel", RootConfigData{Prefix: "local/files/rel", FilesystemRoot: rel}, cs, li); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("abs", RootConfigData{Prefix: "/" + local + "/local/files/abs/", FilesystemRoot: abs}, cs, li); err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "local/files", LocalPeerID: kp.PeerID()}

	for _, p := range []string{
		"local/files/rel/a.txt",                // sub-dispatch road, relative mount
		"/" + local + "/local/files/rel/a.txt", // top-level road, relative mount
		"local/files/abs/a.txt",                // sub-dispatch road, absolute mount
		"/" + local + "/local/files/abs/a.txt", // top-level road, absolute mount
	} {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, p)})
		if err != nil || resp.Status != 200 {
			t.Fatalf("read %s: %v %v, want 200", p, resp, err)
		}
	}

	// Not under either mount: another peer's namespace, and a sibling whose
	// name only starts with the mount's (the component boundary).
	for _, p := range []string{
		"/" + string(other.PeerID()) + "/local/files/rel/a.txt",
		"local/files/relx/a.txt",
		"/" + local + "/local/files/absx/a.txt",
	} {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, p)})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 404 || errCode(resp) != "root_mapping_not_found" {
			t.Fatalf("read %s: %d %q, want 404 root_mapping_not_found", p, resp.Status, errCode(resp))
		}
	}

	// The reverse-write road passes the namespace-stripped path.
	if r := h.findRootMapping("local/files/abs/a.txt", local); r == nil || r.Name != "abs" {
		t.Fatalf("reverse-write road on the absolute mount: %v, want abs", r)
	}
}

// TestRootOverlapIsCheckedInOneForm is G-28h-1: AddRoot's overlap refusal,
// and Load's rehydrate copy of it, compare prefixes in one form, so a mount
// registered relative and another registered absolute over the same subtree
// overlap whether or not the local peer is known yet. A non-overlapping pair
// spelled both ways is still accepted.
//
// Mutation: restore the verbatim strings.HasPrefix in checkOverlapLocked →
// each overlapping pair below is accepted.
func TestRootOverlapIsCheckedInOneForm(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	local := string(kp.PeerID())
	abs := func(p string) string { return "/" + local + "/" + p }

	for _, known := range []bool{false, true} {
		for _, pair := range [][2]string{
			{"local/files/a/", abs("local/files/a/")},
			{abs("local/files/a/"), "local/files/a/b/"},
			{"local/files/a/b/", abs("local/files/a/")},
		} {
			for _, rehydrate := range []bool{false, true} {
				h := testHandler(nil)
				if known {
					h.localNS = local
				}
				add := func(name, prefix string) error {
					cfg := RootConfigData{Prefix: prefix, FilesystemRoot: t.TempDir()}
					if rehydrate {
						return h.addRootInMemory(name, cfg)
					}
					return h.AddRoot(name, cfg, store.NewMemoryContentStore(), store.NewMemoryLocationIndex())
				}
				if err := add("first", pair[0]); err != nil {
					t.Fatal(err)
				}
				if err := add("second", pair[1]); err == nil {
					t.Fatalf("peer known=%v rehydrate=%v: %q then %q accepted, want an overlap refusal", known, rehydrate, pair[0], pair[1])
				}
			}
		}

		h := testHandler(nil)
		if known {
			h.localNS = local
		}
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		if err := h.AddRoot("a", RootConfigData{Prefix: "local/files/a/", FilesystemRoot: t.TempDir()}, cs, li); err != nil {
			t.Fatal(err)
		}
		if err := h.AddRoot("ab", RootConfigData{Prefix: abs("local/files/ab/"), FilesystemRoot: t.TempDir()}, cs, li); err != nil {
			t.Fatalf("peer known=%v: a sibling spelled absolute refused: %v", known, err)
		}
	}
}

// TestRootMappingMissIsOneCodeAtEverySite is DOMAIN-LOCAL-FILES v1.4
// Appendix A: a target that resolves to no root mapping is 404
// root_mapping_not_found at every operation. Through v1.3 the spec spelled
// it no_root_mapping at four sites and root_mapping_not_found at a fifth;
// go carried both until rust -09-e §2.3 and py SA-PY-169 found the withdrawn
// spelling still on the wire.
//
// Mutation: put "no_root_mapping" back at any one of the six sites → that
// row fails here, and TestErrorCodesAtDefaultedStatusesAreDefined (hygiene)
// fails on the 404 pair.
func TestRootMappingMissIsOneCodeAtEverySite(t *testing.T) {
	h, hctx, _ := newTestHandler(t)
	blob := ingestTestBlob(t, hctx.Store, []byte("x"))
	getReq, err := GetRequestData{BlobHash: blob, Hashes: []hash.Hash{blob}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	watchRaw, _ := ecf.Encode(WatchRequestData{RootName: "no-such-root"})
	watchReq, _ := entity.NewEntity(TypeWatchRequest, cbor.RawMessage(watchRaw))

	const outside = "other/path/file.txt"
	for _, c := range []struct {
		op     string
		params entity.Entity
	}{
		{"read", entity.Entity{}},
		{"write", makeWriteParams([]byte("y"), false)},
		{"list", entity.Entity{}},
		{"delete", entity.Entity{}},
		{"get-request", getReq},
		{"watch", watchReq},
	} {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: c.op, Params: c.params, Context: withResource(hctx, outside)})
		if err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		if resp.Status != 404 || errCode(resp) != "root_mapping_not_found" {
			t.Errorf("%s outside every mapping: %d %q, want 404 root_mapping_not_found", c.op, resp.Status, errCode(resp))
		}
	}
}
