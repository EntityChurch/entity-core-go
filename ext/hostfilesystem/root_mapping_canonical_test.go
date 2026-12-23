package hostfilesystem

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
// §2.2), as §8.1 now reads it: the root is the first segment under
// host/filesystem/, read in canonical absolute form, /{local}/rest. A handler
// sub-dispatch passes a relative target and a top-level dispatch an absolute
// one, so a root is reached from both roads, and the reverse-write road's
// namespace-stripped path as well.
//
// Mutation: compare the target verbatim in findRootMapping → the absolute
// target reads 404 root_mapping_not_found.
func TestRootMappingMatchesInCanonicalAbsoluteForm(t *testing.T) {
	other, _ := crypto.Generate()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("rel", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	hctx := granted(t, h, &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "host/filesystem"})
	local := string(hctx.LocalPeerID)

	for _, p := range []string{
		"host/filesystem/rel/a.txt",                // sub-dispatch road
		"/" + local + "/host/filesystem/rel/a.txt", // top-level road
	} {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, p)})
		if err != nil || resp.Status != 200 {
			t.Fatalf("read %s: %v %v, want 200", p, resp, err)
		}
	}

	// Not under the root: a sibling whose name only starts with the root's
	// (the component boundary), and a name no root has.
	for _, p := range []string{
		"host/filesystem/relx/a.txt",
		"/" + local + "/host/filesystem/nosuchroot/a.txt",
	} {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, p)})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 404 || errCode(resp) != "root_mapping_not_found" {
			t.Fatalf("read %s: %d %q, want 404 root_mapping_not_found", p, resp.Status, errCode(resp))
		}
	}
	// Another peer's namespace is no root here, and the reverse-write road
	// passes the namespace-stripped path.
	if r := h.findRootMapping("/"+string(other.PeerID())+"/host/filesystem/rel/a.txt", local); r != nil {
		t.Fatalf("another peer's path found root %q", r.Name)
	}
	if r := h.findRootMapping("host/filesystem/rel/a.txt", local); r == nil || r.Name != "rel" {
		t.Fatalf("reverse-write road: %v, want rel", r)
	}
}

// TestHFS5_ARootNameIsOneLowercaseSegment is §2.5's rule (HFS-5): a root's
// name is one path segment, lowercase, not a pattern (Am. 3 14.3). A
// name that breaks it is not configured, by AddRoot or by Load's rehydrate,
// and every operation under it answers 404 root_mapping_not_found.
//
// Mutation: drop ValidRootName from AddRoot → each bad name is configured,
// red.
func TestHFS5_ARootNameIsOneLowercaseSegment(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", "Docs", "a*", "x?"} {
		for _, rehydrate := range []bool{false, true} {
			h := testHandler(nil)
			cfg := RootConfigData{FilesystemRoot: t.TempDir()}
			var err error
			if rehydrate {
				err = h.addRootInMemory(bad, cfg)
			} else {
				err = h.AddRoot(bad, cfg, store.NewMemoryContentStore(), store.NewMemoryLocationIndex())
			}
			if err == nil {
				t.Errorf("rehydrate=%v: root name %q configured, want it refused (§2.5)", rehydrate, bad)
			}
		}
	}
	// Ordinary names that core §7.4's decode_peer_id accepts are names: a
	// root name never sits in a peer segment (A-13i-4, Am. 3 14.3).
	for _, good := range []string{"docs", "shared-2", "a.b", "x_y", "shared", "home", "music", "backup", "disk"} {
		h := testHandler(nil)
		if err := h.AddRoot(good, RootConfigData{FilesystemRoot: t.TempDir()}, store.NewMemoryContentStore(), store.NewMemoryLocationIndex()); err != nil {
			t.Errorf("root name %q refused: %v", good, err)
		}
	}
	// Load skips a stored config under a bad name; an operation there is 404.
	h, hctx, _ := newTestHandler(t)
	cfgEnt, _ := RootConfigData{FilesystemRoot: t.TempDir()}.ToEntity()
	eh, _ := hctx.Store.Put(cfgEnt)
	_ = hctx.LocationIndex.Set(configPathPrefix+"Upper", eh)
	if err := h.Load(context.Background(), hctx.Store, hctx.LocationIndex, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	resp, _ := h.Handle(context.Background(), &handler.Request{Operation: "list", Context: withResource(hctx, "host/filesystem/Upper/")})
	if resp.Status != 404 || errCode(resp) != "root_mapping_not_found" {
		t.Fatalf("list under a name §2.5 refuses: %d %q, want 404 root_mapping_not_found", resp.Status, errCode(resp))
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
	watchRaw, _ := ecf.Encode(WatchRequestData{Action: "start"})
	watchReq, _ := entity.NewEntity(TypeWatchRequest, cbor.RawMessage(watchRaw))

	// HFS-1: under host/filesystem/ and under no root.
	const outside = "host/filesystem/nosuchroot/file.txt"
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
		target := outside
		if c.op == "watch" {
			target = "host/filesystem/nosuchroot" // watch names a root (§4.5)
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: c.op, Params: c.params, Context: withResource(hctx, target)})
		if err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		if resp.Status != 404 || errCode(resp) != "root_mapping_not_found" {
			t.Errorf("%s outside every mapping: %d %q, want 404 root_mapping_not_found", c.op, resp.Status, errCode(resp))
		}
	}
}
