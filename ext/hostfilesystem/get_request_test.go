package hostfilesystem

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// twoFolders mounts a shared and a private folder on one handler — the
// workbench-go shape: a peer granted one folder must not read the other's
// bytes by naming a hash.
func twoFolders(t *testing.T) (*Handler, *handler.HandlerContext, string, string) {
	t.Helper()
	shared, private := t.TempDir(), t.TempDir()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("shared", RootConfigData{FilesystemRoot: shared}, cs, li); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("private", RootConfigData{FilesystemRoot: private}, cs, li); err != nil {
		t.Fatal(err)
	}
	return h, granted(t, h, &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "host/filesystem"}), shared, private
}

func readFile(t *testing.T, h *Handler, hctx *handler.HandlerContext, path string) FileData {
	t.Helper()
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, path)})
	if err != nil || resp.Status != 200 {
		t.Fatalf("read %s: %v %v", path, resp, err)
	}
	fd, err := FileDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func blobChunks(t *testing.T, cs store.ContentStore, blob hash.Hash) []hash.Hash {
	t.Helper()
	ent, ok := cs.Get(blob)
	if !ok {
		t.Fatal("blob not in store")
	}
	var b types.ContentBlobData
	if err := ecf.Decode(ent.Data, &b); err != nil {
		t.Fatal(err)
	}
	return b.Chunks
}

func getRequest(t *testing.T, h *Handler, hctx *handler.HandlerContext, path string, blob hash.Hash, hashes []hash.Hash) (*handler.Response, types.ErrorData) {
	t.Helper()
	params, err := GetRequestData{BlobHash: blob, Hashes: hashes}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "get-request", Params: params, Context: withResource(hctx, path)})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 200 {
		_ = ecf.Decode(resp.Result.Data, &e)
	}
	return resp, e
}

// TestGetRequest_ServesTheFileAtThePath: the admitted case. The path's own
// blob, by the path, answers 200 with its chunks in included.
func TestGetRequest_ServesTheFileAtThePath(t *testing.T) {
	h, hctx, shared, _ := twoFolders(t)
	body := bytes.Repeat([]byte("shared bytes "), 1000)
	if err := os.WriteFile(filepath.Join(shared, "a.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	fd := readFile(t, h, hctx, "host/filesystem/shared/a.txt")
	chunks := blobChunks(t, hctx.Store, fd.Content)
	resp, e := getRequest(t, h, hctx, "host/filesystem/shared/a.txt", fd.Content, chunks)
	if resp.Status != 200 {
		t.Fatalf("get-request for the path's own blob: %d %s", resp.Status, e.Code)
	}
	var out types.ContentGetResponseData
	if err := ecf.Decode(resp.Result.Data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Found) != len(chunks) || len(out.Missing) != 0 {
		t.Fatalf("found %d missing %d, want %d and 0", len(out.Found), len(out.Missing), len(chunks))
	}
	for _, c := range chunks {
		if _, ok := resp.Included[c]; !ok {
			t.Fatalf("chunk %s not in included", c)
		}
	}
}

// TestGetRequest_JudgesTheHandlersRecordNotTheTreeBinding is §3.2 item 3, the
// arm workbench-go asked for: a sync peer holds system/tree:put on the shared
// prefix, binds there a file entity naming the PRIVATE folder's blob, and
// asks for that blob by the path it can read. A check against the tree
// binding serves it; the handler's record for the path — computed from the
// disk — refuses it. Both shapes are driven: the forged path with no file on
// disk, and the forged path over a real shared file whose content differs.
func TestGetRequest_JudgesTheHandlersRecordNotTheTreeBinding(t *testing.T) {
	h, hctx, shared, private := twoFolders(t)
	secret := bytes.Repeat([]byte("private bytes "), 1000)
	if err := os.WriteFile(filepath.Join(private, "secret.txt"), secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "decoy.txt"), []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretFD := readFile(t, h, hctx, "host/filesystem/private/secret.txt")
	chunks := blobChunks(t, hctx.Store, secretFD.Content)

	forge := func(path string) {
		fe, err := FileData{Path: filepath.Base(path), Size: uint64(len(secret)), Content: secretFD.Content}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx.Store.Put(fe)
		hctx.LocationIndex.Set(path, fe.ContentHash)
	}
	for _, tc := range []struct {
		path   string
		status uint
		code   string
	}{
		{"host/filesystem/shared/forged.txt", 404, "file_not_found"},
		{"host/filesystem/shared/decoy.txt", 409, "hash_mismatch"},
	} {
		forge(tc.path)
		resp, e := getRequest(t, h, hctx, tc.path, secretFD.Content, chunks)
		if resp.Status != tc.status || e.Code != tc.code {
			t.Fatalf("%s bound to the private blob: %d %s, want %d %s", tc.path, resp.Status, e.Code, tc.status, tc.code)
		}
		if len(resp.Included) != 0 {
			t.Fatalf("%s: a refused get-request carried %d entities", tc.path, len(resp.Included))
		}
	}
}

// TestGetRequest_RefusesAChunkOutsideTheBlob: the hashes are chunks of the
// named blob, or the request is 400 — a caller cannot ride a matching
// blob_hash to fetch any other hash it learned.
func TestGetRequest_RefusesAChunkOutsideTheBlob(t *testing.T) {
	h, hctx, shared, private := twoFolders(t)
	if err := os.WriteFile(filepath.Join(shared, "a.txt"), []byte("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "b.txt"), []byte("private"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := readFile(t, h, hctx, "host/filesystem/shared/a.txt")
	b := readFile(t, h, hctx, "host/filesystem/private/b.txt")
	resp, e := getRequest(t, h, hctx, "host/filesystem/shared/a.txt", a.Content, blobChunks(t, hctx.Store, b.Content))
	if resp.Status != 400 || e.Code != "invalid_params" {
		t.Fatalf("another blob's chunk by a matching blob_hash: %d %s, want 400 invalid_params", resp.Status, e.Code)
	}
}

// TestGetRequest_AFileThatMovedIsNotServed: the caller names the version it
// read; once the disk holds another, the answer is 409 hash_mismatch and the
// remedy is a re-read (§3.5).
func TestGetRequest_AFileThatMovedIsNotServed(t *testing.T) {
	h, hctx, shared, _ := twoFolders(t)
	p := filepath.Join(shared, "a.txt")
	if err := os.WriteFile(p, []byte("version one"), 0o644); err != nil {
		t.Fatal(err)
	}
	v1 := readFile(t, h, hctx, "host/filesystem/shared/a.txt")
	if err := os.WriteFile(p, []byte("version two, longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, e := getRequest(t, h, hctx, "host/filesystem/shared/a.txt", v1.Content, blobChunks(t, hctx.Store, v1.Content))
	if resp.Status != 409 || e.Code != "hash_mismatch" {
		t.Fatalf("get-request for a version the disk no longer holds: %d %s, want 409 hash_mismatch", resp.Status, e.Code)
	}
}

// The manifest declares get-request, and a mis-typed request is refused.
func TestGetRequest_IsDeclaredAndTyped(t *testing.T) {
	h := testHandler(nil)
	op, ok := h.Manifest().Operations["get-request"]
	if !ok || op.InputType != TypeGetRequest || op.OutputType != types.TypeContentGetResponse {
		t.Fatalf("manifest get-request = %+v, %v", op, ok)
	}
	_, hctx, shared, _ := twoFolders(t)
	if err := os.WriteFile(filepath.Join(shared, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _ := ecf.Encode(GetRequestData{BlobHash: hash.Hash{}, Hashes: nil})
	wrong, _ := entity.NewEntity(types.TypeContentGetRequest, raw)
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "get-request", Params: wrong, Context: withResource(hctx, "host/filesystem/shared/a.txt")})
	if err != nil || resp.Status != 400 {
		t.Fatalf("a system/content/get-request as params: %v %v, want 400", resp, err)
	}
}
