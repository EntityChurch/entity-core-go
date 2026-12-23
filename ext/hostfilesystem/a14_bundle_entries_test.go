package hostfilesystem

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// APP-CONVENTION-FILES Amendment 14 at the disk bridge (A14-1, A14-2, A14-3,
// A14-6, A14-7): a file binds a file-bundle entry with its flag read by a
// fresh stat on a probed file system, a link binds as written, an empty
// directory binds, the writer's declarations sit beside a new entry inside a
// person's folder, and the reverse write materializes all three.

func keepsModes(v bool) *modeProbe { return &modeProbe{fixed: &v} }

func entryAt(t *testing.T, m *l1Mount, name string) (hash.Hash, entity.Entity, bool) {
	t.Helper()
	h, ok := m.li.Get(m.prefix + name)
	if !ok {
		return hash.Hash{}, entity.Entity{}, false
	}
	e, ok := m.cs.Get(h)
	return h, e, ok
}

func fileEntry(t *testing.T, m *l1Mount, name string) BundleFileData {
	t.Helper()
	_, e := m.bound(t, name)
	d, err := BundleFileDataFromEntity(e)
	if err != nil {
		t.Fatalf("%s binds %q, not a file entry: %v", name, e.Type, err)
	}
	return d
}

// TestA14_TheFlagIsTheOwnerExecuteBitByAFreshStat: on a file system that
// keeps modes, a file at 0744 binds executable and one at 0654 does not
// (§3.1, owner-execute only); a flag-only change IS a write (F-3) and a
// rescan of the unchanged entry is not.
//
// Mutation witness: read "any execute bit" in ownerExecutable and the 0654
// arm reds; compare only the bytes in bindFile and the flag-only arm reds.
func TestA14_TheFlagIsTheOwnerExecuteBitByAFreshStat(t *testing.T) {
	m := newL1Mount(t)
	m.modes = keepsModes(true)
	run := filepath.Join(m.dir, "run.sh")
	other := filepath.Join(m.dir, "other.sh")
	os.WriteFile(run, []byte("#!/bin/sh\n"), 0o644)
	os.WriteFile(other, []byte("#!/bin/sh\necho\n"), 0o644)
	os.Chmod(run, 0o744)
	os.Chmod(other, 0o654)
	m.scan(t)
	if !fileEntry(t, m, "run.sh").Executable {
		t.Fatal("a file at 0744 is not bound executable")
	}
	if fileEntry(t, m, "other.sh").Executable {
		t.Fatal("a file at 0654 is bound executable: only the owner-execute bit counts (§3.1)")
	}

	first, _ := m.bound(t, "run.sh")
	m.scan(t)
	if again, _ := m.bound(t, "run.sh"); again != first {
		t.Fatal("a rescan of an unchanged entry rebound it (F-3)")
	}
	os.Chmod(run, 0o644)
	m.scan(t)
	if fileEntry(t, m, "run.sh").Executable {
		t.Fatal("a flag-only change is not a write (F-3: the comparison is over the whole entry)")
	}
}

// TestA14_AModelessFileSystemKeepsTheBoundFlag: where the probe finds no
// modes, the flag comes from the entry already bound, whether or not the
// content changed (§3's second row), so an edit there keeps it.
//
// Mutation witness: read the stat's bit regardless of the probe in flagFor
// and this reds (the edit's 0644 clears it).
func TestA14_AModelessFileSystemKeepsTheBoundFlag(t *testing.T) {
	m := newL1Mount(t)
	m.modes = keepsModes(false)
	m.h.modes = m.modes
	fsPath := filepath.Join(m.dir, "tool")
	os.WriteFile(fsPath, []byte("v1"), 0o644)
	blob, _ := content.StoreCanonical([]byte("v1"), m.cs)
	ent, _ := BundleFileData{Content: blob, Executable: true}.ToEntity()
	h, _ := m.cs.Put(ent)
	m.li.Set(m.prefix+"tool", h)

	os.WriteFile(fsPath, []byte("v2, edited where modes are not kept"), 0o644)
	m.scan(t)
	d := fileEntry(t, m, "tool")
	if !d.Executable {
		t.Fatal("an edit on a modeless file system cleared the bound flag")
	}
	m.do(t, "write", "tool", makeWriteParams([]byte("v3 through write"), false))
	if !fileEntry(t, m, "tool").Executable {
		t.Fatal("a write on a modeless file system cleared the bound flag")
	}
}

// TestA14_ALinkIsBoundAsWrittenAndNeverFollowed: a link to a file outside the
// root binds an app/file-bundle/link naming the target as written; the bytes
// it points at are never read into the store.
//
// Mutation witness: follow the leaf (os.Stat) in flush and this reds: the
// path binds a file entry carrying the outside file's bytes.
func TestA14_ALinkIsBoundAsWrittenAndNeverFollowed(t *testing.T) {
	m := newL1Mount(t)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("outside the root"), 0o644)
	if err := os.Symlink(outside, filepath.Join(m.dir, "ln")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	os.Symlink("relative/target", filepath.Join(m.dir, "rel"))
	m.scan(t)

	for name, want := range map[string]string{"ln": outside, "rel": "relative/target"} {
		_, e := m.bound(t, name)
		d, err := BundleLinkDataFromEntity(e)
		if err != nil {
			t.Fatalf("%s binds %q, want a link entry: %v", name, e.Type, err)
		}
		if string(d.Target) != want {
			t.Errorf("%s's target = %q, want %q as written", name, d.Target, want)
		}
	}
	if _, err := content.Reassemble(m.cs, mustCanonical(t, []byte("outside the root"))); err == nil {
		t.Fatal("the bytes a link points at were read into the store")
	}
}

func mustCanonical(t *testing.T, b []byte) hash.Hash {
	t.Helper()
	e, _, err := content.BuildCanonical(b)
	if err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

// TestA14_AnEmptyDirectoryBindsUntilItFills: an empty directory binds
// app/file-bundle/directory; a file created in it unbinds that entry; the
// root itself never binds one (W4).
func TestA14_AnEmptyDirectoryBindsUntilItFills(t *testing.T) {
	m := newL1Mount(t)
	os.Mkdir(filepath.Join(m.dir, "empty"), 0o755)
	m.scan(t)
	if _, e := m.bound(t, "empty"); e.Type != TypeBundleDirectory {
		t.Fatalf("an empty directory binds %q, want %q", e.Type, TypeBundleDirectory)
	}
	if _, ok := m.li.Get(strings.TrimSuffix(m.prefix, "/")); ok {
		t.Fatal("the root binds a directory entry (W4)")
	}
	os.WriteFile(filepath.Join(m.dir, "empty", "f"), []byte("x"), 0o644)
	m.scan(t)
	if _, e, ok := entryAt(t, m, "empty"); ok && e.Type == TypeBundleDirectory {
		t.Fatal("a directory with a file bound below it still binds a directory entry")
	}
	if _, e := m.bound(t, "empty/f"); e.Type != TypeBundleFile {
		t.Fatalf("the file binds %q", e.Type)
	}
}

// TestA14_TheDeclarationSitsBesideANewEntryOnce: inside a person's folder a
// write binds the entry and, beside it, one app/files/declaration carrying
// the caller's media type and the writer's time, at
// files/{id}/.folder/declared/{entry_hex}/{declaration_hex} with both keys
// 66 floor-format hex digits. The entry carries neither. A re-save of the
// same bytes adds no declaration (F-3), and outside a folder none is written
// (A14-7).
//
// Mutation witness: drop the LenPrefix check in declareBeside and the re-save
// arm reds with a second declaration.
func TestA14_TheDeclarationSitsBesideANewEntryOnce(t *testing.T) {
	m := newL1MountAt(t, "files/f1/")
	mt := "text/markdown"
	raw, _ := ecf.Encode(WriteRequestData{Bytes: []byte("# notes\n"), MediaType: &mt})
	params, _ := entity.NewEntity(TypeWriteRequest, raw)
	m.do(t, "write", "notes.md", params)

	eh, e := m.bound(t, "notes.md")
	if keys := recordKeys(t, e); len(keys) != 1 || !keys["content"] {
		t.Fatalf("the entry carries %v; the declarations sit beside it", keys)
	}
	decls := m.li.List("files/f1/.folder/declared/")
	if len(decls) != 1 {
		t.Fatalf("%d declarations, want 1: %v", len(decls), decls)
	}
	rest := strings.TrimPrefix(decls[0].Path, "files/f1/.folder/declared/")
	keys := strings.Split(rest, "/")
	if len(keys) != 2 || len(keys[0]) != 66 || len(keys[1]) != 66 {
		t.Fatalf("declaration key %q, want {entry_hex}/{declaration_hex}, 66 digits each", rest)
	}
	if keys[0] != hex.EncodeToString(eh.Bytes()) {
		t.Errorf("entry_hex %s is not the entry's floor hash %s", keys[0], hex.EncodeToString(eh.Bytes()))
	}
	de, _ := m.cs.Get(decls[0].Hash)
	if de.Type != TypeDeclaration {
		t.Fatalf("the declaration is %q", de.Type)
	}
	var d DeclarationData
	ecf.Decode(de.Data, &d)
	if d.MediaType == nil || *d.MediaType != mt || d.ModifiedAt == nil {
		t.Fatalf("the declaration is %+v, want the caller's media type and the writer's time", d)
	}
	if keys[1] != hex.EncodeToString(de.ContentHash.Bytes()) {
		t.Errorf("declaration_hex %s is not the declaration's own hash", keys[1])
	}

	time.Sleep(5 * time.Millisecond)
	m.do(t, "write", "notes.md", params)
	m.do(t, "write", "copy.md", params) // the same entry at another path
	if n := len(m.li.List("files/f1/.folder/declared/")); n != 1 {
		t.Fatalf("%d declarations after a re-save and a copy; an entry that has one adds none", n)
	}

	out := newL1Mount(t)
	out.do(t, "write", "notes.md", params)
	for _, b := range out.li.List("") {
		if strings.Contains(b.Path, ".folder/") {
			t.Fatalf("a declaration was written outside a folder: %s", b.Path)
		}
	}
}

// TestA14_TheFloorKeyIsOneOnPeersOfDifferentHomeFormats: a SHA-384-home peer
// keys a declaration by the entry's FLOOR hash, re-derived from the bytes and
// stored nowhere, so it names the same {entry_hex} a SHA-256 peer does.
//
// Mutation witness: key by the entry's home hash in declareBeside and this
// reds (98 hex digits, format 01).
func TestA14_TheFloorKeyIsOneOnPeersOfDifferentHomeFormats(t *testing.T) {
	body := []byte("the same bytes on two homes\n")
	m256 := newL1MountAt(t, "files/f1/")
	m256.do(t, "write", "a.txt", makeWriteParams(body, false))
	want := m256.li.List("files/f1/.folder/declared/")

	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	t.Cleanup(func() { entity.SetDefaultHashAlgorithm(prev) })
	m384 := newL1MountAt(t, "files/f1/")
	m384.do(t, "write", "a.txt", makeWriteParams(body, false))
	if _, e := m384.bound(t, "a.txt"); e.ContentHash.Algorithm != hash.AlgorithmSHA384 {
		t.Fatal("the fixture did not run on a SHA-384 home")
	}
	got := m384.li.List("files/f1/.folder/declared/")
	if len(want) != 1 || len(got) != 1 {
		t.Fatalf("declarations: %d at SHA-256, %d at SHA-384", len(want), len(got))
	}
	entryKey := func(p string) string {
		return strings.Split(strings.TrimPrefix(p, "files/f1/.folder/declared/"), "/")[0]
	}
	if entryKey(got[0].Path) != entryKey(want[0].Path) {
		t.Fatalf("entry_hex differs by home: %s at SHA-384, %s at SHA-256", entryKey(got[0].Path), entryKey(want[0].Path))
	}
}

// TestA14_AFoldersReservedNamesAreNotFiles: nothing at or below .folder, and
// no .merge-rule at the folder's top, is indexed from a disk, and read, write
// and delete refuse them 400 invalid_params. A .merge-rule deeper down is an
// ordinary file.
func TestA14_AFoldersReservedNamesAreNotFiles(t *testing.T) {
	m := newL1MountAt(t, "files/f1/")
	os.MkdirAll(filepath.Join(m.dir, ".folder", "declared"), 0o755)
	os.WriteFile(filepath.Join(m.dir, ".folder", "declared", "x"), []byte("planted"), 0o644)
	os.WriteFile(filepath.Join(m.dir, ".merge-rule"), []byte("planted"), 0o644)
	os.MkdirAll(filepath.Join(m.dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(m.dir, "sub", ".merge-rule"), []byte("ordinary"), 0o644)
	m.scan(t)
	for _, b := range m.li.List("files/f1/") {
		e, _ := m.cs.Get(b.Hash)
		if b.Path == "files/f1/.merge-rule" || (strings.HasPrefix(b.Path, "files/f1/.folder") && e.Type != TypeDeclaration) {
			t.Fatalf("a reserved name was indexed from the disk: %s (%s)", b.Path, e.Type)
		}
	}
	if _, e := m.bound(t, "sub/.merge-rule"); e.Type != TypeBundleFile {
		t.Fatal("a .merge-rule below the folder's top is not an ordinary file")
	}
	for _, op := range []struct {
		name   string
		params entity.Entity
	}{{"read", entity.Entity{}}, {"write", makeWriteParams([]byte("x"), true)}, {"delete", entity.Entity{}}} {
		for _, p := range []string{".folder/declared/x", ".merge-rule", ".folder"} {
			resp, err := m.h.Handle(context.Background(), &handler.Request{Operation: op.name, Params: op.params, Context: withResource(m.hctx, m.prefix+p)})
			if err != nil || resp.Status != 400 || errCode(resp) != "invalid_params" {
				t.Errorf("%s %s answered %d %s, want 400 invalid_params", op.name, p, resp.Status, errCode(resp))
			}
		}
	}
	if b, _ := os.ReadFile(filepath.Join(m.dir, ".merge-rule")); string(b) != "planted" {
		t.Fatal("a refused write reached the disk")
	}
}

// TestA14_TheReverseWriteMaterializesEveryEntry: a file entry is written with
// its flag applied, a flag-only change to an entry whose bytes are already on
// the disk changes the mode alone, a link entry becomes a link to its target
// as written, and a directory entry an empty directory.
//
// Mutation witness: drop fileMode in reverseWrite and the executable arm reds;
// drop the chmod in its already-matches branch and the flag-only arm reds.
func TestA14_TheReverseWriteMaterializesEveryEntry(t *testing.T) {
	m := newL1Mount(t)
	events := make(chan store.TreeChangeEvent, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.h.StartReverseWrite(ctx, events, m.cs, m.li, revTestPeerID)
	send := func(name string, e entity.Entity, mc *store.MutationContext) {
		h, _ := m.cs.Put(e)
		m.li.Set(m.prefix+name, h)
		events <- store.TreeChangeEvent{Path: "/" + revTestPeerID + "/" + m.prefix + name, PeerID: revTestPeerID, Hash: h, ChangeType: store.ChangeModified, Context: mc}
	}

	body := []byte("#!/bin/sh\necho hi\n")
	blob, _ := content.StoreCanonical(body, m.cs)
	exe, _ := BundleFileData{Content: blob, Executable: true}.ToEntity()
	send("bin/run", exe, ownActWrite(t, m.cs, m.li, blob))
	runPath := filepath.Join(m.dir, "bin", "run")
	waitForDisk(t, runPath, string(body))
	waitMode(t, runPath, func(p os.FileMode) bool { return p&0o100 != 0 }, "the owner-execute bit set")

	plain, _ := BundleFileData{Content: blob}.ToEntity()
	send("bin/run", plain, ownActWrite(t, m.cs, m.li, blob))
	waitMode(t, runPath, func(p os.FileMode) bool { return p&0o111 == 0 }, "every execute bit cleared by a flag-only change")

	link, _ := BundleLinkData{Target: []byte("../elsewhere/target")}.ToEntity()
	send("ln", link, nil)
	lnPath := filepath.Join(m.dir, "ln")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got, err := os.Readlink(lnPath); err == nil {
			if got != "../elsewhere/target" {
				t.Fatalf("the link's target is %q", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the link entry was never materialized")
		}
		time.Sleep(20 * time.Millisecond)
	}

	dir, _ := BundleDirectoryData{}.ToEntity()
	send("empty", dir, nil)
	deadline = time.Now().Add(5 * time.Second)
	for {
		if info, err := os.Lstat(filepath.Join(m.dir, "empty")); err == nil && info.IsDir() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the directory entry was never materialized")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitMode(t *testing.T, path string, ok func(os.FileMode) bool, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if info, err := os.Lstat(path); err == nil && ok(info.Mode().Perm()) {
			return
		}
		if time.Now().After(deadline) {
			info, _ := os.Lstat(path)
			t.Fatalf("%s: mode %v, want %s", path, info.Mode().Perm(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestA14_ALegacyRecordIsRebornAsAnEntryOnceWithItsDeclarations: a record
// bound before A14, with the bytes on the disk unchanged, is rebound as a
// file entry on its next index, and inside a folder its own media type and
// time are carried into the declaration beside it. The next index writes
// nothing.
func TestA14_ALegacyRecordIsRebornAsAnEntryOnceWithItsDeclarations(t *testing.T) {
	m := newL1MountAt(t, "files/f1/")
	body := []byte("indexed before the amendment\n")
	os.WriteFile(filepath.Join(m.dir, "old.txt"), body, 0o644)
	blob, _ := content.StoreCanonical(body, m.cs)
	mt, at := "text/plain", uint64(1_600_000_000_000)
	old, _ := AppFileData{Content: blob, Size: uint64(len(body)), MediaType: &mt, ModifiedAt: &at}.ToEntity()
	oh, _ := m.cs.Put(old)
	m.li.Set(m.prefix+"old.txt", oh)

	m.scan(t)
	nh, e := m.bound(t, "old.txt")
	if e.Type != TypeBundleFile {
		t.Fatalf("a legacy record was left bound as %q", e.Type)
	}
	decls := m.li.List("files/f1/.folder/declared/")
	if len(decls) != 1 {
		t.Fatalf("%d declarations, want the legacy record's carried once", len(decls))
	}
	de, _ := m.cs.Get(decls[0].Hash)
	var d DeclarationData
	ecf.Decode(de.Data, &d)
	if d.MediaType == nil || *d.MediaType != mt || d.ModifiedAt == nil || *d.ModifiedAt != at {
		t.Fatalf("the declaration is %+v, want the legacy record's own", d)
	}
	m.scan(t)
	if again, _ := m.bound(t, "old.txt"); again != nh {
		t.Fatal("the rebound entry was rebound again")
	}
}

// TestA14_AnEntryReadsOnlyItsOwnFields: W2 at decode — another member, an
// executable written false or null, and a link target that is not bytes are
// not entries.
func TestA14_AnEntryReadsOnlyItsOwnFields(t *testing.T) {
	blob := mustCanonical(t, []byte("x"))
	bad := []map[string]any{
		{"content": blob, "size": 1},
		{"content": blob, "executable": false},
		{"content": blob, "executable": nil},
		{"executable": true},
	}
	for _, m := range bad {
		raw, _ := ecf.Encode(m)
		e, _ := entity.NewEntity(TypeBundleFile, raw)
		if _, ok := readEntry(e); ok {
			t.Errorf("%v read as a file entry", m)
		}
	}
	raw, _ := ecf.Encode(map[string]any{"target": "a string"})
	e, _ := entity.NewEntity(TypeBundleLink, raw)
	if _, ok := readEntry(e); ok {
		t.Error("a link whose target is a text string read as a link entry")
	}
	good, _ := BundleFileData{Content: blob, Executable: true}.ToEntity()
	if be, ok := readEntry(good); !ok || !be.executable {
		t.Error("a well-formed executable entry did not read")
	}
}
