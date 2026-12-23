package hostfilesystem

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"

	"github.com/fxamacker/cbor/v2"
)

// APP-CONVENTION-FILES Amendment 14 (A14-1): a person's file is bound as a
// file-bundle entry (APP-CONVENTION-FILE-BUNDLE §2), and app/files/file
// retires. The bridge binds these three wherever it binds, in a folder or
// not; the writer's declarations (A14-2) sit beside the entry, never in it.
const (
	TypeBundleFile      = "app/file-bundle/file"
	TypeBundleLink      = "app/file-bundle/link"
	TypeBundleDirectory = "app/file-bundle/directory"
	TypeDeclaration     = "app/files/declaration"
)

// BundleFileData is a file entry: its canonical blob, and whether it runs.
// Executable is written only when true (one encoding per state).
type BundleFileData struct {
	Content    hash.Hash `cbor:"content"`
	Executable bool      `cbor:"executable,omitempty"`
}

// BundleLinkData is a link entry: its target as the source holds it, never
// resolved or followed.
type BundleLinkData struct {
	Target []byte `cbor:"target"`
}

// BundleDirectoryData is an empty directory's entry, bound only at the path
// of an empty directory and never at a root.
type BundleDirectoryData struct{}

// DeclarationData is A14-2's writer's declaration, bound beside an entry at
// files/{id}/.folder/declared/{entry_hex}/{declaration_hex}.
type DeclarationData struct {
	MediaType  *string `cbor:"media_type,omitempty"`
	ModifiedAt *uint64 `cbor:"modified_at,omitempty"`
}

func (d BundleFileData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeBundleFile, cbor.RawMessage(raw))
}

func (d BundleLinkData) ToEntity() (entity.Entity, error) {
	if d.Target == nil {
		d.Target = []byte{}
	}
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeBundleLink, cbor.RawMessage(raw))
}

func (BundleDirectoryData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(map[string]any{})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeBundleDirectory, cbor.RawMessage(raw))
}

func (d DeclarationData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeDeclaration, cbor.RawMessage(raw))
}

var errNotAnEntry = errors.New("not a well-formed file-bundle entry")

// strictMembers decodes an entry's data as a map and refuses any member
// outside allowed (the bundle convention's W2: exactly the type's fields).
func strictMembers(data cbor.RawMessage, allowed ...string) (map[string]cbor.RawMessage, error) {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(data, &m); err != nil {
		return nil, errNotAnEntry
	}
	for k := range m {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("%w: member %q", errNotAnEntry, k)
		}
	}
	return m, nil
}

// BundleFileDataFromEntity decodes a file entry, refusing what W2 refuses:
// another member, a null, and executable written as anything but true.
func BundleFileDataFromEntity(e entity.Entity) (BundleFileData, error) {
	if err := requireType(e, TypeBundleFile); err != nil {
		return BundleFileData{}, err
	}
	m, err := strictMembers(e.Data, "content", "executable")
	if err != nil {
		return BundleFileData{}, err
	}
	var d BundleFileData
	raw, ok := m["content"]
	if !ok {
		return BundleFileData{}, fmt.Errorf("%w: no content", errNotAnEntry)
	}
	if err := ecf.Decode(raw, &d.Content); err != nil || d.Content.IsZero() {
		return BundleFileData{}, fmt.Errorf("%w: content is not a hash", errNotAnEntry)
	}
	if x, ok := m["executable"]; ok {
		// CBOR true is 0xf5; false, null and anything else are refused.
		if len(x) != 1 || x[0] != 0xf5 {
			return BundleFileData{}, fmt.Errorf("%w: executable is written only as true", errNotAnEntry)
		}
		d.Executable = true
	}
	return d, nil
}

// BundleLinkDataFromEntity decodes a link entry; its target is a byte string.
func BundleLinkDataFromEntity(e entity.Entity) (BundleLinkData, error) {
	if err := requireType(e, TypeBundleLink); err != nil {
		return BundleLinkData{}, err
	}
	m, err := strictMembers(e.Data, "target")
	if err != nil {
		return BundleLinkData{}, err
	}
	raw, ok := m["target"]
	if !ok {
		return BundleLinkData{}, fmt.Errorf("%w: no target", errNotAnEntry)
	}
	var d BundleLinkData
	if err := ecf.Decode(raw, &d.Target); err != nil {
		return BundleLinkData{}, fmt.Errorf("%w: target is not bytes", errNotAnEntry)
	}
	return d, nil
}

// entryKind is what a binding at a mounted path is, read type-first.
type entryKind int

const (
	entryNone   entryKind = iota
	entryFile             // app/file-bundle/file
	entryLink             // app/file-bundle/link
	entryDir              // app/file-bundle/directory
	entryLegacy           // app/files/file or a v1.5 host/filesystem/file: read, never bound
)

type boundEntry struct {
	kind       entryKind
	content    hash.Hash
	executable bool
	target     []byte
	legacy     *AppFileData // the pre-A14 record's declarations, carried once
}

// readEntry reads an entity as the entry a path binds. A pre-A14 record is
// read (a peer that has not built A14, or this peer's own records from
// before it) and is never bound by this handler.
func readEntry(e entity.Entity) (boundEntry, bool) {
	switch e.Type {
	case TypeBundleFile:
		d, err := BundleFileDataFromEntity(e)
		if err != nil {
			return boundEntry{}, false
		}
		return boundEntry{kind: entryFile, content: d.Content, executable: d.Executable}, true
	case TypeBundleLink:
		d, err := BundleLinkDataFromEntity(e)
		if err != nil {
			return boundEntry{}, false
		}
		return boundEntry{kind: entryLink, target: d.Target}, true
	case TypeBundleDirectory:
		if _, err := strictMembers(e.Data); err != nil {
			return boundEntry{}, false
		}
		return boundEntry{kind: entryDir}, true
	case TypeAppFile:
		d, err := AppFileDataFromEntity(e)
		if err != nil || d.Content.IsZero() {
			return boundEntry{}, false
		}
		return boundEntry{kind: entryLegacy, content: d.Content, legacy: &d}, true
	case TypeFile:
		d, err := FileDataFromEntity(e)
		if err != nil || d.Content.IsZero() {
			return boundEntry{}, false
		}
		return boundEntry{kind: entryLegacy, content: d.Content, legacy: &AppFileData{Content: d.Content, MediaType: d.MediaType, ModifiedAt: d.ModifiedAt}}, true
	}
	return boundEntry{}, false
}

// boundEntryAt is the entry bound at treePath, if the store holds it.
func boundEntryAt(cs store.ContentStore, li store.LocationIndex, treePath string) (boundEntry, hash.Hash, bool) {
	if cs == nil || li == nil {
		return boundEntry{}, hash.Hash{}, false
	}
	h, ok := li.Get(treePath)
	if !ok {
		return boundEntry{}, hash.Hash{}, false
	}
	e, ok := cs.Get(h)
	if !ok {
		return boundEntry{}, h, false
	}
	be, ok := readEntry(e)
	return be, h, ok
}

// --- A person's folder: its reserved names, and where a declaration goes ---

// personFolder splits a tree path inside a person's folder, files/{id}/,
// into the folder's prefix (in treePath's own form, relative or absolute)
// and the path below it. ok is false outside a folder.
func personFolder(treePath string) (folder, rest string, ok bool) {
	ns, bare := store.SplitNamespace(treePath)
	parts := strings.SplitN(bare, "/", 3)
	if len(parts) < 3 || parts[0] != "files" || parts[1] == "" {
		return "", "", false
	}
	folder = "files/" + parts[1] + "/"
	if ns != "" {
		folder = store.QualifyPath(ns, folder)
	}
	return folder, parts[2], true
}

// reservedInFolder is F-1 as A14-2 widens it, with REVISION DRAFT 2 R-4's
// rule record: nothing at or below files/{id}/.folder is a file, and a
// .merge-rule at a folder's top is the folder's rule record. The bridge
// never indexes either from a disk, never writes either to one, and read,
// write and delete refuse them.
func reservedInFolder(treePath string) bool {
	_, rest, ok := personFolder(treePath)
	if !ok {
		return false
	}
	return rest == ".folder" || strings.HasPrefix(rest, ".folder/") || rest == ".merge-rule"
}

// floorFormat is the floor content-hash format, in which A14-2's keys are
// derived to meet (the bundle convention's §2.3 {name_hex}).
const floorFormat = hash.AlgorithmSHA256

// floorHex is a hash's floor-format hex with the format code, 66 digits.
func floorHex(h hash.Hash) string { return hex.EncodeToString(h.Bytes()) }

// floorEntryHash is a file entry's hash in the floor format. On a floor-home
// peer it is the entry's own hash; on any other, the blob is re-derived from
// the file's bytes, read from fsPath, and stored nowhere.
func floorEntryHash(entryEnt entity.Entity, d BundleFileData, fsPath string) (hash.Hash, error) {
	if entryEnt.ContentHash.Algorithm == floorFormat {
		return entryEnt.ContentHash, nil
	}
	data, err := os.ReadFile(fsPath)
	if err != nil {
		return hash.Hash{}, err
	}
	fb, err := content.CanonicalBlobHashIn(floorFormat, data)
	if err != nil {
		return hash.Hash{}, err
	}
	raw, err := ecf.Encode(BundleFileData{Content: fb, Executable: d.Executable})
	if err != nil {
		return hash.Hash{}, err
	}
	return hash.ComputeFormat(floorFormat, TypeBundleFile, raw)
}

// declarationPrefix is where the declarations of the entry whose floor hash
// is entryFloor sit, for a file at treePath. ok is false outside a folder:
// there the time has no home and is not written (A14-7).
func declarationPrefix(treePath string, entryFloor hash.Hash) (string, bool) {
	folder, _, ok := personFolder(treePath)
	if !ok {
		return "", false
	}
	return folder + ".folder/declared/" + floorHex(entryFloor) + "/", true
}

// declarationTarget is one declaration's full path and entity, for a file
// entry at treePath. The second key is the declaration's own floor hash, so
// two writers of one entry never bind one path.
func declarationTarget(treePath string, entryFloor hash.Hash, decl DeclarationData) (string, entity.Entity, bool, error) {
	prefix, ok := declarationPrefix(treePath, entryFloor)
	if !ok {
		return "", entity.Entity{}, false, nil
	}
	de, err := decl.ToEntity()
	if err != nil {
		return "", entity.Entity{}, false, err
	}
	raw, err := ecf.Encode(decl)
	if err != nil {
		return "", entity.Entity{}, false, err
	}
	df, err := hash.ComputeFormat(floorFormat, TypeDeclaration, raw)
	if err != nil {
		return "", entity.Entity{}, false, err
	}
	return prefix + floorHex(df), de, true, nil
}

// --- The executable flag: a probed mount and a fresh stat ---

// ownerExecutable is the bundle convention's §3.1: executable if and only if
// the owner-execute bit is set.
func ownerExecutable(info os.FileInfo) bool { return info.Mode().Perm()&0o100 != 0 }

// fileMode is the mode a reverse write leaves a file with: base (the
// replaced file's, or the default) with the entry's flag applied. Setting the
// flag adds execute wherever read is set; clearing it removes every execute
// bit. Every other bit stays the bridge's.
func fileMode(base os.FileMode, executable bool) os.FileMode {
	base = base.Perm()
	if executable {
		return base | 0o100 | (base&0o044)>>2
	}
	return base &^ 0o111
}
