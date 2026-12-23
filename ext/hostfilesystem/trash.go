package hostfilesystem

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// EntityDirName is the directory at a root's top that holds the entity
// system's own state. It is not reserved as a whole: a project may keep its
// own files there (a .entity/build.toml), and they sync like any other.
const EntityDirName = ".entity"

// reservedLeaf is this extension's directory inside EntityDirName.
const reservedLeaf = "host-filesystem"

// ReservedDirName is the one directory a handler keeps a root's own state in,
// directly under the root (HOST-FILESYSTEM Am. 13 A13-1, as go proposes it
// moved under .entity/). A path with a .entity segment followed by a
// host-filesystem segment, at any depth and whoever wrote it, is on §8.4's
// list: no root serves it, no listing shows it, the watcher never reports it,
// and the reverse write never writes into it. Every host refuses the same
// name, so a directory one host served is safe for the next.
var ReservedDirName = filepath.Join(EntityDirName, reservedLeaf)

// RecoveryDirName is where a deletion that arrives from elsewhere moves the
// file (Am. 7 18.3's trash, A13-1), under ReservedDirName at the root's top.
// Inside the root, so the move is a rename on the same file system.
var RecoveryDirName = filepath.Join(ReservedDirName, "recovery")

// legacyTopNames are the directories go kept a root's state in before, each
// refused at the root's top only. legacyRecoveryDirs are the old trashes
// inside them, moved into RecoveryDirName when a writable root is mounted
// (migrateLegacyTrash), so a move that fails never serves deleted files as
// live ones.
var (
	legacyTopNames     = []string{".entity-trash", ".host-filesystem"}
	legacyRecoveryDirs = []string{".entity-trash", filepath.Join(".host-filesystem", "trash")}
)

func isLegacyTopName(name string) bool {
	for _, n := range legacyTopNames {
		if name == n {
			return true
		}
	}
	return false
}

// DefaultTrashRetention is how long a trashed file is kept (18.3: bounded,
// the owner's to configure; SetTrashRetention).
const DefaultTrashRetention = 30 * 24 * time.Hour

// SetTrashRetention sets how long a trashed file is kept. Zero or less keeps
// the default.
func (h *Handler) SetTrashRetention(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.trashRetention = d
}

func (h *Handler) retention() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.trashRetention <= 0 {
		return DefaultTrashRetention
	}
	return h.trashRetention
}

// isReserved reports whether path, at or beneath root, has a .entity segment
// followed by a host-filesystem segment at any depth (A13-1), or is under a
// legacy name at the root's top.
func isReserved(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return false
	}
	segs := strings.Split(rel, string(filepath.Separator))
	if isLegacyTopName(segs[0]) {
		return true
	}
	for i := 1; i < len(segs); i++ {
		if segs[i] == reservedLeaf && segs[i-1] == EntityDirName {
			return true
		}
	}
	return false
}

// migrateLegacyTrash moves a root's old trashes into RecoveryDirName, so the
// files they hold are kept, and a host that knows only the specified name
// never binds them as live. Each entry is its own {unix ms}-{random}
// directory, so entries already there never collide. A failure is logged and
// leaves the old trash where it is, still refused.
func (h *Handler) migrateLegacyTrash(fsRoot string) {
	for _, name := range legacyRecoveryDirs {
		h.migrateRecoveryDir(fsRoot, name)
	}
	_ = os.Remove(filepath.Join(fsRoot, ".host-filesystem")) // only if the move emptied it
}

func (h *Handler) migrateRecoveryDir(fsRoot, name string) {
	legacy := filepath.Join(fsRoot, name)
	info, err := os.Lstat(legacy)
	if err != nil || !info.IsDir() {
		return
	}
	recovery := filepath.Join(fsRoot, RecoveryDirName)
	if err := os.MkdirAll(recovery, 0o700); err != nil {
		h.logf("host-filesystem: old trash %s kept: %v", legacy, err)
		return
	}
	entries, err := os.ReadDir(legacy)
	if err != nil {
		h.logf("host-filesystem: old trash %s kept: %v", legacy, err)
		return
	}
	for _, e := range entries {
		dest := filepath.Join(recovery, e.Name())
		if _, err := os.Lstat(dest); err == nil {
			h.logf("host-filesystem: old trash entry %s kept: %s exists", e.Name(), dest)
			continue
		}
		if err := os.Rename(filepath.Join(legacy, e.Name()), dest); err != nil {
			h.logf("host-filesystem: old trash entry %s kept: %v", e.Name(), err)
		}
	}
	if err := os.Remove(legacy); err == nil {
		h.logf("host-filesystem: moved the old trash at %s to %s (A13-1)", legacy, recovery)
	}
}

// diskHoldsDeleted reports whether the disk at fsPath holds what the tree
// deleted there: the entity at previous (EXTENSION-SUBSCRIPTION §2's
// previous_hash), compared as the loop prevention compares (§5.3), under the
// entity's own chunking. A file by its blob, a link by its target. An entity
// this peer cannot read, or a kind it cannot compare, is a difference: the
// file is kept (18.3 fails closed).
func (h *Handler) diskHoldsDeleted(cs store.ContentStore, info os.FileInfo, fsPath string, previous hash.Hash) bool {
	if previous.IsZero() {
		return false
	}
	prev, ok := cs.Get(previous)
	if !ok {
		return false
	}
	be, ok := readEntry(prev)
	if !ok {
		return false
	}
	switch be.kind {
	case entryFile, entryLegacy:
		if !info.Mode().IsRegular() {
			return false
		}
		blobEnt, ok := cs.Get(be.content)
		if !ok || blobEnt.Type != types.TypeContentBlob {
			return false
		}
		blob, err := content.DecodeWellFormed(blobEnt)
		if err != nil {
			return false
		}
		size := blob.ChunkSize
		if size == 0 {
			size = types.DefaultChunkSize
		}
		got, err := h.currentDiskBlobHash(fsPath, blob.Chunking, size)
		return err == nil && got == be.content
	case entryLink:
		if info.Mode()&os.ModeSymlink == 0 {
			return false
		}
		target, err := os.Readlink(fsPath)
		return err == nil && target == string(be.target)
	}
	return false
}

// moveToTrash moves fsPath, a file or link at rel beneath the root, into
// the root's recovery directory, never unlinking it:
// .entity/host-filesystem/recovery/{unix ms}-{random}/{rel}.
// Entries older than the retention are removed first.
func (h *Handler) moveToTrash(root *RootMapping, rel, fsPath string) (string, error) {
	trash := filepath.Join(root.FSRoot, RecoveryDirName)
	h.pruneTrash(trash)
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dest := filepath.Join(trash, strconv.FormatInt(time.Now().UnixMilli(), 10)+"-"+hex.EncodeToString(b[:]), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(fsPath, dest); err != nil {
		return "", fmt.Errorf("move to trash: %w", err)
	}
	return dest, nil
}

// pruneTrash removes the trash's entries older than the retention. An entry
// whose name does not begin with a time is not this handler's and is left.
func (h *Handler) pruneTrash(trash string) {
	entries, err := os.ReadDir(trash)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-h.retention()).UnixMilli()
	for _, e := range entries {
		ms, _, ok := strings.Cut(e.Name(), "-")
		if !ok {
			continue
		}
		at, err := strconv.ParseInt(ms, 10, 64)
		if err != nil || at >= cutoff {
			continue
		}
		if err := os.RemoveAll(filepath.Join(trash, e.Name())); err != nil {
			h.logf("host-filesystem: trash prune %s: %v", e.Name(), err)
		}
	}
}
