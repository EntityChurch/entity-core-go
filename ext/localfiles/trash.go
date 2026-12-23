package localfiles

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

// TrashDirName is the directory at the top of each root where a deletion that
// arrives from elsewhere moves the file: HOST-FILESYSTEM Am. 7 18.3, ported to
// this frozen copy because it still runs (arch -14-g G-14g-4; workbench-go
// embeds it). DOMAIN-LOCAL-FILES itself stays frozen. It is
// this peer's own state (L-10): no root serves it, no listing shows it, the watcher
// never reports it, and the reverse write never writes into it. Inside the
// root, so the move is a rename on the same file system, as Syncthing's
// .stversions is.
const TrashDirName = ".entity-trash"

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

// isTrash reports whether path, at or beneath root, is the root's trash or
// inside it.
func isTrash(root, path string) bool {
	t := filepath.Join(root, TrashDirName)
	return path == t || strings.HasPrefix(path, t+string(filepath.Separator))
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
// the root's trash, never unlinking it: .entity-trash/{unix ms}-{random}/{rel}.
// Entries older than the retention are removed first.
func (h *Handler) moveToTrash(root *RootMapping, rel, fsPath string) (string, error) {
	trash := filepath.Join(root.FSRoot, TrashDirName)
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
			h.logf("localfiles: trash prune %s: %v", e.Name(), err)
		}
	}
}
