package hostfilesystem

import (
	"os"
	"path/filepath"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// binder is the road one producer binds through. Every road that binds from
// a disk — the watcher's seed, events and rescan, and read and write — binds
// the same entries the same way (FILES A14-1, A14-3); only who writes
// differs: the watcher's own-code index, or an operation's handler context.
// Reads are of durable state (R-1's request overlay is not read as bound).
type binder struct {
	cs     store.ContentStore
	li     store.LocationIndex
	put    func(entity.Entity) (hash.Hash, error)
	set    func(path string, h hash.Hash) error
	remove func(path string) error
}

// hctxBinder binds through an operation's handler context, so the tree's own
// effects run for each write.
func hctxBinder(hctx *handler.HandlerContext, operation string) binder {
	return binder{
		cs:  store.DurableContent(hctx.Store),
		li:  store.DurableIndex(hctx.LocationIndex),
		put: hctx.Store.Put,
		set: func(p string, h hash.Hash) error {
			_, err := hctx.TreeSet(p, h, operation)
			return err
		},
		remove: func(p string) error {
			_, _, _, err := hctx.TreeRemove(p, operation)
			return err
		},
	}
}

// fileSource is what a producer knows of a regular file it is binding.
type fileSource struct {
	treePath string
	fsPath   string
	// unchanged is L-2 / F-3 for the bytes alone: they are the content the
	// bound entry names, under that blob's own chunking.
	unchanged bool
	// blob builds (or returns) the canonical blob of the file's bytes (W6).
	// It is called only when an entry is written.
	blob func() (hash.Hash, error)
	// declared is what the writer declares (A14-2): the caller's media type
	// and the writer's time. A bridge indexing a disk-only file declares the
	// disk's time, once, and never a guessed media type.
	declared DeclarationData
}

// flagFor is the executable flag a producer binds (the bundle convention's
// §3; FILES A14-7): the owner-execute bit by a fresh stat where the file
// system was probed and keeps modes, and otherwise the bound entry's flag,
// whether or not the content changed. A root this handler may not write is
// a mount it cannot probe.
func flagFor(probe *modeProbe, root *RootMapping, fsPath string, info os.FileInfo, bound boundEntry, hasBound bool) bool {
	if !root.ReadOnly && probe.keepsModes(filepath.Dir(fsPath)) {
		return ownerExecutable(info)
	}
	return hasBound && bound.kind == entryFile && bound.executable
}

// bindFile binds a regular file's entry (A14-1) unless the entry already
// bound there is the one it would bind (F-3: the comparison is over the
// whole entry, so a flag-only change IS a write and a re-save is not). It
// writes the declaration beside a new entry, once per entry, inside a
// person's folder only. It reports whether it bound anything.
func bindFile(b binder, probe *modeProbe, root *RootMapping, src fileSource) (bool, error) {
	info, err := os.Lstat(src.fsPath)
	if err != nil {
		return false, err
	}
	bound, boundHash, hasBound := boundEntryAt(b.cs, b.li, src.treePath)
	exec := flagFor(probe, root, src.fsPath, info, bound, hasBound)
	if src.unchanged && hasBound && bound.kind == entryFile && bound.executable == exec {
		return false, nil
	}
	blob, err := src.blob()
	if err != nil {
		return false, err
	}
	d := BundleFileData{Content: blob, Executable: exec}
	ent, err := d.ToEntity()
	if err != nil {
		return false, err
	}
	if hasBound && boundHash == ent.ContentHash {
		return false, nil
	}
	h, err := b.put(ent)
	if err != nil {
		return false, err
	}
	if err := b.set(src.treePath, h); err != nil {
		return false, err
	}
	unbindFilledDirs(b, root, src.treePath)

	// A record bound before A14 carries its writer's declarations; the
	// entry that replaces it carries them beside it, once.
	decl := src.declared
	if src.unchanged && hasBound && bound.kind == entryLegacy && bound.legacy != nil {
		decl = DeclarationData{MediaType: bound.legacy.MediaType, ModifiedAt: bound.legacy.ModifiedAt}
	}
	if err := declareBeside(b, src.treePath, src.fsPath, ent, d, decl); err != nil {
		return true, err
	}
	return true, nil
}

// declareBeside binds A14-2's declaration for a file entry, at
// files/{id}/.folder/declared/{entry_hex}/{declaration_hex}. Nothing is
// written outside a folder, for a declaration with nothing in it, or for an
// entry that already has one (F-3: a writer whose entry already has a
// declaration adds none).
func declareBeside(b binder, treePath, fsPath string, ent entity.Entity, d BundleFileData, decl DeclarationData) error {
	if decl.MediaType == nil && decl.ModifiedAt == nil {
		return nil
	}
	if _, _, ok := personFolder(treePath); !ok {
		return nil
	}
	entryFloor, err := floorEntryHash(ent, d, fsPath)
	if err != nil {
		return err
	}
	prefix, _ := declarationPrefix(treePath, entryFloor)
	if b.li != nil && b.li.LenPrefix(prefix) > 0 {
		return nil
	}
	path, de, ok, err := declarationTarget(treePath, entryFloor, decl)
	if err != nil || !ok {
		return err
	}
	dh, err := b.put(de)
	if err != nil {
		return err
	}
	return b.set(path, dh)
}

// bindLink binds a link as written (A14-1): its target, never followed.
func bindLink(b binder, root *RootMapping, treePath string, target []byte) (bool, error) {
	ent, err := BundleLinkData{Target: target}.ToEntity()
	if err != nil {
		return false, err
	}
	if h, ok := b.li.Get(treePath); ok && h == ent.ContentHash {
		return false, nil
	}
	h, err := b.put(ent)
	if err != nil {
		return false, err
	}
	if err := b.set(treePath, h); err != nil {
		return false, err
	}
	unbindFilledDirs(b, root, treePath)
	return true, nil
}

// bindEmptyDir binds a directory entry at the path of an empty directory,
// never at a root (W4).
func bindEmptyDir(b binder, root *RootMapping, treePath string) (bool, error) {
	ent, err := BundleDirectoryData{}.ToEntity()
	if err != nil {
		return false, err
	}
	if h, ok := b.li.Get(treePath); ok && h == ent.ContentHash {
		return false, nil
	}
	h, err := b.put(ent)
	if err != nil {
		return false, err
	}
	if err := b.set(treePath, h); err != nil {
		return false, err
	}
	unbindFilledDirs(b, root, treePath)
	return true, nil
}

// unbindFilledDirs removes the directory entry bound at any ancestor of
// treePath inside root: a directory with a path bound below it is no longer
// empty, so a producer does not bind it (the bundle convention's §2).
func unbindFilledDirs(b binder, root *RootMapping, treePath string) {
	dir := treePath
	for {
		i := strings.LastIndexByte(dir, '/')
		if i <= 0 {
			return
		}
		dir = dir[:i]
		if !underPrefix(dir, root.Prefix) {
			return
		}
		if be, _, ok := boundEntryAt(b.cs, b.li, dir); ok && be.kind == entryDir {
			_ = b.remove(dir)
		}
	}
}

// underPrefix reports whether p lies strictly below prefix (which ends in
// "/"), comparing the bare paths so a relative prefix and an absolute path
// (or the other way) agree.
func underPrefix(p, prefix string) bool {
	_, bp := store.SplitNamespace(p)
	_, bpre := store.SplitNamespace(prefix)
	return strings.HasPrefix(bp+"/", bpre) && len(bp)+1 > len(bpre)
}

// dirIsEmpty reports whether a directory holds nothing the bridge would
// index: nothing at all, or only names the root's filters skip.
func dirIsEmpty(root *RootMapping, fsPath string) bool {
	entries, err := os.ReadDir(fsPath)
	if err != nil {
		return false
	}
	for _, e := range entries {
		// A root's own state (A14-1) is the host's: a .entity/ that holds it
		// is not empty, so it is never bound as an empty directory for every
		// replica to make, and never removed as one.
		if e.Name() == reservedLeaf && filepath.Base(fsPath) == EntityDirName && filepath.Clean(fsPath) != root.FSRoot {
			return false
		}
		// §8.4: a listed path or name is not there to a reader.
		if root.excludedEntry(fsPath, e.Name()) {
			continue
		}
		if isModeProbe(e.Name()) || matchesExclude(e.Name(), root.Exclude) {
			continue
		}
		if !e.IsDir() && !matchesInclude(e.Name(), root.Include) {
			continue
		}
		return false
	}
	return true
}
