package hostfilesystem

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/store"
)

// RootMapping represents an active filesystem root mapped into the entity tree.
type RootMapping struct {
	Name               string
	Prefix             string // Tree prefix, host/filesystem/{Name}/ by construction (§2.5)
	FSRoot             string // Filesystem root (absolute, cleaned)
	ReadOnly           bool
	Exclude            []string // Glob patterns to exclude (applies to files and dirs)
	Include            []string // Glob patterns to include — empty means all (applies to files only)
	PublishDescriptors bool     // DOMAIN-LOCAL-FILES v1.3 §10.5 V3: publish system/content/descriptor entities on read

	// exclusions is the operator's list (§8.4), never served through this
	// root whatever it contains. Set from the handler's declaration.
	exclusions exclusions

	// nameTab is §8.5a's record for this root (names.go), made on first use.
	namesOnce sync.Once
	nameTab   *nameTable
}

// AddRoot adds a root mapping and stores the config entity in the tree.
func (h *Handler) AddRoot(name string, cfg RootConfigData, cs store.ContentStore, li store.LocationIndex) error {
	if err := ValidRootName(name); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(cfg.FilesystemRoot)
	if err != nil {
		return fmt.Errorf("resolve filesystem root: %w", err)
	}
	prefix := RootPrefix(name)
	if !cfg.ReadOnly { // a read-only root is never written, so it keeps the legacy trash, refused
		h.migrateLegacyTrash(absRoot)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	ex, err := h.exclusionsLocked()
	if err != nil {
		return err
	}

	h.roots[name] = &RootMapping{
		exclusions:         ex,
		Name:               name,
		Prefix:             prefix,
		FSRoot:             absRoot,
		ReadOnly:           cfg.ReadOnly,
		Exclude:            cfg.Exclude,
		Include:            cfg.Include,
		PublishDescriptors: cfg.PublishDescriptors,
	}

	// Store config entity in the tree.
	configEntity, err := cfg.ToEntity()
	if err != nil {
		return fmt.Errorf("create config entity: %w", err)
	}
	eh, err := cs.Put(configEntity)
	if err != nil {
		return fmt.Errorf("store config entity: %w", err)
	}
	if err := li.Set(configPathPrefix+name, eh); err != nil {
		return fmt.Errorf("bind config entity: %w", err)
	}

	// Am. 7 18.1: writing a root's configuration records the identity of
	// the directory at its path anew.
	if err := recordRootIdentity(cs, li, name, absRoot); err != nil {
		return fmt.Errorf("record root identity: %w", err)
	}
	return nil
}

// RootPrefix is a root's tree prefix, by construction (§2.5, §8.1).
func RootPrefix(name string) string { return handlerPattern + "/" + name + "/" }

// ValidRootName is §2.5's rule for a root's name: one path segment,
// lowercase, not a pattern (Am. 3 14.3: the peer-id clause is withdrawn; a
// root name never sits in a path's peer segment). A name that breaks it is
// not configured, and every operation under it answers 404
// root_mapping_not_found (HFS-5).
func ValidRootName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return fmt.Errorf("root name %q: not a path segment (§2.5)", name)
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("root name %q: one path segment only (§2.5)", name)
	case name != strings.ToLower(name):
		return fmt.Errorf("root name %q: must be lowercase (§2.5)", name)
	case strings.ContainsAny(name, "*?[]"):
		return fmt.Errorf("root name %q: a name, never a pattern (§2.5)", name)
	}
	return nil
}

// absoluteUnder is p in canonical absolute form, /{local}/rest (invariant 4):
// a relative path names the local peer's tree. It qualifies and nothing more;
// with no local peer known it returns p unchanged.
func absoluteUnder(local, p string) string {
	if local == "" || strings.HasPrefix(p, "/") {
		return p
	}
	return store.QualifyPath(local, p)
}

// below is treePath's path under root's prefix, both sides read in canonical
// absolute form under local, and whether it is under it at all. The prefix
// ends in "/", so the match is on components (LOCAL-FILES §8.1). A prefix is
// stored as it was registered, relative or absolute, and a handler
// sub-dispatch passes a relative target while a top-level dispatch passes an
// absolute one: compared verbatim, a mount was reachable from one road and
// 404 root_mapping_not_found from the other (workbench §2.2, arch A-28i-3).
func (root *RootMapping) below(local, treePath string) (string, bool) {
	prefix := absoluteUnder(local, root.Prefix)
	p := absoluteUnder(local, treePath)
	if !strings.HasPrefix(p, prefix) {
		return "", false
	}
	return p[len(prefix):], true
}

// findRootMapping is §8.1's lookup: the root is the first segment under
// host/filesystem/, read in canonical absolute form under local. One lookup,
// no prefix search: roots cannot overlap.
func (h *Handler) findRootMapping(treePath, local string) *RootMapping {
	p := absoluteUnder(local, treePath)
	if local != "" {
		rest, ok := strings.CutPrefix(p, "/"+local+"/")
		if !ok {
			return nil
		}
		p = rest
	}
	rest, ok := strings.CutPrefix(p, handlerPattern+"/")
	if !ok {
		return nil
	}
	name, _, _ := strings.Cut(rest, "/")
	root := h.roots[name]
	if root == nil {
		return nil
	}
	if _, under := root.below(local, treePath); !under {
		return nil
	}
	return root
}

// resolveFSPath resolves a tree path to a filesystem path within the given
// root, reading both in canonical absolute form under local (below).
// Returns (fsPath, relativePath, error). Returns error on path traversal.
func resolveFSPath(root *RootMapping, local, treePath string) (string, string, error) {
	relativePath, ok := root.below(local, treePath)
	if !ok {
		return "", "", fmt.Errorf("path %q is not under root %q (prefix %q)", treePath, root.Name, root.Prefix)
	}
	// §8.5a: a name is bound NFC, and resolves to the disk entry holding it.
	if !isNFC(relativePath) {
		return "", "", fmt.Errorf("%w: %q", errNameNotNFC, treePath)
	}
	diskRelative, err := root.diskRel(relativePath)
	if err != nil {
		return "", "", fmt.Errorf("%w: %q", err, treePath)
	}
	fsPath := filepath.Join(root.FSRoot, diskRelative)
	if err := enforceContainment(root, fsPath, treePath); err != nil {
		return "", "", err
	}
	return fsPath, relativePath, nil
}

// enforceContainment applies BOTH §8.3 defenses to a filesystem path already
// joined under root.FSRoot: parent-traversal (canonicalize the parent and
// require it under the canonical root) and leaf-symlink (Lstat the leaf and
// refuse a symlink).
//
// It exists as its own function because DOMAIN-LOCAL-FILES §8.3 requires both
// defenses at EVERY path-resolving callsite, and the watcher's debounce-flush
// ingest — one of the six the spec enumerates by name — applied only the leaf
// half. It joined its path bare and Lstat'ed the leaf, which refuses a
// symlinked FILE but not a symlinked PARENT DIRECTORY: a file appearing under
// a planted directory symlink Lstats as an ordinary file, so the watcher would
// ingest content from outside the root into the content store and the tree and
// propagate it cross-peer. That is the publishing direction of the same defect
// meta found on `list`, and it is worse than the reading one.
//
// `label` is what appears in the error — a tree path on the EXECUTE side, a
// relative path on the watcher side.
func enforceContainment(root *RootMapping, fsPath, label string) error {
	resolvedPath, err := parentContained(root, fsPath, label)
	if err != nil {
		return err
	}
	return refuseLeafSymlink(resolvedPath, label)
}

// resolveFSPathNoFollow is resolveFSPath for a caller that acts on the leaf
// itself and never through it: the bridge indexing a link as written, and the
// reverse write replacing or removing whatever sits at the leaf (a rename and
// an unlink act on the directory entry, never its target). Parent containment
// is applied in full; a leaf symlink is not refused, because nothing here
// follows it (FILES A14-1: a link is stored as written, never followed).
func resolveFSPathNoFollow(root *RootMapping, local, treePath string) (string, string, error) {
	relativePath, ok := root.below(local, treePath)
	if !ok {
		return "", "", fmt.Errorf("path %q is not under root %q (prefix %q)", treePath, root.Name, root.Prefix)
	}
	// §8.5a: a name is bound NFC, and resolves to the disk entry holding it.
	if !isNFC(relativePath) {
		return "", "", fmt.Errorf("%w: %q", errNameNotNFC, treePath)
	}
	diskRelative, err := root.diskRel(relativePath)
	if err != nil {
		return "", "", fmt.Errorf("%w: %q", err, treePath)
	}
	fsPath := filepath.Join(root.FSRoot, diskRelative)
	if _, err := parentContained(root, fsPath, treePath); err != nil {
		return "", "", err
	}
	return fsPath, relativePath, nil
}

// parentContained is §8.3's parent-traversal defense: the canonical parent of
// fsPath lies under the canonical root. It returns the leaf joined under the
// canonical parent.
func parentContained(root *RootMapping, fsPath, label string) (string, error) {
	// Path traversal prevention: resolve symlinks and verify containment.
	canonical, err := filepath.EvalSymlinks(root.FSRoot)
	if err != nil {
		// If root doesn't exist yet, use Abs instead.
		canonical, err = filepath.Abs(root.FSRoot)
		if err != nil {
			return "", fmt.Errorf("resolve root: %w", err)
		}
	}

	// The root itself is its canonical form: joining its own last component
	// unresolved refused a root named by a link (a symlinked directory
	// mounted directly) at its top.
	if filepath.Clean(fsPath) == filepath.Clean(root.FSRoot) {
		return canonical, nil
	}

	// For the target path, we resolve the parent (file may not exist yet).
	parentDir := filepath.Dir(fsPath)
	canonicalParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		// Parent may not exist either (e.g., create_dirs). Check what we can.
		canonicalParent, err = filepath.Abs(parentDir)
		if err != nil {
			return "", fmt.Errorf("resolve path: %w", err)
		}
	}
	resolvedPath := filepath.Join(canonicalParent, filepath.Base(fsPath))

	// The containment comparison is on PATH COMPONENTS, not on the string.
	// A bare HasPrefix admits any sibling whose name merely extends the
	// root's — root "/srv/peerroot" would contain "/srv/peerroot-backup",
	// because the prefix matches mid-component. That is reachable two ways
	// with every other defense satisfied: a symlink planted inside the root
	// pointing at the sibling (all components resolve, the leaf is an
	// ordinary file), or a bare `../peerroot-backup/x` join. Require either
	// exact equality with the root or a separator at the boundary.
	if resolvedPath != canonical && !strings.HasPrefix(resolvedPath, canonical+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal rejected: %q escapes root %q", label, root.FSRoot)
	}
	// §8.4: what the operator listed is outside every root, whatever the
	// root contains, and is refused in the same words, so the refusal does
	// not say where the listed thing is.
	if root.exclusions.excludes(canonical, resolvedPath) {
		return "", fmt.Errorf("path traversal rejected: %q escapes root %q", label, root.FSRoot)
	}
	return resolvedPath, nil
}

// refuseLeafSymlink is §8.3's leaf-symlink defense.
func refuseLeafSymlink(resolvedPath, label string) error {
	// Leaf-symlink rejection. The EvalSymlinks(parentDir) above defends
	// against parent-component escape; the leaf basename is joined
	// unresolved (the leaf may not exist yet on writes), which leaves a
	// hole if the leaf itself is a symlink pointing outside the root.
	// Lstat the leaf — if it exists and is a symlink, refuse. The leaf
	// not existing is fine (atomic-rename replaces the directory entry
	// rather than following it). Convergent fix with Rust C-1 + Python
	// F-4. A narrow TOCTOU race remains between this check and the
	// subsequent open; kernel-enforced defense via O_NOFOLLOW /
	// openat2(RESOLVE_BENEATH) is RECOMMENDED for production deployments.
	if info, lerr := os.Lstat(resolvedPath); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path traversal rejected: leaf symlink at %q refused", label)
		}
	}

	return nil
}

// matchesExclude checks if a filename matches any of the exclude glob patterns.
func matchesExclude(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, name); matched {
			return true
		}
	}
	return false
}

// matchesInclude checks if a filename passes the include glob filter.
// Empty include = no positive filter (everything passes). Non-empty
// include = name must match at least one pattern.
func matchesInclude(name string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, name); matched {
			return true
		}
	}
	return false
}

// fileSkipped is the canonical "should this filename be ignored?"
// check, combining exclude + include. Use this for FILES; for
// directories, only matchesExclude applies (include never gates
// recursion).
func fileSkipped(name string, exclude, include []string) bool {
	if matchesExclude(name, exclude) {
		return true
	}
	if !matchesInclude(name, include) {
		return true
	}
	return false
}

// contentNamespace is the system/content namespace this handler persists
// blobs and chunks through (DOMAIN-LOCAL-FILES §4 grants: system/content
// ingest/get on `system/content`). A content-mode write admits a named blob
// that is bound here (A-67 §15.5; core -L Amendment 5 item 3).
const contentNamespace = "system/content"
