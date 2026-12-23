package hostfilesystem

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The operator's exclusion list (§8.4 as Am. 3 14.2 has it): what no root
// serves. Its contents are whoever configures the peer's, never this
// extension's. An entry is a path (it holds a separator: a file or directory,
// and everything beneath it) or a name pattern (no separator: matched, with
// filepath.Match, against every component of a path beneath a root, so
// `.ssh` or `*.pem` is refused at any depth).
//
//   - a path that resolves to an excluded path or beneath it, or that passes
//     through a component an excluded name matches, is refused by every
//     operation exactly as a path outside the root is, with the same code and
//     the same message, so the refusal does not say where the listed thing is;
//   - a listing omits it and does not count it, a watch never reports it, and
//     the reverse write never writes it.
//
// The list is local configuration, not a root-config field. A peer whose
// roots can contain its own state (its key material, store, configuration)
// lists it; entity-peer offers that as a ready entry, on by default.
//
// The list must be declared before a root is configured, even as empty
// (SetExclusions()): an embedder that never wires it is refused, never
// served everything by omission.

// ErrExclusionsUndeclared refuses a root while the exclusion list is undeclared.
var ErrExclusionsUndeclared = errors.New("host-filesystem: the exclusion list is not declared (SetExclusions), so no root can be configured; declare it, empty if nothing is to be kept out (§8.4)")

// exclusions is the operator's list, read: paths canonical, names as written.
type exclusions struct {
	paths []string
	names []string
}

// SetExclusions declares the operator's exclusion list. Each path entry is
// canonicalized (symlinks resolved where it exists), so a root that reaches
// it through a link is refused too. Called with no entries it declares that
// nothing is kept out. Roots already configured take the new list.
func (h *Handler) SetExclusions(entries ...string) error {
	var ex exclusions
	for _, e := range entries {
		switch {
		case e == "":
			continue
		case strings.ContainsRune(e, filepath.Separator) || strings.ContainsRune(e, '/'):
			c, err := canonicalPath(e)
			if err != nil {
				return fmt.Errorf("host-filesystem: exclude %q: %w", e, err)
			}
			ex.paths = append(ex.paths, c)
		default:
			if _, err := filepath.Match(e, ""); err != nil {
				return fmt.Errorf("host-filesystem: exclude %q: %w", e, err)
			}
			ex.names = append(ex.names, e)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.exclusions, h.exclusionsKnown = ex, true
	for _, root := range h.roots {
		root.exclusions = ex
	}
	return nil
}

// exclusionsLocked is the list a new root carries, or ErrExclusionsUndeclared.
// The caller holds h.mu.
func (h *Handler) exclusionsLocked() (exclusions, error) {
	if !h.exclusionsKnown {
		return exclusions{}, ErrExclusionsUndeclared
	}
	return h.exclusions, nil
}

// canonicalPath is p absolute and cleaned, with every symlink in the longest
// existing prefix resolved. The rest, which does not exist yet, is joined as
// written.
func canonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for cur := abs; ; {
		if c, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(c, rest), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// excludesPath reports whether resolved, a canonical path, is a listed path
// or beneath one, compared on path components.
func (ex exclusions) excludesPath(resolved string) bool {
	for _, s := range ex.paths {
		if resolved == s || strings.HasPrefix(resolved, s+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// excludesName reports whether a listed name pattern matches name.
func (ex exclusions) excludesName(name string) bool {
	for _, pat := range ex.names {
		if ok, _ := filepath.Match(pat, name); ok {
			return true
		}
	}
	return false
}

// excludes reports whether resolved, canonical and at or beneath root, is
// kept out: a listed path, or a component beneath root a listed name matches.
func (ex exclusions) excludes(root, resolved string) bool {
	if isReserved(root, resolved) { // a root's own state, any host's, at any depth (A13-1)
		return true
	}
	if ex.excludesPath(resolved) {
		return true
	}
	if len(ex.names) == 0 {
		return false
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == "." {
		return false
	}
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		if ex.excludesName(c) {
			return true
		}
	}
	return false
}

// excludedEntry reports whether the directory entry name in dir is kept out,
// or leads into a listed path through a link. A listing and a walk skip such
// an entry. dir is canonicalized first: a root named through a link (on
// Fedora's atomic desktops /home is one) lists paths the list never spells.
func (root *RootMapping) excludedEntry(dir, name string) bool {
	// A root's own state, at any depth and whoever wrote it (A13-1).
	if name == reservedLeaf && filepath.Base(dir) == EntityDirName && filepath.Clean(dir) != root.FSRoot {
		return true
	}
	// The legacy names, at the root's top only: canonicalized only when the
	// name matches, so a walk pays nothing for them.
	if isLegacyTopName(name) {
		if filepath.Clean(dir) == root.FSRoot {
			return true
		}
		if cd, err := canonicalPath(dir); err == nil {
			if cr, err := canonicalPath(root.FSRoot); err == nil && cd == cr {
				return true
			}
		}
	}
	ex := root.exclusions
	if len(ex.paths) == 0 && len(ex.names) == 0 {
		return false
	}
	if ex.excludesName(name) {
		return true
	}
	if len(ex.paths) == 0 {
		return false
	}
	cdir, err := canonicalPath(dir)
	if err != nil {
		return true // cannot say: not shown
	}
	p := filepath.Join(cdir, name)
	if ex.excludesPath(p) {
		return true
	}
	if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(p); err == nil && ex.excludesPath(target) {
			return true
		}
	}
	return false
}

// skipExcluded is a walk's answer for a kept-out entry: SkipDir for a
// directory, nil for a file, and ok false for anything else. A walk neither
// watches nor reports it.
func (root *RootMapping) skipExcluded(path string, info os.FileInfo) (error, bool) {
	if path == root.FSRoot || !root.excludedEntry(filepath.Dir(path), filepath.Base(path)) {
		return nil, false
	}
	if info.IsDir() {
		return filepath.SkipDir, true
	}
	return nil, true
}
