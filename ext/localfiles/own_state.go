package localfiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// L-10 (the local/files v1.6 draft §11c, a security ruling): the peer's own
// state is never reached through a root. Its own state is every file and
// directory the peer reads or writes as itself — its key material, its store,
// its configuration — and the same for any other peer this host runs. A root
// may contain that state (a home directory, a data disk, the filesystem root),
// and then:
//
//   - a path that resolves to the state, or beneath it, is refused by every
//     operation exactly as a path outside the root is, with the same code and
//     the same message, so the refusal does not say where the state lives;
//   - a listing omits it and does not count it, and a watch never reports it;
//   - no root setting, include pattern or grant admits it.
//
// A peer that has not declared where its state lives configures no root
// (SetOwnState): it cannot tell which roots would contain it.

// ErrOwnStateUnknown refuses a root while the peer's own state is undeclared.
var ErrOwnStateUnknown = errors.New("local-files: the peer's own state is not declared (SetOwnState), so no root can be configured: a root could contain the peer's key material, store or configuration (local/files L-10)")

// SetOwnState declares where the peer's own state lives: each path is a file
// or directory the peer, or another peer this host runs, reads or writes as
// itself. Each is canonicalized (symlinks resolved where it exists), so a root
// that reaches it through a link is refused too. Called with no paths it
// declares that the peer keeps no state on disk. Roots already configured take
// the new declaration.
func (h *Handler) SetOwnState(paths ...string) error {
	canon := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		c, err := canonicalPath(p)
		if err != nil {
			return fmt.Errorf("local-files: declare own state %q: %w", p, err)
		}
		canon = append(canon, c)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ownState, h.ownStateKnown = canon, true
	for _, root := range h.roots {
		root.ownState = canon
	}
	return nil
}

// ownStateLocked is the declaration a new root carries, or ErrOwnStateUnknown.
// The caller holds h.mu.
func (h *Handler) ownStateLocked() ([]string, error) {
	if !h.ownStateKnown {
		return nil, ErrOwnStateUnknown
	}
	return h.ownState, nil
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

// isOwnState reports whether resolved, a canonical path, is one of the
// declared state paths or beneath one, compared on path components.
func isOwnState(ownState []string, resolved string) bool {
	for _, s := range ownState {
		if resolved == s || strings.HasPrefix(resolved, s+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// ownStateEntry reports whether the directory entry name in dir is the peer's
// own state or leads into it through a link. A listing and a walk skip such an
// entry. dir is canonicalized first: a root named through a link (on Fedora's
// atomic desktops /home is one) lists paths the declaration never spells.
func (root *RootMapping) ownStateEntry(dir, name string) bool {
	// The root's trash, at its top (TrashDirName): canonicalized only when
	// the name matches, so a walk pays nothing for it.
	if name == TrashDirName {
		if filepath.Clean(dir) == root.FSRoot {
			return true
		}
		if cd, err := canonicalPath(dir); err == nil {
			if cr, err := canonicalPath(root.FSRoot); err == nil && cd == cr {
				return true
			}
		}
	}
	if len(root.ownState) == 0 {
		return false
	}
	cdir, err := canonicalPath(dir)
	if err != nil {
		return true // cannot say: not shown
	}
	p := filepath.Join(cdir, name)
	if isOwnState(root.ownState, p) {
		return true
	}
	if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(p); err == nil && isOwnState(root.ownState, target) {
			return true
		}
	}
	return false
}

// skipOwnState is a walk's answer for the peer's own state: SkipDir for a
// state directory, nil for a state file, and ok false for anything else. A
// walk neither watches nor reports it (L-10).
func (root *RootMapping) skipOwnState(path string, info os.FileInfo) (error, bool) {
	if path == root.FSRoot || !root.ownStateEntry(filepath.Dir(path), filepath.Base(path)) {
		return nil, false
	}
	if info.IsDir() {
		return filepath.SkipDir, true
	}
	return nil, true
}
