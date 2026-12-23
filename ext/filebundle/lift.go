package filebundle

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// Bundle is a produced file bundle: its name, its entries, and §3.2's report.
type Bundle struct {
	Name    hash.Hash
	Entries Entries
	// Report lists, per path, what the production dropped, refused or lowered,
	// and where a flag came from when it was not a fresh stat. Empty means the
	// production was lossless (§3.2).
	Report []string
}

// Lossless reports whether the production's report is empty (§3.2).
func (b Bundle) Lossless() bool { return len(b.Report) == 0 }

// Modes is what a probe found about a file system's modes (§3's first row:
// git's core.fileMode probe: set the bit, re-read it, clear it, re-read it).
type Modes uint8

const (
	// ModesKept: the probe set and cleared the owner-execute bit and read
	// both back. `executable` is a fresh stat's owner-execute bit (§3.1).
	ModesKept Modes = iota + 1
	// ModesNotKept: the file system did not keep the bit (FAT, many network
	// and sync mounts). §3's second row: the flag comes from the parent
	// bundle; with none, it is not set and the path is reported flag unknown.
	ModesNotKept
	// ModesUnprobed: the probe could not run (a read-only directory). The
	// flag is read from the stat and the report says the modes were not
	// probed. O16 is open; this is rust's reading (core-rust
	// bindings/sdk-conventions/workload/src/bundle.rs, probe_modes).
	ModesUnprobed
)

// ProbeModes runs §3's probe in dir and appends to report when it cannot.
func ProbeModes(dir string, report *[]string) Modes {
	probe := filepath.Join(dir, fmt.Sprintf(".entity-bundle-mode-probe-%d-%d", os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		*report = append(*report, fmt.Sprintf("%s: modes not probed (%v); executable read from the stat", dir, err))
		return ModesUnprobed
	}
	f.Close()
	defer os.Remove(probe)
	kept := func() (bool, error) {
		if err := os.Chmod(probe, 0o744); err != nil {
			return false, err
		}
		fi, err := os.Lstat(probe)
		if err != nil {
			return false, err
		}
		set := fi.Mode().Perm()&0o100 != 0
		if err := os.Chmod(probe, 0o644); err != nil {
			return false, err
		}
		if fi, err = os.Lstat(probe); err != nil {
			return false, err
		}
		return set && fi.Mode().Perm()&0o100 == 0, nil
	}
	ok, err := kept()
	switch {
	case err != nil:
		*report = append(*report, fmt.Sprintf("%s: modes not probed (%v); executable read from the stat", dir, err))
		return ModesUnprobed
	case ok:
		return ModesKept
	default:
		return ModesNotKept
	}
}

// Sink receives every entity a production makes that a holder must keep:
// chunks, blobs and trie nodes, each in the floor format. A store, usually.
type Sink interface {
	Put(e entity.Entity) (hash.Hash, error)
}

var _ Sink = (store.ContentStore)(nil)

// LiftDir produces a file bundle from the directory dir as it is on disk now
// (§3's first row): bytes from the files, each stored as its canonical blob
// (W6); `executable` from a fresh stat's owner-execute bit (§3.1) on a file
// system probed to keep modes; each link as written, never followed; each
// empty directory below the root as a directory entry. A device, FIFO or
// socket, a name that is not UTF-8, and a name §1.4 does not admit are
// refused and reported (§3.2), and the lift goes on without them.
//
// ⛔ **A producer never normalizes or case-folds a name** (§2). This reads the
// disk directly, never through a HOST-FILESYSTEM root, which binds NFC
// (§8.5a): a version committed through a root and the same directory lifted
// here are two bundles whenever a name is decomposed (go -15-a X4).
//
// Every chunk, blob and trie node goes to sink, which is how the caller holds
// what it names (§2.3). The name is the floor format's; a process whose home
// format is not the floor refuses (ErrNotFloor), as rust's does, rather than
// re-deriving (§2.2's road for another home is not built here).
func LiftDir(dir string, sink Sink) (Bundle, error) {
	return LiftDirSelected(dir, sink, nil)
}

// Select says which paths of a directory a lift takes. Keep(rel, false) is
// whether to take the path rel of the direct read: a file, a link, or a
// directory that is empty on disk. Keep(rel, true) is whether anything below
// the directory rel can be taken: false, and the lift does not descend. A
// path not kept is left out silently: which files of a directory are
// versioned is the caller's declaration (REPOS Am. 7 §13d.2), not a loss the
// report names.
type Select interface {
	Keep(rel string, dir bool) bool
}

// LiftDirSelected is LiftDir over the paths sel keeps; a nil sel keeps every
// path. ⛔ The selection is of the direct read's paths, so a directory is an
// empty directory's entry (§2) only when it is empty on disk, or every child
// was refused (a loss, reported), and sel keeps its path. One whose contents
// sel left out is not empty, only unselected, and has no entry: `.git/*`
// leaves no `.git` behind.
func LiftDirSelected(dir string, sink Sink, sel Select) (Bundle, error) {
	if entity.DefaultHashAlgorithm() != Floor {
		return Bundle{}, fmt.Errorf("%w: this process's home format", ErrNotFloor)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return Bundle{}, fmt.Errorf("file-bundle: %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return Bundle{}, fmt.Errorf("file-bundle: %s: not a directory (a link here is not followed)", dir)
	}
	var report []string
	modes := ProbeModes(dir, &report)

	entries := Entries{}
	var dirs []string
	// unselected holds each directory below which sel left a path out, and
	// every directory above it: none of them is empty on disk.
	unselected := map[string]bool{}
	leftOut := func(parent string) {
		for d := parent; d != ""; d = parentRel(d) {
			if unselected[d] {
				return
			}
			unselected[d] = true
		}
	}
	type todo struct{ abs, rel string }
	pending := []todo{{dir, ""}}
	for len(pending) > 0 {
		t := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		children, err := os.ReadDir(t.abs)
		if err != nil {
			return Bundle{}, fmt.Errorf("file-bundle: %s: %w", t.abs, err)
		}
		for _, c := range children {
			seg := c.Name()
			rel := joinRel(t.rel, seg)
			// Before the name checks: a path the caller does not version is
			// not a refusal to report. c.IsDir() is the entry's own type, a
			// link to a directory not followed.
			if sel != nil && !selected(sel, filepath.Join(t.abs, seg), rel, c.IsDir()) {
				leftOut(t.rel)
				continue
			}
			if !utf8.ValidString(seg) {
				report = append(report, fmt.Sprintf("%q: refused: a name that is not UTF-8 (§2, ENTITY-CORE-PROTOCOL §1.4)", rel))
				continue
			}
			if !store.IsSafePathSegment(seg) {
				report = append(report, fmt.Sprintf("%s: refused: a name §1.4 does not admit (W5)", rel))
				continue
			}
			abs := filepath.Join(t.abs, seg)
			lfi, err := os.Lstat(abs)
			if err != nil {
				return Bundle{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
			}
			switch m := lfi.Mode(); {
			case m&os.ModeSymlink != 0:
				target, err := os.Readlink(abs)
				if err != nil {
					return Bundle{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
				}
				entries[rel] = Link([]byte(target))
			case m.IsDir():
				dirs = append(dirs, rel)
				pending = append(pending, todo{abs, rel})
			case m.IsRegular():
				e, err := fileEntry(abs, lfi, modes, rel, sink, &report)
				if err != nil {
					return Bundle{}, err
				}
				entries[rel] = e
			default:
				report = append(report, fmt.Sprintf("%s: refused: %s (§3.2)", rel, specialKind(m)))
			}
		}
	}
	// An empty directory below the root is a directory entry (§2), including
	// one whose every child was refused. Deepest first, so a parent of an
	// empty directory sees the entry bound below it.
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	for _, d := range dirs {
		occupied := false
		for k := range entries {
			if strings.HasPrefix(k, d+"/") {
				occupied = true
				break
			}
		}
		if !occupied && !unselected[d] && (sel == nil || sel.Keep(d, false)) {
			entries[d] = Directory()
		}
	}
	name, nodes, err := Name(entries)
	if err != nil {
		return Bundle{}, err
	}
	for _, n := range nodes {
		if _, err := sink.Put(n); err != nil {
			return Bundle{}, fmt.Errorf("file-bundle: a trie node was not stored: %w", err)
		}
	}
	return Bundle{Name: name, Entries: entries, Report: report}, nil
}

// selected is whether sel takes the child rel. A directory sel will not
// descend into is still taken when it is empty on disk and sel keeps its own
// path: it is a path of the direct read, and a pattern under it names
// nothing it holds.
func selected(sel Select, abs, rel string, dir bool) bool {
	if !dir {
		return sel.Keep(rel, false)
	}
	if sel.Keep(rel, true) {
		return true
	}
	f, err := os.Open(abs)
	if err != nil {
		return false
	}
	defer f.Close()
	if _, err := f.Readdirnames(1); err != io.EOF {
		return false
	}
	return sel.Keep(rel, false)
}

func parentRel(rel string) string {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i]
	}
	return ""
}

// fileEntry reads one regular file into its entry, opening it and checking
// the open file is the one listed (a link is never followed, and a file
// swapped between the listing and the read is refused).
func fileEntry(abs string, listed os.FileInfo, modes Modes, rel string, sink Sink, report *[]string) (Entry, error) {
	f, err := os.Open(abs)
	if err != nil {
		return Entry{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
	}
	defer f.Close()
	fresh, err := f.Stat()
	if err != nil {
		return Entry{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
	}
	if !os.SameFile(fresh, listed) || !fresh.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("file-bundle: %s: changed between listing and reading (a link is never followed)", abs)
	}
	mode := fresh.Mode()
	ownerExec := mode.Perm()&0o100 != 0
	executable := ownerExec
	switch modes {
	case ModesNotKept:
		// §3's second row with no parent bundle: not set, reported (O2).
		executable = false
		*report = append(*report, fmt.Sprintf("%s: flag unknown: the file system keeps no mode and there is no parent bundle", shown(rel)))
	default:
		if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			*report = append(*report, fmt.Sprintf("%s: dropped: setuid/setgid/sticky bits (§3.2)", shown(rel)))
		}
		if !ownerExec && mode.Perm()&0o011 != 0 {
			*report = append(*report, fmt.Sprintf("%s: dropped: group/other execute bits of mode %o; only owner-execute is kept (§3.1)", shown(rel), mode.Perm()))
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return Entry{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
	}
	blob, err := storeCanonical(data, sink)
	if err != nil {
		return Entry{}, fmt.Errorf("file-bundle: %s: %w", abs, err)
	}
	return File(blob, executable), nil
}

// storeCanonical stores data's canonical blob and its chunks (W6), refusing
// any that is not the floor format.
func storeCanonical(data []byte, sink Sink) (hash.Hash, error) {
	blob, chunks, err := content.BuildCanonical(data)
	if err != nil {
		return hash.Hash{}, err
	}
	for _, c := range chunks {
		if c.ContentHash.Algorithm != Floor {
			return hash.Hash{}, fmt.Errorf("%w: a chunk", ErrNotFloor)
		}
		if _, err := sink.Put(c); err != nil {
			return hash.Hash{}, fmt.Errorf("a chunk was not stored: %w", err)
		}
	}
	if blob.ContentHash.Algorithm != Floor {
		return hash.Hash{}, fmt.Errorf("%w: a blob", ErrNotFloor)
	}
	if _, err := sink.Put(blob); err != nil {
		return hash.Hash{}, fmt.Errorf("a blob was not stored: %w", err)
	}
	return blob.ContentHash, nil
}

func joinRel(rel, seg string) string {
	if rel == "" {
		return seg
	}
	return rel + "/" + seg
}

func shown(rel string) string {
	if rel == "" {
		return "(root)"
	}
	return rel
}

func specialKind(m os.FileMode) string {
	switch {
	case m&os.ModeNamedPipe != 0:
		return "a FIFO"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeDevice != 0:
		return "a device"
	}
	return "not a file, a link or a directory"
}
