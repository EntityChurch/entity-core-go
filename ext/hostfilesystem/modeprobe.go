package hostfilesystem

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// modeProbePrefix names the file a probe creates. The watcher never indexes
// one (it is gone before any flush could see it, and its name is skipped).
const modeProbePrefix = ".entity-mode-probe-"

// modeProbe answers whether a directory's file system keeps modes, the way
// git's core.fileMode probe does: set the owner-execute bit on a new file,
// re-read it, clear it, re-read it (APP-CONVENTION-FILE-BUNDLE §3; FILES
// A14-7: the unit is the file system, so the answer is cached per device). A
// directory the probe cannot write — a read-only mount, or a root this
// handler may not write — keeps no modes.
type modeProbe struct {
	mu    sync.Mutex
	byDev map[uint64]bool
	// fixed, when set, answers every probe (tests stand in a file system
	// that keeps no modes with it).
	fixed *bool
}

func newModeProbe() *modeProbe { return &modeProbe{byDev: make(map[uint64]bool)} }

func (p *modeProbe) keepsModes(dir string) bool {
	if p == nil {
		return false
	}
	if p.fixed != nil {
		return *p.fixed
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	dev, haveDev := deviceOf(info)
	if haveDev {
		p.mu.Lock()
		v, ok := p.byDev[dev]
		p.mu.Unlock()
		if ok {
			return v
		}
	}
	v := probeDir(dir)
	if haveDev {
		p.mu.Lock()
		p.byDev[dev] = v
		p.mu.Unlock()
	}
	return v
}

func probeDir(dir string) bool {
	f, err := os.CreateTemp(dir, modeProbePrefix+"*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	defer os.Remove(name)
	set := func(m os.FileMode) (os.FileMode, bool) {
		if os.Chmod(name, m) != nil {
			return 0, false
		}
		info, err := os.Lstat(name)
		if err != nil {
			return 0, false
		}
		return info.Mode().Perm(), true
	}
	on, ok := set(0o700)
	if !ok || on&0o100 == 0 {
		return false
	}
	off, ok := set(0o600)
	return ok && off&0o100 == 0
}

// isModeProbe reports whether a path names a probe's file.
func isModeProbe(path string) bool {
	return strings.HasPrefix(filepath.Base(path), modeProbePrefix)
}

// defaultModeProbe is shared by every handler and watcher in the process:
// whether a file system keeps modes is a fact about the device.
var defaultModeProbe = newModeProbe()
