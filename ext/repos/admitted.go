package repos

import (
	"sync"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// Admitted is the serve handler's own proof (REPOS Am. 9 §13f.2, FILES
// A18-3): the file entries whose bytes this host admitted, per repository.
// Host-local; nothing reads it but the handler. An entry is admitted when
// the host's own commit read its bytes from a directory, or when the host
// fetched them for that entry from the party whose version named it,
// through that party's app/repos, and verified them by hash.
//
// ⛔ Keyed by the repository's versioned prefix AND the entry's hash, never
// the entry alone. A file entry is {content, executable?}: it names no path
// and no repository, so a collaborator's entry naming bytes this host holds
// in another repository is the same entity as the host's own entry there.
// Keyed by the entry alone, the proof from the other repository would serve
// those bytes here (C30). Keyed by the entry within the repository, it still
// answers for that entry in every version (13f.2's second MUST).
type Admitted interface {
	Admit(prefix string, entry hash.Hash) error
	Has(prefix string, entry hash.Hash) bool
}

// MemoryAdmitted is Admitted held in memory, what a serve handler keeps by
// default. Gone when the process ends: a host that restarts with it admits
// nothing it did not admit again, so it serves nothing it has not proved.
type MemoryAdmitted struct {
	mu sync.RWMutex
	m  map[string]map[hash.Hash]bool
}

// NewMemoryAdmitted is an empty in-memory proof.
func NewMemoryAdmitted() *MemoryAdmitted { return &MemoryAdmitted{m: map[string]map[hash.Hash]bool{}} }

func (a *MemoryAdmitted) Admit(prefix string, entry hash.Hash) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m[prefix] == nil {
		a.m[prefix] = map[hash.Hash]bool{}
	}
	a.m[prefix][entry] = true
	return nil
}

func (a *MemoryAdmitted) Has(prefix string, entry hash.Hash) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.m[prefix][entry]
}

// admitted is the proof this host writes: the serve handler's on this peer,
// so what the host admits is what the handler serves; a host whose peer runs
// no serve handler keeps its own.
func (h *Host) admitted() Admitted {
	h.admitOnce.Do(func() {
		if sh, ok := h.p.Registry().Lookup(HandlerPattern); ok {
			if s, ok := sh.(*Handler); ok {
				h.admit = s.admitted
				return
			}
		}
		h.admit = NewMemoryAdmitted()
	})
	return h.admit
}
