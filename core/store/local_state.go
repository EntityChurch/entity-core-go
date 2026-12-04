package store

import (
	"sort"
	"strings"
	"sync"
)

// LocalState is a peer's private durable key-value state: never in the tree,
// never served, never published. Core post-0.8.3.25 S-5 keeps its request
// records and its discard clocks here — state a peer must not lose across a
// restart and must not show anyone.
type LocalState interface {
	GetState(key string) ([]byte, bool)
	PutState(key string, value []byte) error
	DeleteState(key string)
	// ListState returns every key with prefix, sorted.
	ListState(prefix string) []string
}

// MemoryLocalState is LocalState in memory: enough for a peer whose identity
// does not outlive its process, which needs no durable records.
type MemoryLocalState struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewMemoryLocalState returns an empty in-memory LocalState.
func NewMemoryLocalState() *MemoryLocalState { return &MemoryLocalState{m: map[string][]byte{}} }

func (s *MemoryLocalState) GetState(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	return v, ok
}

func (s *MemoryLocalState) PutState(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte(nil), value...)
	return nil
}

func (s *MemoryLocalState) DeleteState(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
}

func (s *MemoryLocalState) ListState(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.m {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// GetState reads one key of the sqlite store's local_state table.
func (i *SqliteLocationIndex) GetState(key string) ([]byte, bool) {
	var v []byte
	if err := i.readDB.QueryRow(`SELECT value FROM local_state WHERE key = ?`, key).Scan(&v); err != nil {
		return nil, false
	}
	return v, true
}

// PutState writes one key, durably.
func (i *SqliteLocationIndex) PutState(key string, value []byte) error {
	_, err := i.writeDB.Exec(`INSERT OR REPLACE INTO local_state (key, value) VALUES (?, ?)`, key, value)
	return err
}

// DeleteState removes one key.
func (i *SqliteLocationIndex) DeleteState(key string) {
	_, _ = i.writeDB.Exec(`DELETE FROM local_state WHERE key = ?`, key)
}

// ListState lists the keys under prefix.
func (i *SqliteLocationIndex) ListState(prefix string) []string {
	rows, err := i.readDB.Query(`SELECT key FROM local_state WHERE key >= ? AND key < ? ORDER BY key`, prefix, nextPrefixBound(prefix))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			out = append(out, k)
		}
	}
	return out
}
