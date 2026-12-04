package store

import (
	"path/filepath"
	"testing"
)

// TestSqliteLocalStateIsDurable: a peer's private state survives reopening
// the database (S-5's records and clocks depend on it), and stays out of the
// tree.
func TestSqliteLocalStateIsDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	s, err := NewSqliteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	li := s.LocationIndex()
	if err := li.PutState("s5/req/a/1", []byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	_ = li.PutState("s5/req/a/2", []byte{3})
	_ = li.PutState("other", []byte{4})
	li.DeleteState("s5/req/a/2")
	s.Close()
	s2, err := NewSqliteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	li2 := s2.LocationIndex()
	if v, ok := li2.GetState("s5/req/a/1"); !ok || len(v) != 2 {
		t.Fatalf("state lost across reopen: %v %v", v, ok)
	}
	if keys := li2.ListState("s5/req/"); len(keys) != 1 || keys[0] != "s5/req/a/1" {
		t.Fatalf("ListState = %v", keys)
	}
	if n := len(li2.List("")); n != 0 {
		t.Fatalf("local state leaked into the tree: %d entries", n)
	}
}
