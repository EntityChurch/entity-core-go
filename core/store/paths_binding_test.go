package store

import (
	"errors"
	"reflect"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// PathsBinding answers every path that binds a hash, on every index, and a
// store that cannot say is an ErrStorage, never "bound nowhere".
func TestPathsBinding_EveryIndexAnswersEveryPath(t *testing.T) {
	h := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: hash.ExtendDigest([32]byte{1})}
	other := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: hash.ExtendDigest([32]byte{2})}
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for name, li := range map[string]LocationIndex{
		"memory": NewMemoryLocationIndex(),
		"sqlite": db.LocationIndex(),
	} {
		for p, v := range map[string]hash.Hash{"/p/b": h, "/p/a": h, "/p/c": other} {
			if err := li.Set(p, v); err != nil {
				t.Fatal(err)
			}
		}
		got, err := PathsBinding(li, h)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := []string{"/p/a", "/p/b"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
		// The overlay answers as Get does: a path it rebinds is its own.
		o := NewRequestOverlay("p")
		ov := o.Index(li)
		o.paths["/p/a"] = other
		o.paths["/p/z"] = h
		got, err = PathsBinding(ov, h)
		if err != nil {
			t.Fatalf("%s overlay: %v", name, err)
		}
		if want := []string{"/p/b", "/p/z"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s overlay: %v, want %v", name, got, want)
		}
	}
}

func TestPathsBinding_AClosedSqliteStoreIsAStorageError(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	li := db.LocationIndex()
	h := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	if err := li.Set("/p/x", h); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := PathsBinding(li, h); !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("PathsBinding on a closed store: %v, want an ErrStorage", err)
	}
}
