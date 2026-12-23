package hostfilesystem

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// TestFromEntityRefusesAForeignType pins cut B B-5 (workbench-go
// ROUTING-2026-11-06-e): each *FromEntity helper refuses an entity of another
// type, including one whose fields align with the record so the decode alone
// would succeed. The doc-shaped record carries path, size and content — the
// three tags FileData shares — and before B-5 decoded into a FileData with the
// right Size. The same record decoded as a RootConfigData yielded Prefix "",
// which matches the whole tree.
func TestFromEntityRefusesAForeignType(t *testing.T) {
	raw, err := ecf.Encode(map[string]any{
		"path":    "a.md",
		"title":   "A",
		"size":    99,
		"content": hash.Hash{Algorithm: hash.AlgorithmSHA256},
	})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := entity.NewEntity("doc/markdown-file", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}

	decoders := map[string]func(entity.Entity) error{
		TypeFile:         func(e entity.Entity) error { _, err := FileDataFromEntity(e); return err },
		TypeDirectory:    func(e entity.Entity) error { _, err := DirectoryDataFromEntity(e); return err },
		TypeRootConfig:   func(e entity.Entity) error { _, err := RootConfigDataFromEntity(e); return err },
		TypeWriteRequest: func(e entity.Entity) error { _, err := WriteRequestDataFromEntity(e); return err },
		TypeWatchRequest: func(e entity.Entity) error { _, err := WatchRequestDataFromEntity(e); return err },
	}
	wrongType := ErrWrongType
	for typ, decode := range decoders {
		err := decode(foreign)
		if err == nil {
			t.Errorf("%s helper decoded a doc/markdown-file without error", typ)
		} else if !errors.Is(err, wrongType) {
			t.Errorf("%s helper on a doc/markdown-file: err = %v, want ErrWrongType", typ, err)
		}
		// The admitted twin: the same bytes under the helper's own type decode.
		own, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := decode(own); errors.Is(err, wrongType) {
			t.Errorf("%s helper refused its own type: %v", typ, err)
		}
	}
}
