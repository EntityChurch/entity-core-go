// Package filebundle is APP-CONVENTION-FILE-BUNDLE (filed under the stem
// PROPOSAL-APP-CONVENTION-SOFTWARE-TREE, DRAFT 9 + amendments (b)–(d)): the
// three entry types a bundle is made of (§2), whether a set of bindings is a
// file bundle at all (§2.1, W1–W6), the name one has (§2.2, derivation 1),
// and a bundle produced from a directory on a disk (§3).
//
// A file bundle is what a repository's version holds (APP-CONVENTION-REPOS
// §2.2), what a build is handed and hands back (PROPOSAL-EXTENSION-PACKAGE
// §2.1, §3; WORKLOAD §3.3) and what a person's folder is (FILES Amendment
// 14). The name is how two parties that never spoke agree they hold the same
// files, so it is DERIVE-TO-MEET: computed in the floor content-hash format
// (SHA-256) all the way down, and a party that cannot says so rather than
// naming a bundle in its home format (§2.2).
//
// The second implementation of these rules is core-rust's
// bindings/sdk-conventions/file-bundle (the name) and …/workload/src/bundle.rs
// (the lift). Where the draft leaves a builder a choice, this package takes
// rust's reading and says so at the site; a divergence found by T1 is a
// finding, never a vote.
package filebundle

import (
	"bytes"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// The three entry types (§2). The owner segment is app/file-bundle/, which
// also holds the held prefix (§2.3) and the listings (§2.4).
const (
	TypeFile      = "app/file-bundle/file"
	TypeLink      = "app/file-bundle/link"
	TypeDirectory = "app/file-bundle/directory"
)

// Kind is which of §2's three an Entry is.
type Kind uint8

const (
	KindFile Kind = iota + 1
	KindLink
	KindDirectory
)

func (k Kind) String() string {
	switch k {
	case KindFile:
		return "file"
	case KindLink:
		return "link"
	case KindDirectory:
		return "directory"
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

// Entry is one binding of a bundle: a file (its canonical blob and whether it
// runs), a link (its target as the source holds it, never followed), or an
// empty directory. It carries nothing else (§2: no time, owner, other mode
// bit, media type, size or name; the path is the name).
type Entry struct {
	Kind       Kind
	Content    hash.Hash // KindFile: the system/content/blob of the bytes
	Executable bool      // KindFile: written only when true
	Target     []byte    // KindLink: the target bytes, exactly as the source holds them
}

// File is a file entry.
func File(content hash.Hash, executable bool) Entry {
	return Entry{Kind: KindFile, Content: content, Executable: executable}
}

// Link is a link entry.
func Link(target []byte) Entry {
	return Entry{Kind: KindLink, Target: append([]byte(nil), target...)}
}

// Directory is an empty directory's entry.
func Directory() Entry { return Entry{Kind: KindDirectory} }

// Equal reports whether two entries are the same entry.
func (e Entry) Equal(o Entry) bool {
	return e.Kind == o.Kind && e.Content == o.Content && e.Executable == o.Executable &&
		bytes.Equal(e.Target, o.Target)
}

type fileData struct {
	Content    hash.Hash `cbor:"content"`
	Executable bool      `cbor:"executable,omitempty"` // one encoding per state: absent, or true
}

type linkData struct {
	Target []byte `cbor:"target"`
}

type directoryData struct{}

// Entity encodes the entry as the entity bound at its path, its hash in
// content-hash format alg. A name is computed with alg = Floor; a holder
// stores in its home format (§2.3: everything held is the holder's).
func (e Entry) Entity(alg byte) (entity.Entity, error) {
	var (
		typ string
		v   any
	)
	switch e.Kind {
	case KindFile:
		if e.Content.IsZero() {
			return entity.Entity{}, errors.New("file-bundle: a file entry names no blob")
		}
		typ, v = TypeFile, fileData{Content: e.Content, Executable: e.Executable}
	case KindLink:
		// A nil target encodes as CBOR null; the field is a byte string.
		t := e.Target
		if t == nil {
			t = []byte{}
		}
		typ, v = TypeLink, linkData{Target: t}
	case KindDirectory:
		typ, v = TypeDirectory, directoryData{}
	default:
		return entity.Entity{}, fmt.Errorf("file-bundle: %s is not an entry type", e.Kind)
	}
	raw, err := ecf.Encode(v)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(alg, typ, cbor.RawMessage(raw))
}

// ErrNotAnEntry is W1 or W2 failing for one entity: not one of the three
// types, or not exactly its type's fields.
var ErrNotAnEntry = errors.New("file-bundle: not an entry")

// Decode reads an entity as an entry, refusing anything W1 or W2 refuses:
// another type, another key, a null, and `executable: false` (§2: the type
// says what null means for it, and that is nothing).
func Decode(ent entity.Entity) (Entry, error) {
	switch ent.Type {
	case TypeFile:
		m, err := members(ent.Data, "content", "executable")
		if err != nil {
			return Entry{}, err
		}
		raw, ok := m["content"]
		if !ok {
			return Entry{}, fmt.Errorf("%w: W2 a file entry has no content", ErrNotAnEntry)
		}
		var content hash.Hash
		if err := cbor.Unmarshal(raw, &content); err != nil || content.IsZero() {
			return Entry{}, fmt.Errorf("%w: W2 content is not a hash", ErrNotAnEntry)
		}
		e := Entry{Kind: KindFile, Content: content}
		if raw, ok := m["executable"]; ok {
			if !bytes.Equal(raw, []byte{0xf5}) { // CBOR true; false, null and anything else refused
				return Entry{}, fmt.Errorf("%w: W2 executable is written only as true", ErrNotAnEntry)
			}
			e.Executable = true
		}
		return e, nil
	case TypeLink:
		m, err := members(ent.Data, "target")
		if err != nil {
			return Entry{}, err
		}
		raw, ok := m["target"]
		if !ok || len(raw) == 0 || raw[0]>>5 != 2 { // major type 2: a byte string, never text
			return Entry{}, fmt.Errorf("%w: W2 a link's target is a byte string", ErrNotAnEntry)
		}
		var target []byte
		if err := cbor.Unmarshal(raw, &target); err != nil {
			return Entry{}, fmt.Errorf("%w: W2 target: %v", ErrNotAnEntry, err)
		}
		return Link(target), nil
	case TypeDirectory:
		if _, err := members(ent.Data); err != nil {
			return Entry{}, err
		}
		return Directory(), nil
	}
	return Entry{}, fmt.Errorf("%w: W1 %q is not one of the three entry types", ErrNotAnEntry, ent.Type)
}

// members decodes data as a map whose keys are all in allowed, and refuses a
// null value for any of them (W2).
func members(data cbor.RawMessage, allowed ...string) (map[string]cbor.RawMessage, error) {
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(data, &m); err != nil || m == nil {
		return nil, fmt.Errorf("%w: W2 data is not a map", ErrNotAnEntry)
	}
	for k, v := range m {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("%w: W2 %q is not a field of this type", ErrNotAnEntry, k)
		}
		if bytes.Equal(v, []byte{0xf6}) {
			return nil, fmt.Errorf("%w: W2 %q is null", ErrNotAnEntry, k)
		}
	}
	return m, nil
}
