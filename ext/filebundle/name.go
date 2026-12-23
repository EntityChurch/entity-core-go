package filebundle

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// Floor is the content-hash format every bundle name is computed in (§2.2:
// derive-to-meet, floor hashes all the way down).
const Floor = hash.AlgorithmSHA256

// Derivation is the derivation this package computes (§2.2: the entry types,
// the blob shape of EXTENSION-CONTENT v3.9, the canonical chunking and the
// projection below). A name carried with no number is derivation 1; names
// under two numbers are never compared.
const Derivation = 1

// Entries is a bundle as its bindings: relative path → entry. The key "" holds
// the one entry of a bundle rooted at a file or a link (§2.2's second case) and
// is the only key then. Paths are '/'-separated, relative to the bundle's root.
type Entries map[string]Entry

// NotABundleError is §2.1's refusal: every failing path and rule, in one
// error. A party that names, holds, raises or materializes a set that fails
// W1–W5 refuses it with this, and writes nothing else.
type NotABundleError struct {
	Failures []string
}

func (e *NotABundleError) Error() string {
	return "file-bundle: refused, not a file bundle (§2.1): " + strings.Join(e.Failures, "; ")
}

// ErrNotFloor is §2.2's refusal: a hash under a name that is not the floor
// format, so this party cannot name the bundle and says so.
var ErrNotFloor = errors.New("file-bundle: not the floor content-hash format (SHA-256); this party cannot name a bundle (§2.2)")

// CheckWellFormed is W3–W5 (§2.1). W1–W2 are the Entry type and Decode; W6 is
// the blob's, checked where the bytes are held (Hold, Lift).
//
//   - W3: nothing is bound below the path of a file or a link;
//   - W4: no directory is bound at the root (key "");
//   - W5: every segment is admitted by ENTITY-CORE-PROTOCOL §1.4 and is
//     neither "." nor "..". A path that is not valid UTF-8 fails W5 too: it
//     cannot be an entity path (ECF is strict UTF-8).
func CheckWellFormed(entries Entries) error {
	var failures []string
	if root, ok := entries[""]; ok {
		switch {
		case root.Kind == KindDirectory:
			failures = append(failures, "(root): W4 a directory is bound at the root")
		case len(entries) > 1:
			failures = append(failures, "(root): W3 entries are bound below a file or a link")
		}
	}
	for _, rel := range sortedKeys(entries) {
		if rel == "" {
			continue
		}
		if e := entries[rel]; e.Kind < KindFile || e.Kind > KindDirectory {
			failures = append(failures, fmt.Sprintf("%s: W1 %s is not an entry type", rel, e.Kind))
		}
		if !utf8.ValidString(rel) {
			failures = append(failures, fmt.Sprintf("%q: W5 the path is not UTF-8", rel))
			continue
		}
		segs := strings.Split(rel, "/")
		bad := ""
		for _, s := range segs {
			if !store.IsSafePathSegment(s) {
				bad = s
				break
			}
		}
		if bad != "" || hasBadSegment(segs) {
			failures = append(failures, fmt.Sprintf("%s: W5 the segment %q is not admitted (or is . or ..)", rel, bad))
			continue
		}
		for i := 1; i < len(segs); i++ {
			anc := strings.Join(segs[:i], "/")
			if a, ok := entries[anc]; ok && (a.Kind == KindFile || a.Kind == KindLink) {
				failures = append(failures, fmt.Sprintf("%s: W3 bound below the %s %s", rel, a.Kind, anc))
				break
			}
		}
	}
	if len(failures) > 0 {
		return &NotABundleError{Failures: failures}
	}
	return nil
}

// hasBadSegment catches an empty segment (a leading, trailing or doubled
// slash), which IsSafePathSegment reports as "" above.
func hasBadSegment(segs []string) bool {
	for _, s := range segs {
		if s == "" {
			return true
		}
	}
	return false
}

// Redundant reports whether the directory entry at rel has a binding below
// it: the name ignores it, and nothing done to the bundle as a whole raises,
// serializes or writes it (§2.2).
func Redundant(entries Entries, rel string) bool {
	e, ok := entries[rel]
	if !ok || e.Kind != KindDirectory || rel == "" {
		return false
	}
	below := rel + "/"
	for k := range entries {
		if strings.HasPrefix(k, below) {
			return true
		}
	}
	return false
}

// Bindings is the bundle as a whole (§2.2): every entry the name is computed
// over, a redundant directory removed. This is what a raise, a serialization,
// a hand-off and a materialization work on, never a version's trie as it stands.
func Bindings(entries Entries) Entries {
	out := make(Entries, len(entries))
	for k, e := range entries {
		if !Redundant(entries, k) {
			out[k] = e
		}
	}
	return out
}

// Name is the bundle name of entries (§2.2, derivation 1), and, for a bundle
// rooted at a directory, every trie node the name's root reaches, each in the
// floor format, so a party that holds the bundle can store them (§2.3).
//
// A bundle rooted at a file or a link is named by that entry's hash, and has
// no nodes. An empty bundle's name is EXTENSION-TREE §3's empty-root node.
// Refuses a set that fails W3–W5, and any file whose blob hash is not the
// floor format (ErrNotFloor), rather than naming it in another format.
func Name(entries Entries) (hash.Hash, []entity.Entity, error) {
	if err := CheckWellFormed(entries); err != nil {
		return hash.Hash{}, nil, err
	}
	if root, ok := entries[""]; ok {
		ent, err := floorEntity(root, "(root)")
		if err != nil {
			return hash.Hash{}, nil, err
		}
		return ent.ContentHash, nil, nil
	}
	b := Bindings(entries)
	bindings := make([]tree.Binding, 0, len(b))
	for _, rel := range sortedKeys(b) {
		ent, err := floorEntity(b[rel], rel)
		if err != nil {
			return hash.Hash{}, nil, err
		}
		bindings = append(bindings, tree.Binding{Path: rel, Hash: ent.ContentHash})
	}
	ms := store.NewMemoryContentStore()
	root, err := tree.BuildTrieFormat(ms, bindings, Floor)
	if err != nil {
		return hash.Hash{}, nil, fmt.Errorf("file-bundle: the trie: %w", err)
	}
	if root.Algorithm != Floor {
		return hash.Hash{}, nil, fmt.Errorf("%w: the trie root", ErrNotFloor)
	}
	collected := map[hash.Hash]entity.Entity{}
	if err := tree.CollectTrieNodes(ms, root, collected); err != nil {
		return hash.Hash{}, nil, fmt.Errorf("file-bundle: the trie's nodes: %w", err)
	}
	nodes := make([]entity.Entity, 0, len(collected))
	for _, n := range collected {
		if n.ContentHash.Algorithm != Floor {
			return hash.Hash{}, nil, fmt.Errorf("%w: a trie node", ErrNotFloor)
		}
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ContentHash.String() < nodes[j].ContentHash.String() })
	return root, nodes, nil
}

// EmptyName is the name of the empty bundle: EXTENSION-TREE §3's empty-root
// node, in the floor format.
func EmptyName() (hash.Hash, error) {
	h, _, err := Name(Entries{})
	return h, err
}

// floorEntity encodes e in the floor format, refusing a file whose blob is
// not floor: a name over it would commit to a blob nobody holds in that form.
func floorEntity(e Entry, at string) (entity.Entity, error) {
	if e.Kind == KindFile && e.Content.Algorithm != Floor {
		return entity.Entity{}, fmt.Errorf("%w: %s's blob", ErrNotFloor, at)
	}
	ent, err := e.Entity(Floor)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("file-bundle: %s: %w", at, err)
	}
	return ent, nil
}

func sortedKeys(entries Entries) []string {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
