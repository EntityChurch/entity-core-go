package filebundle

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// TypeListing is a bundle's listing (§2.4): one directory's children, so a
// reader browsing a directory fetches it, never the whole bundle.
const TypeListing = "app/file-bundle/listing"

// ListingPageSize is §2.4's fixed split: a directory of more children
// carries pages of exactly this many, the last holding the rest, so a
// listing is one value whoever computes it.
const ListingPageSize = 1024

// ListingKey is where a holder that publishes a bundle's listing binds its
// root (§2.4): `app/file-bundle/listing/{name_hex}`, the bundle name in hex.
func ListingKey(name hash.Hash) string {
	return "app/file-bundle/listing/" + fmt.Sprintf("%x", name.Bytes())
}

var (
	// ErrNoListing: a bundle rooted at a file or a link has no directory to
	// list.
	ErrNoListing = errors.New("file-bundle: a bundle rooted at a file or a link has no listing")
	// ErrBadListing: an entity that is not a well-formed listing (§2.4).
	ErrBadListing = errors.New("file-bundle: not a well-formed listing")
	// ErrListingNotHeld: a listing, or the blob a file's size is read from,
	// is not held.
	ErrListingNotHeld = errors.New("file-bundle: not held")
)

// Getter is what reading a listing, or a blob's size, needs.
type Getter interface {
	Get(h hash.Hash) (entity.Entity, bool)
}

// ListingEntry is one child of a directory's listing: a file (Content,
// Size, Executable), a link (Target) or a directory (Listing, that
// directory's own listing).
type ListingEntry struct {
	Name       string
	Kind       Kind
	Content    hash.Hash
	Size       uint64
	Executable bool
	Target     []byte
	Listing    hash.Hash
}

type listingFileWire struct {
	Name       string    `cbor:"name"`
	Content    hash.Hash `cbor:"content"`
	Size       uint64    `cbor:"size"`
	Executable bool      `cbor:"executable,omitempty"`
}

type listingLinkWire struct {
	Name   string `cbor:"name"`
	Target []byte `cbor:"target"`
}

type listingDirWire struct {
	Name    string    `cbor:"name"`
	Listing hash.Hash `cbor:"listing"`
}

type listingEntriesWire struct {
	Entries []any `cbor:"entries"`
}

type listingPagesWire struct {
	Pages []hash.Hash `cbor:"pages"`
}

type dirNode struct {
	leaves map[string]Entry
	dirs   map[string]*dirNode
}

func newDirNode() *dirNode { return &dirNode{leaves: map[string]Entry{}, dirs: map[string]*dirNode{}} }

// Listing is entries' listings (§2.4): the root listing's hash and every
// listing it reaches, each in this process's home format (hold-and-fetch).
// It is a function of the bindings the bundle name is computed over (§2.2:
// markers and redundant directory entries removed) and of each file's blob
// size, read from blobs, so two parties of one home format compute one root.
// A directory, bound empty or inferred, names its own listing; an empty one
// is `entries: []`.
func Listing(entries Entries, blobs Getter) (hash.Hash, []entity.Entity, error) {
	if err := CheckWellFormed(entries); err != nil {
		return hash.Hash{}, nil, err
	}
	if _, ok := entries[""]; ok {
		return hash.Hash{}, nil, ErrNoListing
	}
	root := newDirNode()
	for rel, e := range Bindings(entries) {
		segs := strings.Split(rel, "/")
		n := root
		for _, s := range segs[:len(segs)-1] {
			if n.dirs[s] == nil {
				n.dirs[s] = newDirNode()
			}
			n = n.dirs[s]
		}
		last := segs[len(segs)-1]
		if e.Kind == KindDirectory {
			if n.dirs[last] == nil {
				n.dirs[last] = newDirNode()
			}
			continue
		}
		n.leaves[last] = e
	}
	out := map[hash.Hash]entity.Entity{}
	h, err := listDir(root, "", blobs, out)
	if err != nil {
		return hash.Hash{}, nil, err
	}
	listings := make([]entity.Entity, 0, len(out))
	for _, e := range out {
		listings = append(listings, e)
	}
	sort.Slice(listings, func(i, j int) bool { return listings[i].ContentHash.String() < listings[j].ContentHash.String() })
	return h, listings, nil
}

func listDir(n *dirNode, at string, blobs Getter, out map[hash.Hash]entity.Entity) (hash.Hash, error) {
	names := make([]string, 0, len(n.leaves)+len(n.dirs))
	for k := range n.leaves {
		names = append(names, k)
	}
	for k := range n.dirs {
		names = append(names, k)
	}
	sort.Strings(names) // bytewise over UTF-8, as §2.4 orders them
	children := make([]any, 0, len(names))
	for _, name := range names {
		if d, ok := n.dirs[name]; ok {
			h, err := listDir(d, joinRel(at, name), blobs, out)
			if err != nil {
				return hash.Hash{}, err
			}
			children = append(children, listingDirWire{Name: name, Listing: h})
			continue
		}
		e := n.leaves[name]
		switch e.Kind {
		case KindFile:
			size, err := blobSize(blobs, e.Content)
			if err != nil {
				return hash.Hash{}, fmt.Errorf("%w: %s", err, joinRel(at, name))
			}
			children = append(children, listingFileWire{Name: name, Content: e.Content, Size: size, Executable: e.Executable})
		case KindLink:
			children = append(children, listingLinkWire{Name: name, Target: append([]byte{}, e.Target...)})
		}
	}
	if len(children) <= ListingPageSize {
		return putListing(listingEntriesWire{Entries: children}, out)
	}
	var pages []hash.Hash
	for i := 0; i < len(children); i += ListingPageSize {
		end := min(i+ListingPageSize, len(children))
		h, err := putListing(listingEntriesWire{Entries: children[i:end]}, out)
		if err != nil {
			return hash.Hash{}, err
		}
		pages = append(pages, h)
	}
	return putListing(listingPagesWire{Pages: pages}, out)
}

func putListing(v any, out map[hash.Hash]entity.Entity) (hash.Hash, error) {
	raw, err := ecf.Encode(v)
	if err != nil {
		return hash.Hash{}, err
	}
	e, err := entity.NewEntity(TypeListing, cbor.RawMessage(raw))
	if err != nil {
		return hash.Hash{}, err
	}
	out[e.ContentHash] = e
	return e.ContentHash, nil
}

func blobSize(blobs Getter, h hash.Hash) (uint64, error) {
	e, ok := blobs.Get(h)
	if !ok {
		return 0, fmt.Errorf("%w: the blob %s", ErrListingNotHeld, h)
	}
	b, err := content.DecodeWellFormed(e)
	if err != nil {
		return 0, fmt.Errorf("file-bundle: the blob %s: %w", h, err)
	}
	return b.TotalSize, nil
}

// DecodedListing is one listing: Entries, or (a directory of more than
// ListingPageSize children) its Pages.
type DecodedListing struct {
	Entries []ListingEntry
	Pages   []hash.Hash
}

// DecodeListing reads e as a listing, refusing what §2.4 does not admit:
// both fields or neither, fewer than two pages, children out of bytewise
// order or named twice, an entry that is none of the three.
func DecodeListing(e entity.Entity) (DecodedListing, error) {
	if e.Type != TypeListing {
		return DecodedListing{}, fmt.Errorf("%w: a %s", ErrBadListing, e.Type)
	}
	m, err := members(e.Data, "entries", "pages")
	if err != nil {
		return DecodedListing{}, fmt.Errorf("%w: %v", ErrBadListing, err)
	}
	rawEntries, hasEntries := m["entries"]
	rawPages, hasPages := m["pages"]
	if hasEntries == hasPages {
		return DecodedListing{}, fmt.Errorf("%w: exactly one of entries and pages", ErrBadListing)
	}
	if hasPages {
		var pages []hash.Hash
		if err := ecf.Decode(rawPages, &pages); err != nil || len(pages) < 2 {
			return DecodedListing{}, fmt.Errorf("%w: pages is two or more hashes", ErrBadListing)
		}
		return DecodedListing{Pages: pages}, nil
	}
	var raws []cbor.RawMessage
	if err := ecf.Decode(rawEntries, &raws); err != nil {
		return DecodedListing{}, fmt.Errorf("%w: entries", ErrBadListing)
	}
	out := DecodedListing{Entries: make([]ListingEntry, 0, len(raws))}
	for i, raw := range raws {
		le, err := decodeListingEntry(raw)
		if err != nil {
			return DecodedListing{}, err
		}
		if i > 0 && out.Entries[i-1].Name >= le.Name {
			return DecodedListing{}, fmt.Errorf("%w: %q after %q: names are sorted and occur once", ErrBadListing, le.Name, out.Entries[i-1].Name)
		}
		out.Entries = append(out.Entries, le)
	}
	return out, nil
}

func decodeListingEntry(raw cbor.RawMessage) (ListingEntry, error) {
	m, err := members(raw, "name", "content", "size", "executable", "target", "listing")
	if err != nil {
		return ListingEntry{}, fmt.Errorf("%w: an entry: %v", ErrBadListing, err)
	}
	var le ListingEntry
	if ecf.Decode(m["name"], &le.Name) != nil || le.Name == "" || strings.Contains(le.Name, "/") {
		return ListingEntry{}, fmt.Errorf("%w: an entry's name is one segment", ErrBadListing)
	}
	_, isFile := m["content"]
	_, isLink := m["target"]
	_, isDir := m["listing"]
	switch {
	case isFile && !isLink && !isDir:
		le.Kind = KindFile
		if ecf.Decode(m["content"], &le.Content) != nil || ecf.Decode(m["size"], &le.Size) != nil {
			return ListingEntry{}, fmt.Errorf("%w: %s: a file entry", ErrBadListing, le.Name)
		}
		if raw, ok := m["executable"]; ok {
			if ecf.Decode(raw, &le.Executable) != nil || !le.Executable {
				return ListingEntry{}, fmt.Errorf("%w: %s: executable is true or absent", ErrBadListing, le.Name)
			}
		}
	case isLink && !isFile && !isDir && len(m) == 2:
		le.Kind = KindLink
		if ecf.Decode(m["target"], &le.Target) != nil {
			return ListingEntry{}, fmt.Errorf("%w: %s: a link entry", ErrBadListing, le.Name)
		}
	case isDir && !isFile && !isLink && len(m) == 2:
		le.Kind = KindDirectory
		if ecf.Decode(m["listing"], &le.Listing) != nil {
			return ListingEntry{}, fmt.Errorf("%w: %s: a directory entry", ErrBadListing, le.Name)
		}
	default:
		return ListingEntry{}, fmt.Errorf("%w: %s: an entry is a file, a link or a directory", ErrBadListing, le.Name)
	}
	return le, nil
}

// ListDir is the children of the directory dir ("" for the root) as the
// listing rooted at root lists them, every page read in order. It reads one
// listing per directory level and the pages of each, never the bundle.
//
// ⛔ What it returns is AS LISTED (§2.4): a listing is not the authority for
// what a bundle holds. A caller presenting an entry as the bundle's checks it
// against the trie first.
func ListDir(get Getter, root hash.Hash, dir string) ([]ListingEntry, error) {
	at := root
	if dir != "" {
		for _, seg := range strings.Split(dir, "/") {
			children, err := readListing(get, at)
			if err != nil {
				return nil, err
			}
			i := sort.Search(len(children), func(i int) bool { return children[i].Name >= seg })
			if i == len(children) || children[i].Name != seg || children[i].Kind != KindDirectory {
				return nil, fmt.Errorf("%w: %q is not a directory this listing lists", ErrListingNotHeld, dir)
			}
			at = children[i].Listing
		}
	}
	return readListing(get, at)
}

func readListing(get Getter, h hash.Hash) ([]ListingEntry, error) {
	e, ok := get.Get(h)
	if !ok {
		return nil, fmt.Errorf("%w: the listing %s", ErrListingNotHeld, h)
	}
	l, err := DecodeListing(e)
	if err != nil {
		return nil, err
	}
	if l.Pages == nil {
		return l.Entries, nil
	}
	var all []ListingEntry
	for i, p := range l.Pages {
		pe, ok := get.Get(p)
		if !ok {
			return nil, fmt.Errorf("%w: page %d of %s", ErrListingNotHeld, i, h)
		}
		page, err := DecodeListing(pe)
		if err != nil {
			return nil, err
		}
		if page.Pages != nil {
			return nil, fmt.Errorf("%w: a page carries pages", ErrBadListing)
		}
		if n := len(page.Entries); (i < len(l.Pages)-1 && n != ListingPageSize) || (i == len(l.Pages)-1 && (n == 0 || n > ListingPageSize)) {
			return nil, fmt.Errorf("%w: page %d holds %d children", ErrBadListing, i, n)
		}
		if len(all) > 0 && len(page.Entries) > 0 && all[len(all)-1].Name >= page.Entries[0].Name {
			return nil, fmt.Errorf("%w: pages out of order", ErrBadListing)
		}
		all = append(all, page.Entries...)
	}
	return all, nil
}

// Spells is the file-bundle entry a listed file or link spells, so a reader
// can check it against the hash the bundle's trie binds at its path (§2.4:
// one point lookup).
func (le ListingEntry) Spells() (Entry, bool) {
	switch le.Kind {
	case KindFile:
		return File(le.Content, le.Executable), true
	case KindLink:
		return Link(le.Target), true
	}
	return Entry{}, false
}
