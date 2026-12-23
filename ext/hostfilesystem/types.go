// Package localfiles implements the host/filesystem domain handler per DOMAIN-LOCAL-FILES.md v1.0.
//
// The handler maps a host filesystem subtree into the entity tree, enabling
// file sync through the entity protocol. Files become entities; directories
// become listings. Content is stored inline as strings (prototype — size limited
// to ~10MB per file).
package hostfilesystem

import (
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// ErrWrongType is returned by every *FromEntity helper in this package when the
// entity's type is not the record the helper decodes. A decode alone is no
// evidence of type: two records sharing field tags (path, size, content)
// decode into each other cleanly, and a RootConfigData decoded from a foreign
// entity has Prefix "" — the prefix that matches the whole tree. The helper
// checks; callers need not (workbench-go ROUTING-2026-11-06-e, cut B B-5).
var ErrWrongType = errors.New("host-filesystem: entity is not of the expected type")

func requireType(e entity.Entity, want string) error {
	if e.Type != want {
		return fmt.Errorf("%w: got %q, want %q", ErrWrongType, e.Type, want)
	}
	return nil
}

// Type constants for the local files domain.
const (
	TypeFile           = "host/filesystem/file"
	TypeDirectory      = "host/filesystem/directory"
	TypeDirectoryEntry = "host/filesystem/directory/entry"
	TypeDeleted        = "host/filesystem/deleted"
	TypeRootConfig     = "host/filesystem/root-config"
	TypeWatcherConfig  = "host/filesystem/watcher-config"
	TypeWriteRequest   = "host/filesystem/write-request"
	TypeWatchRequest   = "host/filesystem/watch-request"
	TypeGetRequest     = "host/filesystem/get-request"
	TypeListRequest    = "host/filesystem/list-request"
)

// FileData represents a file entity (v1.2 §5.1). Content is now a
// system/hash pointing at a system/content/blob; bytes flow through the
// shared CONTENT v3.6 substrate (FastCDC chunked, byte-identical across
// handlers and implementations).
type FileData struct {
	Path       string    `cbor:"path"`
	Size       uint64    `cbor:"size"`
	ModifiedAt *uint64   `cbor:"modified_at,omitempty"`
	Content    hash.Hash `cbor:"content"`
	MediaType  *string   `cbor:"media_type,omitempty"`
	Written    bool      `cbor:"written,omitempty"`
}

func (d FileData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeFile, cbor.RawMessage(raw))
}

func FileDataFromEntity(e entity.Entity) (FileData, error) {
	if err := requireType(e, TypeFile); err != nil {
		return FileData{}, err
	}
	var d FileData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return FileData{}, err
	}
	return d, nil
}

// DirectoryData represents a directory listing (§2.3).
type DirectoryData struct {
	Path     string               `cbor:"path"`
	Children []DirectoryEntryData `cbor:"children,omitempty"`
	// Total is, on list, the count of admitted entries when the page was
	// read; Cursor is present iff entries remain after this page (§4.2).
	Total      *uint64 `cbor:"total,omitempty"`
	Cursor     *string `cbor:"cursor,omitempty"`
	ModifiedAt *uint64 `cbor:"modified_at,omitempty"`
}

func (d DirectoryData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeDirectory, cbor.RawMessage(raw))
}

func DirectoryDataFromEntity(e entity.Entity) (DirectoryData, error) {
	if err := requireType(e, TypeDirectory); err != nil {
		return DirectoryData{}, err
	}
	var d DirectoryData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return DirectoryData{}, err
	}
	return d, nil
}

// DirectoryEntryData represents an entry within a directory listing (§2.4).
type DirectoryEntryData struct {
	Name       string  `cbor:"name"`
	EntityPath string  `cbor:"entity_path"`
	EntryType  string  `cbor:"entry_type"`
	Size       *uint64 `cbor:"size,omitempty"`
	ModifiedAt *uint64 `cbor:"modified_at,omitempty"`
}

// DeletedData represents a deletion confirmation (§2.5).
type DeletedData struct {
	Path    string `cbor:"path"`
	Existed bool   `cbor:"existed"`
}

func (d DeletedData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeDeleted, cbor.RawMessage(raw))
}

// RootConfigData represents a root mapping configuration (§2.6).
//
// Include + Exclude are filename glob patterns (filepath.Match). Both
// apply to files; Exclude additionally applies to directories
// (matched directories are skipped entirely, pruning their subtree).
// Include never applies to directories — otherwise a "*.md" filter
// would refuse to descend into subdirs.
//
// Semantics when both are set: a file is admitted iff it does NOT
// match Exclude AND (Include is empty OR it matches Include). Empty
// Include = no positive filter (all non-excluded files admitted).
//
// A root carries no prefix: its tree prefix is host/filesystem/{root}/ by
// construction, the root being the name it is configured under (§2.5).
type RootConfigData struct {
	FilesystemRoot     string   `cbor:"filesystem_root"`
	ReadOnly           bool     `cbor:"read_only,omitempty"`
	Exclude            []string `cbor:"exclude,omitempty"`
	Include            []string `cbor:"include,omitempty"`
	PublishDescriptors bool     `cbor:"publish_descriptors,omitempty"`
	// RetainContent is DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §2.2: when true the
	// handler persists the chunks of every blob it produces for the root, and
	// a root a version history covers MUST set it. go still persists every
	// chunk on every read (v1.5's behaviour; v1.6's read-does-not-copy rule
	// is cut C), so today every root retains whatever this says. The field
	// exists so a host can declare it before the default flips.
	RetainContent *bool `cbor:"retain_content,omitempty"`
}

func (d RootConfigData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRootConfig, cbor.RawMessage(raw))
}

func RootConfigDataFromEntity(e entity.Entity) (RootConfigData, error) {
	if err := requireType(e, TypeRootConfig); err != nil {
		return RootConfigData{}, err
	}
	var d RootConfigData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RootConfigData{}, err
	}
	return d, nil
}

// WatcherConfigData represents file watcher state (§2.7).
type WatcherConfigData struct {
	RootName     string  `cbor:"root_name"`
	Status       string  `cbor:"status"`
	DebounceMs   *uint64 `cbor:"debounce_ms,omitempty"`
	ErrorMessage string  `cbor:"error_message,omitempty"`
	// Am. 7 18.2 as Am. 8 19.1 rewrites it. Hold, HeldUnbinds: written by
	// the handler when it holds an enumeration (status "held"). The owner
	// releases it by writing ConfirmHold equal to Hold; MaxUnbindFraction
	// is the owner's, in (0, 1], absent one half.
	Hold              string   `cbor:"hold,omitempty"`
	HeldUnbinds       *uint64  `cbor:"held_unbinds,omitempty"`
	MaxUnbindFraction *float64 `cbor:"max_unbind_fraction,omitempty"`
	ConfirmHold       string   `cbor:"confirm_hold,omitempty"`
}

func (d WatcherConfigData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeWatcherConfig, cbor.RawMessage(raw))
}

// WriteRequestData represents write operation parameters (v1.2 §5.4).
//
// Exactly one of Bytes / Content MUST be present. Bytes is the raw
// payload mode (handler chunks via FastCDC). Content is the dedup mode:
// the peer already has the blob from sync or another handler; the file
// is written by reference without re-transfer.
type WriteRequestData struct {
	Bytes      []byte     `cbor:"bytes,omitempty"`
	Content    *hash.Hash `cbor:"content,omitempty"`
	MediaType  *string    `cbor:"media_type,omitempty"`
	CreateDirs bool       `cbor:"create_dirs,omitempty"`
}

func (d WriteRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeWriteRequest, cbor.RawMessage(raw))
}

func WriteRequestDataFromEntity(e entity.Entity) (WriteRequestData, error) {
	if err := requireType(e, TypeWriteRequest); err != nil {
		return WriteRequestData{}, err
	}
	var d WriteRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return WriteRequestData{}, err
	}
	return d, nil
}

// WatchRequestData represents watch operation parameters (§3.3).
// The root is the request's resource, never a field (Am. 3 14.4).
type WatchRequestData struct {
	Action     string  `cbor:"action,omitempty"`
	DebounceMs *uint64 `cbor:"debounce_ms,omitempty"`
}

func (d WatchRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeWatchRequest, cbor.RawMessage(raw))
}

func WatchRequestDataFromEntity(e entity.Entity) (WatchRequestData, error) {
	if err := requireType(e, TypeWatchRequest); err != nil {
		return WatchRequestData{}, err
	}
	var d WatchRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return WatchRequestData{}, err
	}
	return d, nil
}

// GetRequestData is host/filesystem:get-request's input (DOMAIN-LOCAL-FILES v1.6
// DRAFT 4 §3.2 item 1, EXTENSION-CONTENT §4.2's convention): the blob the
// caller believes the path holds, and the chunks of it to return.
type GetRequestData struct {
	BlobHash hash.Hash   `cbor:"blob_hash"`
	Hashes   []hash.Hash `cbor:"hashes"`
}

func (d GetRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeGetRequest, cbor.RawMessage(raw))
}

func GetRequestDataFromEntity(e entity.Entity) (GetRequestData, error) {
	if err := requireType(e, TypeGetRequest); err != nil {
		return GetRequestData{}, err
	}
	var d GetRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return GetRequestData{}, err
	}
	return d, nil
}

// ListRequestData is list's params (§3.4): the name of the last entry of
// the previous page, absent for the first; and the entries per page,
// absent for LIST_DEFAULT_LIMIT.
type ListRequestData struct {
	Cursor *string `cbor:"cursor,omitempty"`
	Limit  *uint64 `cbor:"limit,omitempty"`
}

func (d ListRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeListRequest, cbor.RawMessage(raw))
}

func ListRequestDataFromEntity(e entity.Entity) (ListRequestData, error) {
	if err := requireType(e, TypeListRequest); err != nil {
		return ListRequestData{}, err
	}
	var d ListRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return ListRequestData{}, err
	}
	return d, nil
}
