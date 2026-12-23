package store

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// QualifyPath builds an absolute path from a namespace (peer ID) and a bare path.
func QualifyPath(ns, path string) string {
	return "/" + ns + "/" + path
}

// SplitNamespace splits an absolute path into namespace (peer ID) and bare path.
// Returns ("", path) if the path is not absolute (no leading "/").
func SplitNamespace(path string) (ns, barePath string) {
	if !strings.HasPrefix(path, "/") {
		return "", path
	}
	rest := path[1:] // strip leading /
	idx := strings.IndexByte(rest, '/')
	if idx < 0 {
		return rest, "" // just "/{peerID}" with no subpath
	}
	return rest[:idx], rest[idx+1:]
}

// Base58 alphabet used by PeerID encoding (no 0, O, I, l).
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// looksLikePeerID returns true if s is a valid Base58-encoded PeerID.
// Minimum 46 characters (current algorithm floor); future algorithms only add bytes.
func looksLikePeerID(s string) bool {
	if len(s) < 46 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune(base58Alphabet, r) {
			return false
		}
	}
	return true
}

// IsAbsolute returns true if path is an absolute path (starts with "/").
func IsAbsolute(path string) bool {
	return strings.HasPrefix(path, "/")
}

// Universal-path {X}-slot reserved words per EXTENSION-NETWORK §6.4 (D-12).
// These are HTTP-poll URL-routing conventions — at the URL layer the `{X}`
// segment in `{tree_url_prefix}/{X}/{rest}` is valid iff it is a peer-ID
// OR one of these reserved words (URL routes via content-store / manifest
// operations on a passive store, not via tree-path resolution).
//
// Crucially, ValidateAbsolutePath continues to REJECT these strings —
// `content`/`manifest` are short lowercase ASCII, never valid Base58 peer-
// IDs, and the §6.4 collision-safety argument depends on the peer-ID-first
// check rejecting them. They are URL-layer conventions, not tree paths.
const (
	URLPathReservedContent  = "content"
	URLPathReservedManifest = "manifest"
)

// IsURLPathXReservedWord reports whether s is a reserved word in the
// http-poll URL `{X}` slot (NETWORK §6.4). Returns true for "content" or
// "manifest". Used by URL construction/parsing sites to distinguish a
// reserved-word redirect from a peer-ID-keyed tree path.
func IsURLPathXReservedWord(s string) bool {
	return s == URLPathReservedContent || s == URLPathReservedManifest
}

// ValidateURLPathXSegment reports whether s is a valid value for the
// `{X}` position of an http-poll URL per NETWORK §6.4: a peer-ID OR
// one of the reserved words `content`/`manifest`. Returns nil on success.
//
// This is the URL-layer validator. Tree-path validation (ValidateAbsolutePath)
// is intentionally stricter — peer-IDs only — and that strictness is what
// makes the reserved words collision-safe.
func ValidateURLPathXSegment(s string) error {
	if s == "" {
		return fmt.Errorf("invalid {X} segment: empty")
	}
	if IsURLPathXReservedWord(s) {
		return nil
	}
	if looksLikePeerID(s) {
		return nil
	}
	return fmt.Errorf("invalid {X} segment %q: not a peer-ID and not a reserved word (content|manifest)", s)
}

// ValidateAbsolutePath checks that path is a well-formed absolute path:
// starts with "/", first segment is a valid peer ID, no empty segments,
// no reserved prefixes, no control characters in any segment (V7 §1.4
// path validation; v7.72 §9.5a CORE-TREE-PATH-FLEX-1). Returns nil on
// success, descriptive error on failure.
func ValidateAbsolutePath(p string) error {
	if err := PathRulesHold(p); err != nil {
		return err
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("not absolute: path does not start with /")
	}
	rest := p[1:]
	if rest == "" {
		return fmt.Errorf("not absolute: empty path after /")
	}
	idx := strings.IndexByte(rest, '/')
	var firstSeg string
	if idx < 0 {
		firstSeg = rest
	} else {
		firstSeg = rest[:idx]
	}
	if !looksLikePeerID(firstSeg) {
		return fmt.Errorf("not absolute: first segment %q is not a valid peer ID", firstSeg)
	}
	// 0.8.3.21 (§5.4 validate_absolute_path / §1.5): a first segment that DECODES
	// as a peer-id of an allocated key_type but is not in that key_type's canonical
	// form — the SHA-256 form of an Ed25519 key — names no peer and is refused
	// (callers map this to 400 invalid_path). This mirrors the spec's narrow guard
	// `if decode_peer_id(seg) decodes and not is_canonical_peer_id(seg)`: the shape
	// check above is unchanged, and a Base58 segment that does not decode as a
	// peer-id of an allocated key_type is left to it (not every tree path's first
	// segment is a real minted peer-id in internal use). There is no second
	// spelling of an identity, so no path can be rooted at one.
	//
	// 0.8.3.24 (P-3 / U-1): the guard fires for every key_type with a DECLARED
	// form — §1.5's canonical-form table, 0x01–0x0A and 0xFE, reserved codes
	// included — and tests in_declared_form, which checks the digest length as
	// well as the hash_type. It fired only for the three key types go implements
	// until 0.8.3.24, which left a non-canonical spelling under 0x03–0x0A
	// addressable. A key_type with no declared form stays addressable (§1.4).
	if dec, derr := crypto.PeerID(firstSeg).Decode(); derr == nil {
		if crypto.HasDeclaredForm(dec.KeyType) &&
			!crypto.InDeclaredForm(dec.KeyType, dec.HashType, dec.Digest) {
			return fmt.Errorf("not absolute: first segment %q decodes as a peer-id of a key_type with a declared form but is not in that form (§5.4, §1.5, 0.8.3.24)", firstSeg)
		}
	}
	return nil
}

// PathRulesHold is §1.4's path rules at their one site, the predicate
// path_rules_hold of §5.4 (post-0.8.3.29 DRAFT 1, D-16 / F163): no control
// character (U+0000–U+001F, U+007F) and no empty segment. ValidateAbsolutePath
// calls it first (dispatch, storage, entity-data path fields), and §6.5
// admission calls it on each resource entry after normalize (D-15). It is a
// byte test: C1 (U+0080–U+009F) is two bytes ≥ 0x80 in UTF-8 and is admitted,
// as is SPACE.
func PathRulesHold(p string) error {
	if err := ValidatePathChars(p); err != nil {
		return err
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("invalid path: contains empty segments (consecutive //)")
	}
	return nil
}

// ValidatePathChars rejects paths that contain ASCII control characters
// (incl. NUL) in any segment, per V7 §1.4 + v7.72 §9.5a CORE-TREE-PATH-
// FLEX-1 (post-0.8.3.29 D-16 writes the rule into §1.4). Callable on any
// path form (absolute, peer-relative, raw). Used
// by handlers at the entry boundary to reject malformed caller paths
// before the caller's bytes touch the store or location index.
func ValidatePathChars(p string) error {
	for i := 0; i < len(p); i++ {
		c := p[i]
		// Reject NUL and the C0 control range (0x00-0x1F) plus DEL (0x7F).
		// Slashes and printable ASCII (incl. high-bit Unicode bytes) are
		// fine — Unicode segments are accepted per §1.4.
		if c < 0x20 || c == 0x7F {
			return fmt.Errorf("invalid path: control character 0x%02X at byte offset %d (V7 §1.4: paths MUST NOT contain control characters)", c, i)
		}
	}
	return nil
}

// IsSafePathSegment reports whether s can be used verbatim as ONE segment of a
// tree path: non-empty, slash-free, neither reserved dot token, and free of
// control characters (V7 §1.4).
//
// The slash and dot-token checks are the load-bearing ones. A value carrying
// either is not one segment: a slash forks the path into extra levels, and an
// interior ".." is resolved — not rejected — by CleanPath's path.Clean, so it
// walks the built path back OUT of the subtree it was supposed to name.
// CleanPath only rejects LEADING "./" / "../", which a value interpolated into
// the middle of a path never is.
func IsSafePathSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	if strings.Contains(s, "/") {
		return false
	}
	return ValidatePathChars(s) == nil
}

// SanitizePathSegment returns s when it is safe to interpolate as one path
// segment, and collapses to the caller's fixed sentinel otherwise.
//
// For values that arrive from the wire (request_id, bounds.chain_id, a remote
// handler's error code) this is the boundary between "a caller names its own
// coordinate" and "a caller chooses where our entity lands". Callers MUST run
// every untrusted value through this before concatenating it into a path, and
// MUST preserve the original in the record's body — collapsing is only
// lossless because the body recovers it.
//
// Collapse, not hash (arch rulings 2026-07-17 §1, amending 2026-07-16 §13;
// the shape EXTENSION-CONTINUATION §3.10.5 already lands for `{reason}`).
// This package first hashed unsafe values to keep distinct values on distinct
// coordinates. That was wrong three ways, and the reasons generalize past
// markers:
//
//   - Distinctness was already carried elsewhere. §3.10.1's terminal
//     {marker_hash} segment puts every occurrence at its own path regardless
//     of what the intermediate segments do, so collapsing loses no occurrence.
//   - Hashing is a ONE-WAY loss wherever the body does not carry the original
//     — which was exactly `chain_id`, the one coordinate a remote fully
//     controls. An operator reading the marker that exists to observe a
//     hostile failure could not answer what the attacker sent.
//   - It re-opened the vector the sanitizing closed, one layer up: each
//     distinct hostile value hashed to a distinct node, so an attacker could
//     mint unbounded path nodes. A sentinel bounds it to one quarantine node.
func SanitizePathSegment(s, sentinel string) string {
	if IsSafePathSegment(s) {
		return s
	}
	return sentinel
}

// CleanPath normalizes a path by collapsing redundant slashes, preserving a
// leading "/" (absolute marker), and stripping trailing "/". Paths starting
// with "./" or "../" are rejected (reserved for future directory-relative
// semantics). Handles entity:// URIs by cleaning only the path portion.
func CleanPath(input string) string {
	if input == "" {
		return input
	}
	// Handle entity:// scheme: clean the path portion only.
	if strings.HasPrefix(input, entity.Scheme) {
		cleaned := CleanPath(input[len(entity.Scheme):])
		// Strip leading / from cleaned path to avoid entity:///
		return entity.Scheme + strings.TrimPrefix(cleaned, "/")
	}
	// Reject reserved prefixes (per R1).
	if strings.HasPrefix(input, "./") || strings.HasPrefix(input, "../") {
		return input // pass through unchanged; callers should validate
	}
	// path.Clean collapses //, removes trailing /, preserves leading /.
	// It also resolves . and .. — but we've already rejected leading ./ and ../
	// above. Interior . segments are valid path components (.gitignore, .env).
	cleaned := path.Clean(input)
	return cleaned
}

// LocationEntry is a path→hash binding in the location index.
type LocationEntry struct {
	Path string
	Hash hash.Hash
}

// ContentStore is an immutable content-addressed store: Hash → Entity.
type ContentStore interface {
	Put(e entity.Entity) (hash.Hash, error)
	Get(h hash.Hash) (entity.Entity, bool)
	Has(h hash.Hash) bool
	Remove(h hash.Hash) bool
	Len() int
}

// LocationIndex is a mutable location index: path → Hash.
//
// Set returns an error on storage failure (disk full, SQLITE_BUSY beyond the
// configured timeout, corruption, etc). Callers MUST NOT discard this error —
// V7 §2688 requires storage-write failures to short-circuit envelope processing
// and surface to the protocol layer rather than silently proceeding with
// partial state. In-memory impls (MemoryLocationIndex) always return nil.
//
// A non-nil error from Set (or SetWithContext) means the binding DID NOT land.
// It is the commit side only: nothing that happens after the commit — an
// async event the delivery path could not take, a consumer that halted — is
// reported through it (core -K K7/K8). Post-commit loss is out of band
// (CascadeResult.EventDeliveryErr), so a caller that sees an error may answer
// it as a refused write and be right.
//
// Remove's error is the same rule for an unbind: a non-nil error means the
// store could not establish or perform the unbind, and it is never an answer
// of absence — (zero, false, nil) is "nothing was bound", (_, _, err) is a
// store failure (core -K K8: storage_error, never 404).
//
// List has no error channel yet (workbench-go K-3, open): a backend whose
// read fails returns a short or empty listing indistinguishable from a whole
// one. Get, Has and LenPrefix likewise answer absence / zero for a failed
// read.
//
// CompareAndSwap and CompareAndRemove are atomic conditional mutations: they
// succeed only if the current binding at path equals expected. On mismatch
// they return *CasError carrying the actual binding (or NotFound when no
// binding exists). Atomicity is provided by the implementation — callers
// can rely on no torn read-modify-write window across goroutines.
type LocationIndex interface {
	Set(path string, h hash.Hash) error
	Get(path string) (hash.Hash, bool)
	Has(path string) bool
	Remove(path string) (hash.Hash, bool, error)
	List(prefix string) []LocationEntry
	// LenPrefix returns the count of bindings under prefix. Empty
	// prefix counts every binding in the index.
	//
	// Contract: implementations MUST NOT materialize entries to
	// compute the count — the result must be a count, not the length
	// of a list. SQL backends use indexed COUNT(*) range queries
	// (O(log N + matches)). Memory backends may walk the map (O(N))
	// since N is bounded by per-process usage; this is acceptable but
	// SHOULD use a maintained counter for the empty-prefix common
	// case if it becomes a hot path. UI status displays call
	// LenPrefix on every refresh tick.
	LenPrefix(prefix string) int
	CompareAndSwap(path string, expected, new hash.Hash) error
	CompareAndRemove(path string, expected hash.Hash) error
}

// CasError carries the failure shape of CompareAndSwap / CompareAndRemove.
// NotFound is true when no binding exists at the path. Otherwise Actual
// holds the current binding that didn't match expected.
type CasError struct {
	NotFound bool
	Actual   hash.Hash
}

func (e *CasError) Error() string {
	if e.NotFound {
		return "cas: path not bound"
	}
	return "cas: hash mismatch (actual " + e.Actual.String() + ")"
}

// ContextualWriter is an optional interface implemented by LocationIndex
// wrappers that can propagate execution context through tree change events.
// Implementations include NotifyingLocationIndex and NamespacedIndex.
// Callers should type-assert to ContextualWriter when they have execution
// context to pass through (e.g., tree handler with HandlerContext).
//
// SetWithContext returns a *CascadeResult describing the sync-phase cascade
// outcome (nil when no hooks are registered) and an error on storage failure.
// A non-nil error means the binding did NOT commit; callers MUST propagate.
// RemoveWithContext adds the cascade result as a third return value.
type ContextualWriter interface {
	SetWithContext(path string, h hash.Hash, ctx *MutationContext) (*CascadeResult, error)
	RemoveWithContext(path string, ctx *MutationContext) (hash.Hash, bool, *CascadeResult, error)
}

// ConditionalWriter is an optional interface for a write that commits only
// if the path still holds what the caller read: expected's binding, or no
// binding where expected is the zero hash. The read and the write are one
// step, so no other write to the path lands between them. A mismatch commits
// nothing, fires no event and returns *CasError (NotFound or Actual).
//
// It is how an operation that read a path and decided from that read writes
// it without clobbering a concurrent write: an apply binding a version's
// trie into a live tree that puts are also writing (REVISION, A-16c-1).
// RemoveIfWithContext with a zero expected is satisfied by an unbound path
// and removes nothing.
type ConditionalWriter interface {
	SetIfWithContext(path string, expected, h hash.Hash, ctx *MutationContext) (*CascadeResult, error)
	RemoveIfWithContext(path string, expected hash.Hash, ctx *MutationContext) (*CascadeResult, error)
}

// ErrConditionalUnsupported is a ConditionalWriter wrapper's answer when the
// index it wraps cannot write conditionally. A caller that needs the
// condition fails on it, never falls back to an unconditional write.
var ErrConditionalUnsupported = errors.New("location index: conditional write not supported")

// HoldsExpected reports whether a binding read as (cur, bound) is what a
// ConditionalWriter's expected names: no binding for the zero hash, else
// that hash. On a mismatch it returns the *CasError to report.
func HoldsExpected(cur hash.Hash, bound bool, expected hash.Hash) (bool, error) {
	switch {
	case expected.IsZero() && !bound:
		return true, nil
	case expected.IsZero():
		return false, &CasError{Actual: cur}
	case !bound:
		return false, &CasError{NotFound: true}
	case cur != expected:
		return false, &CasError{Actual: cur}
	}
	return true, nil
}
