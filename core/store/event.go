package store

import (
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// ChangeType describes the kind of mutation to a location index entry.
type ChangeType int

const (
	ChangeCreated  ChangeType = iota // New path added
	ChangeModified                   // Existing path updated to new hash
	ChangeDeleted                    // Path removed
)

// MutationContext carries execution metadata from the handler that triggered
// a tree mutation. Present when the mutation was made via SetWithContext or
// RemoveWithContext; nil for plain Set/Remove calls (e.g., during peer init).
type MutationContext struct {
	AuthorHash           hash.Hash       // Content hash of the caller's identity entity
	CapabilityHash       hash.Hash       // Content hash of the capability that authorized this specific write
	CallerCapabilityHash hash.Hash       // Content hash of the external caller's capability (may differ from CapabilityHash for handler-authorized writes; zero for autonomous)
	HandlerPattern       string          // Handler that processed the operation (e.g., "system/tree")
	Operation            string          // Operation name (e.g., "put", "merge")
	ChainID              string          // Causal correlation from bounds context (may be empty)
	ParentChainID        string          // Parent chain's chain_id; set when continuation dispatches sub-chain (G-7)
	CascadeDepth         *uint64         // Current cascade depth from bounds (G-3, SYSTEM-COMPOSITION §3.4)
	Clock                cbor.RawMessage // Structured clock state (system/clock/state); set by clock sync hook at position 2 (F6, CLOCK v1.3)
	ClockType            string          // Type name for Clock field (e.g., "system/clock/state"); empty when clock not installed
	// KeepCarried keeps, through system/signature:keep, a signature by
	// signer over target that the request making this write carries. It is
	// how a sync hook — the receiving extension — keeps a synced statement's
	// signatures (companion DRAFT 4 item 22). It reports whether one was
	// carried. Nil when the write has no request (autonomous, or seed).
	KeepCarried func(target, signer hash.Hash) (bool, error) `cbor:"-"`
	// WriteBinds reports whether the write making this binding also binds
	// h at another of its paths: one tree:merge binds many entities, in no
	// fixed order. A keeper selects from bound state together with what the
	// same write binds, never from what the request merely carries
	// (companion DRAFT 13 item 42). Nil when the write binds one entity.
	WriteBinds func(h hash.Hash) bool `cbor:"-"`
	// Scope is the write making this binding when that write binds more
	// than one entity (tree:merge): a hook whose verdict depends on another
	// binding the same write makes defers it to the scope, which runs it once
	// after the write's last binding. Nil when the write binds one entity —
	// judge now.
	Scope *WriteScope `cbor:"-"`
	// Supplied returns an entity the request making this write carried in
	// `included`, by the hash the peer recomputes, never by the map key the
	// request chose. Nil when the write has no request.
	Supplied func(h hash.Hash) (entity.Entity, bool) `cbor:"-"`
	// PrincipalMay reports whether the principal whose request made this
	// write may perform operation on path in handlerPattern's frame: its own
	// capability read in its granter frame, never a handler's grant or serve
	// bound. With no principal it passes only on the peer's own act (core -C
	// Amendment 1). It is resolved when the write is made, so a consumer
	// reading the event later judges the writer, not its own context. Nil
	// when unknown: a consumer grants nothing on a nil PrincipalMay.
	PrincipalMay func(handlerPattern, operation, path string) bool `cbor:"-"`
}

// WriteScope is one write that binds many entities, in no fixed order. A
// sync hook judging a binding against state another binding of the same
// write supplies (a cert against its quorum, a recovery against the publish
// that seeds its anchor) registers a finisher here rather than judging an
// incomplete tree; the write runs every finisher after its last binding,
// including when it fails part-way, so nothing it bound goes unjudged.
type WriteScope struct {
	names     map[string]bool
	finishers []func()
}

// Defer registers fn under name, once: a second registration under the same
// name is ignored and reports false. Finishers run in registration order.
func (w *WriteScope) Defer(name string, fn func()) bool {
	if w.names == nil {
		w.names = make(map[string]bool)
	}
	if w.names[name] {
		return false
	}
	w.names[name] = true
	w.finishers = append(w.finishers, fn)
	return true
}

// Finish runs every registered finisher, once.
func (w *WriteScope) Finish() {
	fs := w.finishers
	w.finishers = nil
	for _, fn := range fs {
		fn()
	}
}

// TreeChangeEvent describes a single mutation to the location index.
// Path is a qualified path (e.g., "{peerID}/data/foo") — the real path as
// stored in the tree. PeerID is a convenience field extracted from the path.
type TreeChangeEvent struct {
	Path         string    // Qualified path (with peer ID prefix)
	PeerID       string    // Peer whose tree was mutated (extracted from Path)
	Hash         hash.Hash // Current hash (zero for deletes)
	PreviousHash hash.Hash // Previous hash (zero for creates)
	ChangeType   ChangeType
	Context      *MutationContext // Execution context; nil when unknown
}
