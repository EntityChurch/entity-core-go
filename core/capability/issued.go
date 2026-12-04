package capability

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Issuance records — core post-0.8.3.33 -K (K2, K3; §5.1 "Issuance records",
// §5.5 Root trust).
//
// A root this peer signs is honored here only while the peer holds its own
// record of having issued it: a binding at system/capability/issued/{hex(h)}
// to the root's content hash h, written before the root leaves the peer. With
// no record the chain is refused 403 capability_denied. Before -K root trust
// consulted nothing stored, so the token was its own evidence, and a peer that
// kept its key and lost its tree re-admitted every root it had issued, revoked
// ones included (keystone F271).
//
// A record is not authority: a root also needs its signature and chain
// (VerifyChain). A record cannot un-revoke: IsRevoked is consulted beside it,
// never instead. A record may be dropped at any time; the root is then refused
// here, and that is not revocation.
const IssuedRoot = "system/capability/issued"

// IssuancePathFor is the record path for root h: the full 33-byte wire form,
// hex — the same encoding as RevocationPathFor.
func IssuancePathFor(h hash.Hash) string {
	return IssuedRoot + "/" + hex.EncodeToString(h.Bytes())
}

// IsIssuancePath reports whether path, bare or namespace-qualified, is an
// issuance record's.
func IsIssuancePath(path string) bool {
	_, bare := store.SplitNamespace(path)
	return strings.HasPrefix(bare, IssuedRoot+"/")
}

// RecordIssuance writes the issuance record of root through bind, after
// putting the root in cs. Every site that signs a presentable root calls it
// (or HandlerContext.RecordIssuance) before the root leaves the peer; a non-nil
// return fails the mint, and nothing is delivered. The error wraps
// ecerrors.ErrStorage (or ErrStorageFull), so it answers 500 / 507.
func RecordIssuance(cs store.ContentStore, bind func(path string, h hash.Hash) error, root entity.Entity) error {
	if cs == nil || bind == nil {
		return fmt.Errorf("%w: issuance record: no store or tree to write it to", ecerrors.ErrStorage)
	}
	if err := IsRoot(root); err != nil {
		return err
	}
	if !cs.Has(root.ContentHash) {
		if _, err := cs.Put(root); err != nil {
			return storageErr("issuance record: store root", err)
		}
	}
	if err := bind(IssuancePathFor(root.ContentHash), root.ContentHash); err != nil {
		return storageErr("issuance record: bind "+IssuancePathFor(root.ContentHash), err)
	}
	return nil
}

// IsRoot reports, as an error, whether e is not a root capability token. A
// child is never recorded: its chain's root is.
func IsRoot(e entity.Entity) error {
	data, err := types.CapabilityTokenDataFromEntity(e)
	if err != nil {
		return fmt.Errorf("issuance record: not a capability token: %w", err)
	}
	if data.Parent != nil {
		return fmt.Errorf("issuance record: %s has a parent; only a root is recorded", e.ContentHash)
	}
	return nil
}

// HoldsIssuanceRecord is -K's holds_issuance_record(h, ctx): a binding at h's
// record path whose value is h. It reads the DURABLE tree: a request-scoped
// overlay is the caller's bytes, and a record a caller can carry in is no
// record (store.DurableIndex).
func HoldsIssuanceRecord(li store.LocationIndex, h hash.Hash) bool {
	if li == nil {
		return false
	}
	got, ok := store.DurableIndex(li).Get(IssuancePathFor(h))
	return ok && got == h
}

// IssuedHere is the record half of root trust, at the issuer: it resolves the
// chain's root from capEntity (parents from the store, then included) and
// refuses with ErrCapabilityDenied when this peer holds no record of it. It is
// its own step in §6.5's order, immediately after revocation of every link
// (-K DRAFT 3 §3.3): every earlier step answers the same with or without the
// record, so no code a caller sees depends on record state it cannot observe.
// Call it after the revocation step, wherever a chain has been checked against
// the LOCAL peer. Where root trust is relaxed — the sender's
// presented-authority check of a root the target signed (§1.4 PD-2,
// outbound_authz) — the record is the target's and is not read here.
//
// An unresolvable or cyclic chain is refused: VerifyChain resolved it from
// included, so failing to here means the contexts disagree, and the check
// fails closed.
func IssuedHere(capEntity entity.Entity, included map[hash.Hash]entity.Entity, cs store.ContentStore, li store.LocationIndex) error {
	root, err := chainRoot(capEntity, RevocationContext{ContentStore: cs, LocationIndex: li, Included: included})
	if err != nil {
		return fmt.Errorf("%w: issuance record: %v", ecerrors.ErrCapabilityDenied, err)
	}
	if !HoldsIssuanceRecord(li, root.ContentHash) {
		return fmt.Errorf("%w: this peer holds no issuance record of root %s (§5.1)", ecerrors.ErrCapabilityDenied, root.ContentHash)
	}
	return nil
}

// chainRoot walks parent links to the chain's root.
func chainRoot(capEntity entity.Entity, rctx RevocationContext) (entity.Entity, error) {
	current := capEntity
	visited := make(map[hash.Hash]struct{}, 4)
	for {
		if _, seen := visited[current.ContentHash]; seen {
			return entity.Entity{}, fmt.Errorf("cycle at %s", current.ContentHash)
		}
		visited[current.ContentHash] = struct{}{}
		data, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return entity.Entity{}, fmt.Errorf("undecodable link %s: %v", current.ContentHash, err)
		}
		if data.Parent == nil {
			return current, nil
		}
		parent, ok, err := resolveCapAncestor(*data.Parent, rctx)
		if err != nil {
			return entity.Entity{}, fmt.Errorf("parent %s: %w", *data.Parent, err)
		}
		if !ok {
			return entity.Entity{}, fmt.Errorf("parent %s does not resolve", *data.Parent)
		}
		current = parent
	}
}

// SweepIssuanceRecords drops every record whose root expired more than S ago
// (-K DRAFT 2 §3.2 "When a record ends": after expires_at + S a record decides
// nothing, and a peer SHOULD drop it). A root with no expires_at keeps its
// record for as long as the peer means to honor it, so it is never swept here.
// Dropping is always safe under -K: it can only narrow.
//
// It acts on nothing it could not read. A listing that fails is returned as an
// error with nothing dropped; a record whose root is not in cs, or does not
// decode, is left for a sweep that can read it. Each drop is a
// CompareAndRemove of the binding it read, so a record re-bound meanwhile is
// not taken. Equal fields are one root with one record (§3.2), and every holder
// of an expired root is past S anyway, so one drop ends nothing still live.
func SweepIssuanceRecords(cs store.ContentStore, li store.LocationIndex, now uint64) (int, error) {
	if cs == nil || li == nil {
		return 0, fmt.Errorf("%w: issuance sweep: no store or tree", ecerrors.ErrStorage)
	}
	entries, err := store.ListChecked(li, IssuedRoot+"/")
	if err != nil {
		return 0, storageErr("issuance sweep: list", err)
	}
	s := Skew()
	dropped := 0
	for _, e := range entries {
		root, ok := cs.Get(e.Hash)
		if !ok {
			continue
		}
		data, err := types.CapabilityTokenDataFromEntity(root)
		if err != nil || data.ExpiresAt == nil {
			continue
		}
		if *data.ExpiresAt+s >= now {
			continue
		}
		if err := li.CompareAndRemove(e.Path, e.Hash); err != nil {
			var cas *store.CasError
			if errors.As(err, &cas) {
				continue
			}
			return dropped, storageErr("issuance sweep: drop "+e.Path, err)
		}
		dropped++
	}
	return dropped, nil
}

func storageErr(what string, err error) error {
	if ecerrors.Is(err, ecerrors.ErrStorage) {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%w: %s: %v", ecerrors.ErrStorage, what, err)
}
