package capability

import (
	"errors"
	"fmt"
	"go.entitychurch.org/entity-core-go/core/ecf"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ErrExceedsCaller is S-15's refusal: authority a peer would create or sign
// at a caller's request is not a subset of the caller's presented capability.
// Wire: 403 scope_exceeds_authority.
var ErrExceedsCaller = errors.New("exceeds the caller's presented capability")

// WithinCaller is S-15 rule 1: grants ⊆ the caller's presented capability,
// by §6.2's subset relation for `request` (the relation `request` step 3
// uses). The minted grants are the local peer's, read in the local frame; the
// caller's are read in its capability's granter frame (§5.5a, rev 13 §5).
// Empty grants are always within. A caller with no decodable capability
// bounds nothing above empty.
func WithinCaller(grants []types.GrantEntry, caller entity.Entity, callerFrame, localPeerID crypto.PeerID) error {
	if len(grants) == 0 {
		return nil
	}
	cd, err := types.CapabilityTokenDataFromEntity(caller)
	if err != nil {
		return fmt.Errorf("%w: no presented capability to bound it (%v)", ErrExceedsCaller, err)
	}
	if !IsAttenuated(types.CapabilityTokenData{Grants: grants}, types.CapabilityTokenData{Grants: cd.Grants}, localPeerID, callerFrame, localPeerID) {
		return ErrExceedsCaller
	}
	return nil
}

// CallerBound is what S-15 rules 2 and 3 stamp on a mint at a caller's
// request: expires_at no later than the presented capability's (nil when it
// has none), and minted_under = its content hash (B C-10). The peer sets
// both; whatever the caller supplied for either is dropped.
type CallerBound struct {
	ExpiresAt   *uint64
	MintedUnder hash.Hash
}

// BoundFromCaller reads rules 2 and 3 of 0.8.3.26 §6.2 *Mints at a caller's
// request* off the caller's presented capability. A presented capability whose
// expires_at is not later than now would give the mint an empty interval: that
// is refused with ErrCapabilityExpired (403 capability_expired), so a peer
// never stores a grant that is already empty (arch revision 15 ruling 5). It
// can happen to a token dispatch admitted, because dispatch allows the skew S
// past expires_at and a mint does not.
func BoundFromCaller(caller entity.Entity) (CallerBound, error) {
	cd, err := types.CapabilityTokenDataFromEntity(caller)
	if err != nil {
		return CallerBound{}, fmt.Errorf("%w: no presented capability (%v)", ErrExceedsCaller, err)
	}
	var exp *uint64
	if cd.ExpiresAt != nil {
		e := *cd.ExpiresAt
		if now := FreshnessNow(); e <= now {
			return CallerBound{}, fmt.Errorf("%w: the presented capability expires at %d, not later than the mint at %d", ecerrors.ErrCapabilityExpired, e, now)
		}
		exp = &e
	}
	return CallerBound{ExpiresAt: exp, MintedUnder: caller.ContentHash}, nil
}

// ErrParentLink is S-15 rule 3's refusal: the capability a mint recorded as
// its `parent` is no longer valid or has been revoked. It wraps the sentinel
// the wire mapping reads (ErrCapabilityRevoked, ErrCapabilityExpired,
// ErrCapabilityNotYetValid).
type ErrParentLink struct {
	Err    error
	Parent hash.Hash
}

func (e *ErrParentLink) Error() string {
	return fmt.Sprintf("parent %s: %v", e.Parent, e.Err)
}

func (e *ErrParentLink) Unwrap() error { return e.Err }

// CheckParentLink is S-15 rule 3's reader: the `parent` a mint at a caller's
// request recorded is checked for validity (S-8) and revocation (S-7), from
// durable state only. It is not a §5.5 chain link — the minted thing's granter
// is this peer and the parent's grantee is the caller — so no linkage is
// checked across it. An unresolvable parent is revoked, as is_revoked reads an
// unresolvable link.
//
// The read follows minted_under at every hop (core §6.2 rule 3, read as rule
// 4's walk; arch -21-f §4, keystone F371): when the named token's chain ends
// at a root that was itself minted under another token — a handler's grant,
// minted at its caller's request — that token is read the same way, so
// revoking the caller's token ends every own-behalf mint built under it, at
// any depth. Before, the read stopped at the root, and a grant two hops below
// a revoked caller stayed live (TestRule3ReadsEveryMintedUnderHop).
func CheckParentLink(parent hash.Hash, cs store.ContentStore, li store.LocationIndex) error {
	seen := map[hash.Hash]bool{}
	for {
		if seen[parent] || len(seen) > maxChainDepth {
			return &ErrParentLink{Err: fmt.Errorf("%w: the minted_under walk cycles or exceeds %d hops", ecerrors.ErrCapabilityRevoked, maxChainDepth), Parent: parent}
		}
		seen[parent] = true
		next, err := checkOneParentLink(parent, cs, li)
		if err != nil || next == nil {
			return err
		}
		parent = *next
	}
}

// checkOneParentLink is one hop of CheckParentLink: the named token and its
// persisted §5.5 chain. It returns the minted_under of the chain's root, if
// that root carries one, for the next hop.
func checkOneParentLink(parent hash.Hash, cs store.ContentStore, li store.LocationIndex) (*hash.Hash, error) {
	ent, ok := cs.Get(parent)
	if !ok {
		return nil, &ErrParentLink{Err: fmt.Errorf("%w: parent does not resolve", ecerrors.ErrCapabilityRevoked), Parent: parent}
	}
	// Core -H H1 at stored authority (§6.5): the persisted chain is read as
	// a chain, so every link of it is a system/capability/token.
	if err := linkIsCapabilityToken(ent); err != nil {
		return nil, &ErrParentLink{Err: fmt.Errorf("%w: %v", ecerrors.ErrCapabilityRevoked, err), Parent: parent}
	}
	pd, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		return nil, &ErrParentLink{Err: fmt.Errorf("%w: parent does not decode (%v)", ecerrors.ErrCapabilityRevoked, err), Parent: parent}
	}
	switch CapabilityValidNow(pd) {
	case NotYetValid:
		return nil, &ErrParentLink{Err: ecerrors.ErrCapabilityNotYetValid, Parent: parent}
	case PastEnd:
		return nil, &ErrParentLink{Err: ecerrors.ErrCapabilityExpired, Parent: parent}
	}
	// -41-C F9 (DRAFT 3): "valid" is §5.5's, and §5.5 judges every link of a
	// chain by one predicate. The chain is the one this peer persisted when
	// it minted (PersistCallerChain); a link it no longer holds makes the
	// chain not valid. Before, only the named token's own interval was read,
	// so an ancestor that had expired kept the grant minted under it alive.
	chain, err := CollectAuthorityChain(ent, StoreResolver(cs))
	if err != nil {
		return nil, &ErrParentLink{Err: fmt.Errorf("%w: the persisted chain is not held (%v)", ecerrors.ErrCapabilityRevoked, err), Parent: parent}
	}
	for _, link := range chain[1:] {
		if err := linkIsCapabilityToken(link); err != nil {
			return nil, &ErrParentLink{Err: fmt.Errorf("%w: %v", ecerrors.ErrCapabilityRevoked, err), Parent: parent}
		}
		ld, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return nil, &ErrParentLink{Err: fmt.Errorf("%w: link %s does not decode (%v)", ecerrors.ErrCapabilityRevoked, link.ContentHash, err), Parent: parent}
		}
		switch CapabilityValidNow(ld) {
		case NotYetValid:
			return nil, &ErrParentLink{Err: fmt.Errorf("%w: ancestor %s", ecerrors.ErrCapabilityNotYetValid, link.ContentHash), Parent: parent}
		case PastEnd:
			return nil, &ErrParentLink{Err: fmt.Errorf("%w: ancestor %s", ecerrors.ErrCapabilityExpired, link.ContentHash), Parent: parent}
		}
	}
	if IsRevoked(ent, RevocationContext{ContentStore: cs, LocationIndex: li}) {
		return nil, &ErrParentLink{Err: ecerrors.ErrCapabilityRevoked, Parent: parent}
	}
	rd := pd
	if len(chain) > 1 {
		if rd, err = types.CapabilityTokenDataFromEntity(chain[len(chain)-1]); err != nil {
			return nil, &ErrParentLink{Err: fmt.Errorf("%w: root does not decode (%v)", ecerrors.ErrCapabilityRevoked, err), Parent: parent}
		}
	}
	return rd.MintedUnder, nil
}

// PersistCallerChain makes S-15 rule 3's reader answerable after the request
// that minted (S-10): the caller's presented capability and every ancestor
// link, resolved through the request's view, are stored durably. A link the
// view cannot resolve is an error — the mint would record a parent its reader
// reads as revoked.
func PersistCallerChain(caller entity.Entity, view, durable store.ContentStore) error {
	current := caller
	seen := map[hash.Hash]bool{}
	for !seen[current.ContentHash] {
		seen[current.ContentHash] = true
		if _, err := durable.Put(current); err != nil {
			return fmt.Errorf("persist link %s: %w", current.ContentHash, err)
		}
		cd, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return fmt.Errorf("link %s does not decode: %w", current.ContentHash, err)
		}
		if cd.Parent == nil {
			return nil
		}
		next, ok := view.Get(*cd.Parent)
		if !ok {
			return fmt.Errorf("link %s does not resolve through the request's view", *cd.Parent)
		}
		current = next
	}
	return nil
}

// PolicyEntryLive reports whether a policy entry grants anything (0.8.3.26
// §6.2 `configure`): not when its expires_at has passed (§5.5, on this peer's
// clock and skew) or its parent link fails. An entry the peer wrote itself
// carries neither field and is always live. A dead entry is not absent: see
// DeadPolicyEntry.
func PolicyEntryLive(e types.CapabilityPolicyEntryData, cs store.ContentStore, li store.LocationIndex) bool {
	if e.ExpiresAt != nil && ValidityAt(0, e.ExpiresAt, FreshnessNow(), Skew()) != Valid {
		return false
	}
	if e.MintedUnder != nil && CheckParentLink(*e.MintedUnder, cs, li) != nil {
		return false
	}
	return true
}

// DeadPolicyEntry is what a dead entry resolves to: it keeps its restrictions
// and loses its allowances (core post-0.8.3.25 B C-9, DRAFT 2, ruled). It still
// matches, so it suppresses the fallback to `default` (0.8.3.26 §6.2
// `configure`; keystone F98), and its ttl_ms still sets the lifetime of what is
// minted under it. Its grants contribute nothing, and its expires_at no longer
// caps that mint: it bounded what the entry granted, and the entry now grants
// nothing. Capping by it made a named identity's floor born expired, worse
// than a stranger's (keystone F100). The result is not re-checked for
// liveness; callers decide that before calling this.
func DeadPolicyEntry(e types.CapabilityPolicyEntryData) types.CapabilityPolicyEntryData {
	e.Grants = []types.GrantEntry{}
	e.ExpiresAt = nil
	return e
}

// DecodePolicyEntry reads the entity bound at a policy path (core -F
// Amendment 3 F12, §12.3). One whose type is not
// system/capability/policy-entry, or whose data does not decode as a policy
// entry — its minted_under included — is an error. Its reader takes such an
// entry as dead (UnreadablePolicyEntry), never as absent: an entry is found by
// its path, so one stored there matches, and read as absent a corrupted entry
// that restricted an identity would fall back to `default`, which may grant
// more (§5.1, §3.6). minted_under null decodes as absent (§1.3).
func DecodePolicyEntry(ent entity.Entity) (types.CapabilityPolicyEntryData, error) {
	if ent.Type != types.TypeCapPolicyEntry {
		return types.CapabilityPolicyEntryData{}, fmt.Errorf("the entity at a policy path is a %s, not a %s", ent.Type, types.TypeCapPolicyEntry)
	}
	return types.CapabilityPolicyEntryDataFromEntity(ent)
}

// UnreadablePolicyEntry is what an entry the peer cannot read resolves to
// (-F F12): it matches, so it suppresses `default`, and it grants nothing. It
// carries no ttl_ms and no expires_at, since neither could be read; what the
// floor alone grants under it is minted as under no entry.
func UnreadablePolicyEntry() types.CapabilityPolicyEntryData {
	return types.CapabilityPolicyEntryData{Grants: []types.GrantEntry{}}
}

// UndecodablePolicyEntry is what a held policy entry that does not decode
// resolves to (-F F12, as Amendment 5 F16 reads it, §14.3): dead, so it
// matches and grants nothing, and a field of it that does decode still binds
// as a dead entry's restriction does (§4.4). Only ttl_ms is such a field: a
// ttl_ms member that decodes as an unsigned integer sets the floor token's
// lifetime, and one that does not is no value (§3.6) and absent. An entity
// of another type carries no policy fields, so nothing of it is read.
func UndecodablePolicyEntry(ent entity.Entity) types.CapabilityPolicyEntryData {
	out := UnreadablePolicyEntry()
	if ent.Type != types.TypeCapPolicyEntry {
		return out
	}
	raw, ok, err := mapMember(ent.Data, ttlMsKey)
	if err != nil || !ok {
		return out
	}
	var ttl uint64
	if ecf.Decode(raw, &ttl) == nil {
		out.TTLMs = &ttl
	}
	return out
}

// ttlMsKey is the text key "ttl_ms", as ECF encodes it.
var ttlMsKey = func() []byte {
	b, err := ecf.Encode("ttl_ms")
	if err != nil {
		panic(err)
	}
	return b
}()

// ClampToEntry lowers a mint's expires_at to the policy entry's (rev 14
// S-15: a token minted under an entry expires no later than it).
func ClampToEntry(exp *uint64, e types.CapabilityPolicyEntryData) *uint64 {
	if e.ExpiresAt == nil {
		return exp
	}
	if exp == nil || *e.ExpiresAt < *exp {
		v := *e.ExpiresAt
		return &v
	}
	return exp
}
