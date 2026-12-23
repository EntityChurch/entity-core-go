package capability

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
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

// IssuedRootsFor is core -F F3 (§6.2 *Withdrawal reaches live connections*),
// as Amendment 1 §10.2 widened it and Amendment 3 §12.1–§12.2 restated it:
// every unrevoked root whose grantee is grantee and which this peer holds,
// through its issuance record or as a link of a chain that a stored entry
// carrying minted_under persisted. The tokens authenticate and renew
// delivered, at either end of a handshake, and those request minted, are
// named alike. A mint revokes nothing (-F F1), so an identity can hold
// several, and the session slot, which names the latest handshake token
// only, is never the answer.
//
// It reads no clock (-F F10). A root past its end is named too: expiry is a
// reading at one moment against one clock, and a clock that steps back would
// make a root the naming skipped valid again after a complete withdrawal.
// Only a revocation marker, which no clock changes, takes a root out. A peer
// that wants fewer markers drops an expired root's record (§5.1).
//
// The records alone are not the index. A record may be dropped at any time
// (§5.1), and a stored entry carrying minted_under does not read its root's
// record (§5.1, -F F6), so a handler or policy entry built under a token
// outlives the token's record. Named through the records only, a complete
// withdrawal would miss that root and leave what was built under it live.
// Which entries those are is the authority this peer stores (-F F14): an
// entry a reader here honors by its minted_under, at its home in this peer's
// own namespace (AuthorityHomes). An entity anywhere else carrying a field of
// that name is data, and is neither read nor counted.
//
// A complete withdrawal is the policy write, then a revoke of every root this
// names. What was delegated from one, and what was minted under one, ends with
// it (§5.1, §6.2 rule 3).
//
// What it cannot judge does not stop it (-F F14): it names every root it can
// judge and reports itself incomplete. A listing that fails is an error with
// nothing named. A record whose root is not stored, does not decode, or whose
// marker read fails is counted and reported in the error, and so is a stored
// authority entry whose bound entity is not held (F15), whose minted_under
// does not decode (its data not a map included, §15.3), or whose chain does
// not resolve to a root; the roots it could judge are still returned. A
// withdrawal is complete when a naming that returns no error has been
// followed by the revoke of every root it names (F18); an entry repaired or
// removed is judged by calling this again, never by reading the store later.
func IssuedRootsFor(cs store.ContentStore, li store.LocationIndex, grantee hash.Hash) ([]hash.Hash, error) {
	if cs == nil || li == nil {
		return nil, fmt.Errorf("%w: issued roots: no store or tree to read the records from", ecerrors.ErrStorage)
	}
	if grantee.IsZero() {
		return nil, fmt.Errorf("issued roots: no grantee named")
	}
	durable := store.DurableIndex(li)
	entries, err := store.ListChecked(durable, IssuedRoot+"/")
	if err != nil {
		return nil, storageErr("issued roots: list", err)
	}
	unjudged := 0
	var candidates []entity.Entity
	seen := make(map[hash.Hash]struct{}, len(entries))
	for _, e := range entries {
		root, ok := cs.Get(e.Hash)
		if !ok {
			unjudged++
			continue
		}
		seen[root.ContentHash] = struct{}{}
		candidates = append(candidates, root)
	}
	stored, storedUnjudged, err := storedAuthorityRoots(cs, durable)
	if err != nil {
		return nil, err
	}
	unjudged += storedUnjudged
	for _, root := range stored {
		if _, dup := seen[root.ContentHash]; dup {
			continue
		}
		seen[root.ContentHash] = struct{}{}
		candidates = append(candidates, root)
	}

	var out []hash.Hash
	for _, root := range candidates {
		data, err := types.CapabilityTokenDataFromEntity(root)
		if err != nil {
			unjudged++
			continue
		}
		if data.Grantee != grantee {
			continue
		}
		revoked, err := Revocation(root, RevocationContext{ContentStore: cs, LocationIndex: li})
		if err != nil {
			unjudged++
			continue
		}
		if !revoked {
			out = append(out, root.ContentHash)
		}
	}
	if unjudged > 0 {
		return out, fmt.Errorf("%w: issued roots: %d issuance record(s) or stored entries could not be judged (root not stored, undecodable, chain unresolved, or its marker unreadable); they may name this grantee", ecerrors.ErrStorage, unjudged)
	}
	return out, nil
}

// PeerConfigAuthority names the authority a peer_config record confers: the
// RECORD, by its content hash, on either road `configure` takes — at a
// caller's request (minted under the caller's capability, IDENTITY repair set
// §7.6 rule 1) or as the peer's own act. Its trusts_quorum, controllers and
// controller_grants are parameters no capability checks, so a generation under
// it exists only because `configure` wrote that exact record, and a record
// planted by tree put has none (binding-admits Am. 9 §22.2, the IDENTITY row;
// §20.1: no record arms by an absent field). Until 2026-12-11 it was named by
// minted_under alone, and a record with no minted_under was read as the
// peer's own and live. Bound at system/identity/peer-config. Every reader of the record asks it
// (binding-admits §23.4: an unproved record is not configured for any of
// them), storedAuthorityRoots included.
func PeerConfigAuthority(record hash.Hash) string {
	return "identity-configure:" + record.String()
}

// storedAuthorityRoots returns the root of every chain a stored entry
// carrying minted_under rests on, read from durable state, and a count of the
// entries it could not judge: a bound entity that is not held, a minted_under
// that does not decode as a hash, or one whose chain does not resolve to a
// root.
//
// Only the authority homes of this peer's own namespace are read (-F F14,
// AuthorityHomes): register's handler grants, configure's policy entries,
// IDENTITY's peer_config. Each persists the chain it rests on (§6.5 *a
// handler that stores authority for later*), so the root is held whether or
// not its record is. Another peer's namespace, and any path outside the
// homes, is not read: what is stored there is no authority a reader here
// honors. An entry whose data carries no minted_under, or minted_under null
// (§1.3), is not counted, and neither is a peer_config `configure` did not
// write (no generation under PeerConfigAuthority): unproved, it is absent for
// every reader (binding-admits §23.4), and a root it names rests nothing on
// this peer. A listing that fails is an error.
func storedAuthorityRoots(cs store.ContentStore, li store.LocationIndex) ([]entity.Entity, int, error) {
	bound, err := authorityBindings(li)
	if err != nil {
		return nil, 0, storageErr("issued roots: list stored entries", err)
	}
	durable := store.DurableContent(cs)
	ns := ""
	if n, ok := li.(interface{ LocalNS() string }); ok {
		ns = n.LocalNS()
	}
	unjudged := 0
	var roots []entity.Entity
	for _, b := range bound {
		e, ok := durable.Get(b.Hash)
		if !ok {
			unjudged++
			continue
		}
		if e.Type == types.TypeIdentityPeerConfig {
			armed, err := store.RetainsUnder(durable, store.BoundEffect(Canonicalize(b.Path, crypto.PeerID(ns)), PeerConfigAuthority(e.ContentHash)))
			if err != nil {
				unjudged++
				continue
			}
			if !armed {
				continue
			}
		}
		link, carries, err := storedMintedUnder(e)
		if err != nil {
			unjudged++
			continue
		}
		if !carries {
			continue
		}
		cur, ok := durable.Get(link)
		if !ok {
			unjudged++
			continue
		}
		root, err := chainRoot(cur, RevocationContext{ContentStore: durable, LocationIndex: li})
		if err != nil {
			unjudged++
			continue
		}
		roots = append(roots, root)
	}
	return roots, unjudged, nil
}

// AuthorityHomes are the homes of the authority this peer stores (-F F14,
// §14.1): the paths where a reader at this peer honors an entry by its
// minted_under. register's handler grants (§6.8 item 5), configure's policy
// entries, and IDENTITY's peer_config, each read at its own reader. An
// extension that stores authority carrying minted_under adds its home here,
// as its specification names it (§6.5). A home ending in "/" is a prefix;
// any other is one path.
var AuthorityHomes = []string{
	CapabilityGrantsRoot + "/",
	"system/capability/policy/",
	"system/identity/peer-config",
}

// authorityBindings lists every binding at an authority home of this peer's
// own namespace (-F F14). A namespaced index is listed under its local
// namespace; an index that is not one holds peer-relative paths only, and its
// bindings of no namespace are the peer's. Nothing outside the homes is read:
// an entity elsewhere that carries a field named minted_under is data no
// reader honors, so a withdrawal has nothing in it to end, and it neither
// names nor blocks the naming.
func authorityBindings(li store.LocationIndex) ([]store.LocationEntry, error) {
	ns := ""
	if n, ok := li.(interface{ LocalNS() string }); ok {
		ns = n.LocalNS()
	}
	var out []store.LocationEntry
	for _, home := range AuthorityHomes {
		prefix := home
		if ns != "" {
			prefix = "/" + ns + "/" + home
		}
		all, err := store.ListChecked(li, prefix)
		if err != nil {
			return nil, err
		}
		for _, e := range all {
			got, bare := store.SplitNamespace(e.Path)
			if ns != "" && got != ns {
				continue
			}
			if ns == "" && store.IsAbsolute(e.Path) {
				continue
			}
			if !strings.HasSuffix(home, "/") && bare != home {
				continue
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// storedMintedUnder reads the minted_under of a stored entry by the field,
// whatever the entry's type (-F F11): the top-level minted_under member of its
// data. carries is false for a map with no such member, or minted_under null
// (§1.3: null is absent). Data that is not a map does not decode, and neither
// does a member that is present and not a hash: each is an error, because the
// entry may rest on a root and that cannot be read (-F §15.3: *does not
// decode* is the decoder's verdict, and a withdrawal's completeness does not
// rest on the decoder being right).
func storedMintedUnder(e entity.Entity) (link hash.Hash, carries bool, err error) {
	if len(e.Data) == 0 || e.Data[0]>>5 != 5 { // CBOR major type 5: a map
		return hash.Hash{}, false, fmt.Errorf("data is not a map, so it does not decode")
	}
	raw, ok, err := mapMember(e.Data, mintedUnderKey)
	if err != nil {
		return hash.Hash{}, false, err
	}
	if !ok || (len(raw) == 1 && raw[0] == 0xf6) {
		return hash.Hash{}, false, nil
	}
	var h hash.Hash
	if err := ecf.Decode(raw, &h); err != nil {
		return hash.Hash{}, false, fmt.Errorf("minted_under does not decode as a hash: %w", err)
	}
	if h.IsZero() {
		return hash.Hash{}, false, nil
	}
	return h, true, nil
}

// mintedUnderKey is the text key "minted_under", as ECF encodes it.
var mintedUnderKey = func() []byte {
	b, err := ecf.Encode("minted_under")
	if err != nil {
		panic(err)
	}
	return b
}()

// mapMember finds the member of the CBOR map data whose key is, byte for
// byte, key, and returns its value. It reads the map item by item and never
// builds a Go map, so a key Go cannot hash (an array, a map) is passed over,
// not an error: whether an entry carries minted_under is a question about one
// member (-F §12.2), and the rest of the map is another extension's. Data that
// is not a well-formed CBOR map is an error.
func mapMember(data []byte, key []byte) (cbor.RawMessage, bool, error) {
	if len(data) == 0 || data[0]>>5 != 5 {
		return nil, false, fmt.Errorf("not a CBOR map")
	}
	n, hdr := uint64(data[0]&0x1f), 1
	switch {
	case n < 24:
	case n <= 27:
		w := 1 << (n - 24)
		if len(data) < 1+w {
			return nil, false, fmt.Errorf("truncated map header")
		}
		n = 0
		for _, b := range data[1 : 1+w] {
			n = n<<8 | uint64(b)
		}
		hdr = 1 + w
	default:
		// ECF maps are definite-length; anything else is not read.
		return nil, false, fmt.Errorf("map header 0x%02x is not a definite length", data[0])
	}
	dec := cbor.NewDecoder(bytes.NewReader(data[hdr:]))
	var found cbor.RawMessage
	for i := uint64(0); i < n; i++ {
		var k, v cbor.RawMessage
		if err := dec.Decode(&k); err != nil {
			return nil, false, fmt.Errorf("map key %d: %w", i, err)
		}
		if err := dec.Decode(&v); err != nil {
			return nil, false, fmt.Errorf("map value %d: %w", i, err)
		}
		if bytes.Equal(k, key) {
			if found != nil {
				return nil, false, fmt.Errorf("duplicate map key")
			}
			found = v
		}
	}
	if dec.NumBytesRead() != len(data)-hdr {
		return nil, false, fmt.Errorf("trailing bytes after the map")
	}
	return found, found != nil, nil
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
