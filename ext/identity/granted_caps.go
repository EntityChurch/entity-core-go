package identity

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IDENTITY repair set §7.9 (cut E, E-2): this peer names every controller cap
// it has granted and not marked, with its grantee and the link it was minted
// under, and both cascades read that, never the slots alone. A slot
// (peer-to-controller/{controller}) is where a controller's cap is bound; a
// later mint for the same controller binds over it without revoking it, so a
// cascade that walks the slots reaches only the last cap in each. Until cut E
// both of go's cascades did, and the §7.6 item 4 one recomputed the cap from
// the current record and compared hashes — which finds the current record's
// caps only, and with created_at fixed at 0 made a revoked cap impossible to
// mint again (the re-mint lockout, G-09d-1).
//
// The index is a tree subtree identity alone writes:
//
//	system/identity/granted-controller-caps/{link_hex}/{cap_hex}  → the cap
//	system/identity/granted-controller-caps/own/{cap_hex}         → the cap
//
// {link_hex} is the minted_under of the record the cap was minted from (§7.6
// rule 1); "own" holds caps minted from a record the peer wrote as its own
// act, which no link ends. The cap names its grantee. Like the events stream
// it is not part of the cross-peer sync surface (§5.2). An entry under a link
// keeps that link's chain retained for as long as it is indexed: replacing
// peer_config ends the replaced record's retention, and a link that no longer
// resolves reads as revoked, so without this a later record's configure would
// end every cap an earlier record minted.
const (
	grantedControllerCapsPrefix = "system/identity/granted-controller-caps"
	grantedOwnSegment           = "own"
)

func grantedLinkDir(link *hash.Hash) string {
	if link == nil || link.IsZero() {
		return grantedControllerCapsPrefix + "/" + grantedOwnSegment
	}
	return grantedControllerCapsPrefix + "/" + hexHash(*link)
}

func grantedCapPath(link *hash.Hash, capHash hash.Hash) string {
	return grantedLinkDir(link) + "/" + hexHash(capHash)
}

// grantedEffect is the retention an index entry holds on its link's chain.
func grantedEffect(path string) string {
	return store.EffectAt("identity-granted-controller-cap", path)
}

// grantedCap is one index entry.
type grantedCap struct {
	path string
	link *hash.Hash // nil under own
	hash hash.Hash
	data types.CapabilityTokenData
}

// listGrantedCaps reads the index from durable state.
func listGrantedCaps(cs store.ContentStore, li store.LocationIndex) []grantedCap {
	var out []grantedCap
	for _, e := range li.List(grantedControllerCapsPrefix + "/") {
		_, bare := store.SplitNamespace(e.Path)
		bare = strings.TrimPrefix(bare, "/")
		rest := strings.TrimPrefix(bare, grantedControllerCapsPrefix+"/")
		seg, _, ok := strings.Cut(rest, "/")
		if !ok {
			continue
		}
		var link *hash.Hash
		if seg != grantedOwnSegment {
			l, err := hash.ParseHex(seg)
			if err != nil {
				continue
			}
			link = &l
		}
		ent, ok := cs.Get(e.Hash)
		if !ok {
			continue
		}
		d, err := types.CapabilityTokenDataFromEntity(ent)
		if err != nil {
			continue
		}
		out = append(out, grantedCap{path: bare, link: link, hash: e.Hash, data: d})
	}
	return out
}

// sameTerms is whether two controller caps grant the same thing to the same
// controller: everything but created_at, the nonce and expires_at. "The same
// terms" (§6.0a phase 3, §6.0e) are the terms the caller sets — grants,
// grantee and link (the link is the index directory, compared by the
// caller) — and what a cap's lifetime is clamped to at its own mint is not
// one of them (core -N Am. 1 §10.5). The lifetime is judged by withinBound.
func sameTerms(a, b types.CapabilityTokenData) bool {
	a.CreatedAt, b.CreatedAt = 0, 0
	// The nonce is the mint's own identity, not a term (-K Amendment 3): a
	// re-applied grant with the same terms reuses the held cap.
	a.Nonce, b.Nonce = nil, nil
	a.ExpiresAt, b.ExpiresAt = nil, nil
	ea, err1 := a.ToEntity()
	eb, err2 := b.ToEntity()
	return err1 == nil && err2 == nil && ea.ContentHash == eb.ContentHash
}

// withinBound is whether a held cap is still within its own bound, so it is
// reused and never re-clamped (core -N Am. 1 §10.5): it has not ended (now),
// and its expires_at is exactly what a mint at its own created_at would give
// under today's terms — base, the record's and the controller certificate's
// bound, clamped within the link chain's least max_delegation_ttl (carry).
// So a re-apply reuses a cap whose clamp ran at its own mint, and a term that
// moved — a renewed certificate, a record bound that changed — mints fresh,
// as it did before the clamp (repair set §7.10's renewal).
func withinBound(held types.CapabilityTokenData, base *uint64, carry capability.MintCarry, now uint64) bool {
	if held.ExpiresAt != nil && *held.ExpiresAt <= now {
		return false
	}
	want := carry.ClampExpiry(held.CreatedAt, base)
	if (want == nil) != (held.ExpiresAt == nil) {
		return false
	}
	return want == nil || *want == *held.ExpiresAt
}

func capMarked(cs store.ContentStore, li store.LocationIndex, ent entity.Entity) bool {
	return capability.IsRevoked(ent, capability.RevocationContext{ContentStore: cs, LocationIndex: li})
}

// unindex removes an entry the peer has marked, and the retention it held on
// its link's chain (rule 1: granted AND not marked).
func unindex(hctx *handler.HandlerContext, g grantedCap) {
	hctx.TreeRemove(g.path, "identity-granted-cap-marked")
	if g.link != nil {
		_ = hctx.ReleaseEffect(grantedEffect(g.path))
	}
}

// markGranted marks every indexed cap sel picks and unindexes it. An entry
// already marked, by this cascade's earlier pass or by any other road, is
// unindexed and not counted, so a cascade that loops on marked > 0 reaches
// its fixed point. Returns how many it newly marked and how many it failed to.
func markGranted(hctx *handler.HandlerContext, reason string, sel func(grantedCap) bool) (marked, failed int) {
	dcs, dli := store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)
	for _, g := range listGrantedCaps(dcs, dli) {
		if ent, ok := dcs.Get(g.hash); ok && capMarked(dcs, dli, ent) {
			unindex(hctx, g)
			continue
		}
		if !sel(g) {
			continue
		}
		if _, err := hctx.RevokeCapability(g.hash, reason); err != nil {
			failed++
			continue
		}
		unindex(hctx, g)
		marked++
	}
	return marked, failed
}

// cascadeGrantee is §6.4's cascade by grantee (rule 2): every cap this peer
// granted to the revoked or retired controller, bound or not, is marked. The
// slot is read too, so a cap the index does not name is not missed; unbinding
// it is bookkeeping. No signature is removed (§6.4, v3.11).
func cascadeGrantee(hctx *handler.HandlerContext, grantee hash.Hash, reason string) (failed int) {
	if grantee.IsZero() {
		return 0
	}
	_, failed = markGranted(hctx, reason, func(g grantedCap) bool { return g.data.Grantee == grantee })
	slot := localPeerToControllerCapPath(grantee)
	if capHash, bound := hctx.LocationIndex.Get(slot); bound {
		if _, err := hctx.RevokeCapability(capHash, reason); err != nil {
			failed++
		}
	}
	hctx.TreeRemove(slot, reason)
	return failed
}

// cascadeLinks is §7.6 item 4's cascade (rule 2): every indexed cap whose link
// no longer holds — expired, revoked, or below a revoked link — is marked,
// whichever record is bound now. A marker it writes is a revocation in this
// namespace, so it re-enters: a link that is itself a controller cap this
// pass marked ends the caps minted under it. It runs to a fixed point.
func cascadeLinks(hctx *handler.HandlerContext) (failed int) {
	dcs, dli := store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)
	for {
		dead := map[hash.Hash]bool{}
		marked, f := markGranted(hctx, "identity-peer-config-link-revoked", func(g grantedCap) bool {
			if g.link == nil {
				return false
			}
			d, seen := dead[*g.link]
			if !seen {
				d = capability.CheckParentLink(*g.link, dcs, dli) != nil
				dead[*g.link] = d
			}
			return d
		})
		failed += f
		if marked == 0 {
			return failed
		}
	}
}

// grantController is rule 1 and rule 4 at a mint: the controller cap for
// controllerKey under the record's terms and link, indexed. An unmarked cap
// already indexed under the same link with the same terms, still within its
// own bound, is the grant, and is rebound at the slot — a re-apply of the
// same record mints nothing new and re-clamps nothing (core -N Am. 1 §10.5).
// Otherwise the cap is minted at the current time, and a mint that would
// reproduce a cap this peer has marked, or one indexed under another link,
// takes a later created_at. keep retains
// the link's chain for the entry; nil for a record with no link.
func grantController(
	w configureWriter,
	cs store.ContentStore,
	li store.LocationIndex,
	self entity.Entity,
	controllerKey hash.Hash,
	grants []types.GrantEntry,
	expiresAt *uint64,
	link *hash.Hash,
	keep func(effect string) error,
	mint func(types.CapabilityTokenData) (hash.Hash, error),
) (hash.Hash, error) {
	dcs, dli := store.DurableContent(cs), store.DurableIndex(li)
	now := nowMillis()
	want := controllerCapData(self, controllerKey, grants, expiresAt, now)
	// Core -N rule 4: a cap minted under a record a caller configured is a
	// child of the caller's presented leaf. The record is held by no one, so
	// the cap sits where the record sits, as a handshake token sits where its
	// policy entry does (-N Am. 1 §10.2); the controller holds the cap, so it
	// is the child. It carries the depth its link's chain leaves, and its
	// lifetime is clamped within the chain's least max_delegation_ttl (-N
	// Am. 1 §10.5, A-64-1 (4)); the record itself is not clamped (§10.3). A
	// chain that forbids a child — reachable only for a record with empty
	// controller_grants — or that does not resolve carries depth 0, fail
	// closed (§10.4).
	var carry capability.MintCarry
	if link != nil {
		carry = recordCarry(dcs, *link)
		want.DelegationCaveats = carry.Caveats()
		want.ExpiresAt = carry.ClampExpiry(want.CreatedAt, expiresAt)
	}
	dir := grantedLinkDir(link) + "/"
	granted := map[hash.Hash]bool{}
	for _, g := range listGrantedCaps(dcs, dli) {
		granted[g.hash] = true
		if !strings.HasPrefix(g.path, dir) || !sameTerms(g.data, want) || !withinBound(g.data, expiresAt, carry, now) {
			continue
		}
		ent, ok := dcs.Get(g.hash)
		// Core -K (§5.1): a cap this peer holds no issuance record of would be
		// refused when presented, so it is not the grant; mint fresh.
		if !ok || capMarked(dcs, dli, ent) || !capability.HoldsIssuanceRecord(dli, g.hash) {
			continue
		}
		if _, err := w.put(ent, localPeerToControllerCapPath(controllerKey), "configure-controller-cap"); err != nil {
			return hash.Hash{}, err
		}
		return g.hash, nil
	}
	// Rule 4, and the case it does not name: a cap is one grant, ended by one
	// link. Two records with the same terms minted in one millisecond would
	// mint the same bytes, and one cap under two links is ended by either —
	// revoking a later record's link would mark the earlier record's cap.
	// So a mint that would reproduce a cap this peer marked, OR one it has
	// granted and indexed under another link, takes a later created_at.
	for {
		ent, err := want.ToEntity()
		if err != nil {
			return hash.Hash{}, err
		}
		if !granted[ent.ContentHash] && !capMarked(dcs, dli, ent) {
			break
		}
		want.CreatedAt++
		if link != nil {
			want.ExpiresAt = carry.ClampExpiry(want.CreatedAt, expiresAt) // the clamp is the mint's
		}
	}
	// Core §6.2 rule 2 (-N Am. 3 §12): the clamp sets the lifetime and does
	// not exempt the mint. A cap left with none is never minted, on either
	// road: configure refuses first (403 capability_expired), and an arrival
	// under the record reports the refused effect and stores nothing.
	if want.ExpiresAt != nil && *want.ExpiresAt <= want.CreatedAt {
		return hash.Hash{}, fmt.Errorf("%w: the controller capability would have an empty validity interval (§6.2 rule 2)", ecerrors.ErrCapabilityExpired)
	}
	capHash, err := mint(want)
	if err != nil {
		return hash.Hash{}, err
	}
	capEnt, ok := dcs.Get(capHash)
	if !ok {
		capEnt, ok = cs.Get(capHash)
	}
	if !ok {
		return capHash, nil
	}
	// Core -K K3 (IDENTITY §6.0a companion): the controller cap is a root this
	// peer signed, recorded before the configure answer returns it.
	if err := capability.IsRoot(capEnt); err == nil {
		if _, err := w.put(capEnt, capability.IssuancePathFor(capHash), "issue"); err != nil {
			return hash.Hash{}, fmt.Errorf("%w: controller cap issuance record: %v", ecerrors.ErrStorage, err)
		}
	}
	path := grantedCapPath(link, capHash)
	if link != nil && keep != nil {
		if err := keep(grantedEffect(path)); err != nil {
			return hash.Hash{}, err
		}
	}
	if _, err := w.put(capEnt, path, "configure-controller-cap-index"); err != nil {
		return hash.Hash{}, err
	}
	return capHash, nil
}

// recordCarry is what a controller cap minted under a record whose link is
// link carries (core -N rule 4; capability.MintCaveats): the depth the
// link's chain leaves, and the least max_delegation_ttl that clamps its
// lifetime (-N Am. 1 §10.5). The clamp is relative to the mint time, so the
// reuse rule compares the terms the caller sets and lets a held cap within
// its own bound stand (sameTerms, withinBound). A chain that denies a child
// carries depth 0 and keeps its ttl clamp (-N Am. 1 §10.4); a link that does
// not resolve carries depth 0.
func recordCarry(cs store.ContentStore, link hash.Hash) capability.MintCarry {
	zero := uint64(0)
	under, ok := cs.Get(link)
	if !ok {
		return capability.MintCarry{Depth: &zero}
	}
	carry, err := capability.MintCaveatsFor(under, capability.StoreResolver(cs), nowMillis())
	if err != nil {
		carry.Depth = &zero
	}
	return carry
}
