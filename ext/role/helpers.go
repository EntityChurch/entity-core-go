package role

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// resolveGranterOrLocal returns the granter peer_id for a cap — the frame its
// bare wildcards canonicalize against (§PR-8). A cap with no granter is a
// synthetic one built here for an RL2 check (the role's own grants, a
// scope-as-cap), whose conceptual granter is this peer; that is the only case
// that frames at the local peer.
//
// A granter that does not resolve is an error, never the local frame. Under
// core rev 7 R-1 nothing a request carries reaches the store, so "not found"
// is an ordinary outcome, and falling back to this peer would read a foreign
// granter's bare `*` as covering this peer's whole namespace — the §5.5a
// cross-peer escalation (py found it live in its own frame resolver,
// ROUTING-2026-10-08-b-entity-core-rust-entity-core-go-entity-system-architecture-your-GO-1-and-GO-2-answered-at-py-six-readings-confirmed-and-the-quota-half-nobody-drives §1).
// Dispatch resolves the caller's granter through the same request view first,
// so a caller's capability never reaches here unresolvable; the refusal is for
// the day that stops being true.
func resolveGranterOrLocal(hctx *handler.HandlerContext, capData types.CapabilityTokenData) (crypto.PeerID, error) {
	if capData.Granter.IsZero() {
		return hctx.LocalPeerID, nil
	}
	return capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
}

// attenuatedUnderGranter is IsAttenuated with the child — the synthetic
// capability this peer would sign — read in the LOCAL frame, and the caller's
// capability in its granter's (EXTENSION-ROLE §4.3 step 5 under proposal
// POST-0.8.3.31-A E7, core §5.5a surface 4). Framing both at the caller's
// granter (the reading before X-12) admitted a role wider than the assigner
// held and refused one inside it. An unresolvable granter is not attenuated.
func attenuatedUnderGranter(hctx *handler.HandlerContext, child, parent types.CapabilityTokenData) bool {
	frame, err := resolveGranterOrLocal(hctx, parent)
	if err != nil {
		return false
	}
	return capability.IsAttenuated(child, parent, hctx.LocalPeerID, frame, hctx.LocalPeerID)
}

// nowMillis returns the current Unix time in milliseconds — the timestamp
// shape used across the spec (assigned_at, excluded_at, created_at).
func nowMillis() uint64 {
	return uint64(time.Now().UnixMilli())
}

// effectiveExpiresAt resolves the expiration to use on a role-derived
// capability token per EXTENSION-ROLE v2.0 §5.3 — MIN_DEFINED over the
// absolute bounds (the role TTL enters through roleTTLBound, never raw;
// core -N's max_delegation_ttl clamp is applied after, MintCarry.ClampExpiry)
// four bound sources (parent, role TTL, caller cap; the handler-policy
// source is collapsed into role TTL for this impl since it has no
// separate handler-policy plumb). Each source is *uint64 with nil
// meaning "no bound from this source"; the result is nil only if all
// three are nil. The conventional formula:
//
//	MIN_DEFINED(parent.expires_at, role.ttl, caller_capability.expires_at)
//
// Both the issued cap's ExpiresAt and the RL2 hypothetical use this
// helper so the attenuation check matches what would actually be minted
// (avoids "RL2 OK at issue, chain-invalid at use" surface — see V7 §5.6
// strict nil-vs-finite check).
func effectiveExpiresAt(parentExpires, roleTTL, callerExpires *uint64) *uint64 {
	var out *uint64
	for _, v := range []*uint64{parentExpires, roleTTL, callerExpires} {
		if v == nil {
			continue
		}
		if out == nil || *v < *out {
			out = v
		}
	}
	return out
}

// parentCapExpires returns the ExpiresAt of the handler-grant cap that
// authorized this dispatch, or nil if the cap is empty or undecodable.
// This is the `parent.expires_at` source in §5.3's MIN_DEFINED formula —
// the parent of the role-derived cap chain.
func parentCapExpires(hctx *handler.HandlerContext) *uint64 {
	if hctx == nil || hctx.HandlerGrant.ContentHash.IsZero() {
		return nil
	}
	data, err := types.CapabilityTokenDataFromEntity(hctx.HandlerGrant)
	if err != nil {
		return nil
	}
	return data.ExpiresAt
}

// roleTTLBound is §5.3's role.ttl term for a token minted at createdAt.
// role.ttl is a DURATION, so it enters the minimum as createdAt + ttl; a sum
// that is not representable is absent from the minimum, never saturated
// (ROLE §5.3, "role.ttl is a duration, and an unrepresentable one is
// DROPPED"; core -N Am. 1 §10.3, R-A5). Until 2026-12-10 go entered the
// duration as an absolute expires_at, so a role with ttl 60000 minted tokens
// that expired in 1970.
func roleTTLBound(createdAt uint64, ttl *uint64) *uint64 {
	if ttl == nil || *ttl > math.MaxUint64-createdAt {
		return nil
	}
	v := createdAt + *ttl
	return &v
}

// roleMetadataTTL extracts the `ttl` field from a role definition's
// opaque metadata blob. Returns nil if metadata is empty, undecodable,
// or has no `ttl` key. The TTL is a convention — RoleData.Metadata is
// cbor.RawMessage to keep the role schema open to domain-specific
// fields; the spec singles out `ttl` as the conventional lifetime hint.
//
// Per §5.3 v2.0, this feeds the role-TTL source of MIN_DEFINED.
func roleMetadataTTL(meta cbor.RawMessage) *uint64 {
	if len(meta) == 0 {
		return nil
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(meta, &m); err != nil {
		return nil
	}
	raw, ok := m["ttl"]
	if !ok {
		return nil
	}
	var ttl uint64
	if err := cbor.Unmarshal(raw, &ttl); err != nil {
		return nil
	}
	return &ttl
}

// isExcluded is the shared exclusion-check helper per §6.2. A single tree
// read against system/role/{context}/excluded/{peer_id_hex}. Called by:
//
//   - Runtime assign (§4.3 step 4b — layer 2 of R7).
//   - Startup-time L0 derivation (§4.5 — phase 7 wires this).
//   - Re-derive cascade (§5.5 — phase 5 wires this).
//
// Implementations MUST share this helper across the role handler, the L0
// path, and any opt-in layer-3 callers (per §6.2).
func isExcluded(li store.LocationIndex, context string, peerHash hash.Hash) bool {
	if li == nil {
		return false
	}
	return li.Has(ExclusionPath(context, peerHash))
}

// resolveTemplates substitutes {context} and {peer_id} in a grant entry's
// path values per §5.2. Template resolution is purely textual — no path
// normalization or validation. The resolved paths are validated as part
// of normal grant verification.
//
// Per v1.6 SI-1: the {peer_id} substitution uses lowercase hex of the
// assignee's system/peer content_hash (same form as the path-segment
// {peer_id_hex}). Earlier drafts used Base58 PeerID — that was wrong;
// every non-root peer reference in the system uses hex of system/hash.
func resolveTemplates(g types.GrantEntry, ctxValue string, peerHash hash.Hash) types.GrantEntry {
	// An unreadable grant satisfies nothing (§3.6, 0.8.3.24) and is never
	// re-encoded. Rebuilding it field by field below would drop its unreadable
	// mark and turn a dead grant into a readable empty one — narrower, but now
	// mintable. Pass it through untouched so every downstream gate still sees it.
	if !g.ShapeReadable() {
		return g
	}
	repl := strings.NewReplacer(
		"{context}", ctxValue,
		"{peer_id}", HashHex(peerHash),
	)
	out := types.GrantEntry{
		Handlers:    resolveScope(g.Handlers, repl),
		Resources:   resolveScope(g.Resources, repl),
		Operations:  resolveScope(g.Operations, repl),
		Constraints: g.Constraints,
		Allowances:  g.Allowances,
	}
	if g.Peers != nil {
		s := resolveScope(*g.Peers, repl)
		out.Peers = &s
	}
	return out
}

func resolveScope(s types.CapabilityScope, repl *strings.Replacer) types.CapabilityScope {
	out := types.CapabilityScope{}
	if len(s.Include) > 0 {
		out.Include = make([]string, len(s.Include))
		for i, p := range s.Include {
			out.Include[i] = repl.Replace(p)
		}
	}
	if len(s.Exclude) > 0 {
		out.Exclude = make([]string, len(s.Exclude))
		for i, p := range s.Exclude {
			out.Exclude[i] = repl.Replace(p)
		}
	}
	return out
}

// resolveGrants applies resolveTemplates to a slice of grant entries.
func resolveGrants(grants []types.GrantEntry, ctxValue string, peerHash hash.Hash) []types.GrantEntry {
	out := make([]types.GrantEntry, len(grants))
	for i, g := range grants {
		out[i] = resolveTemplates(g, ctxValue, peerHash)
	}
	return out
}

// loadRoleDefinition reads a role definition from the local index/store.
// Returns (def, true) on success, or (zero, false) if the binding is
// missing or the entity is the wrong type. The path argument is peer-
// relative; NamespacedIndex canonicalizes during the lookup.
func loadRoleDefinition(cs store.ContentStore, li store.LocationIndex, path string) (types.RoleData, bool) {
	if cs == nil || li == nil {
		return types.RoleData{}, false
	}
	h, ok := li.Get(path)
	if !ok {
		return types.RoleData{}, false
	}
	ent, ok := cs.Get(h)
	if !ok || ent.Type != types.TypeRole {
		return types.RoleData{}, false
	}
	def, err := types.RoleDataFromEntity(ent)
	if err != nil {
		return types.RoleData{}, false
	}
	return def, true
}

// loadDerivedTokenLink reads the linkage entity for (peer, role) in
// `context`. Returns (link, true) on success or (zero, false) if no
// linkage exists. Used by re-derive (to find T_old) and delegate (to
// find the parent cap per SI-22).
func loadDerivedTokenLink(cs store.ContentStore, li store.LocationIndex, context string, peerHash hash.Hash, roleName string) (types.RoleDerivedTokenLinkData, bool) {
	link, ok, _ := loadDerivedTokenLinkChecked(cs, li, context, peerHash, roleName)
	return link, ok
}

// loadDerivedTokenLinkChecked is loadDerivedTokenLink with a store failure
// kept apart from "no link" (G-5): unassign revokes what the link names, so a
// link it could not read must not read as nothing to revoke.
func loadDerivedTokenLinkChecked(cs store.ContentStore, li store.LocationIndex, context string, peerHash hash.Hash, roleName string) (types.RoleDerivedTokenLinkData, bool, error) {
	if cs == nil || li == nil {
		return types.RoleDerivedTokenLinkData{}, false, nil
	}
	h, ok, err := store.GetChecked(li, DerivedTokenLinkPath(context, peerHash, roleName))
	if err != nil || !ok {
		return types.RoleDerivedTokenLinkData{}, false, err
	}
	ent, ok, err := store.GetEntityChecked(cs, h)
	if err != nil {
		return types.RoleDerivedTokenLinkData{}, false, err
	}
	if !ok || ent.Type != types.TypeRoleDerivedTokenLink {
		return types.RoleDerivedTokenLinkData{}, false, nil
	}
	link, err := types.RoleDerivedTokenLinkDataFromEntity(ent)
	if err != nil {
		return types.RoleDerivedTokenLinkData{}, false, nil
	}
	return link, true, nil
}

// issuedCap is the result of issueRoleDerivedCap: the cap entity, its
// content hash, the storage path the cap was bound at, and the V7 §3.5
// invariant pointer path its signature was bound at (the sole signature
// location for role-derived caps — no sibling copy; see
// issueRoleDerivedCap step 4). Rollback/sweep sites unbind both precisely.
type issuedCap struct {
	CapHash          hash.Hash
	CapPath          string
	SigInvariantPath string
}

// issueRoleDerivedCap creates and persists a role-derived capability
// token per §5.1 + R4 storage path (v1.6). Steps:
//
//  1. Build a CapabilityTokenData with the derived grants. Granter is
//     the local peer's identity (single-sig); grantee is `granteeHash`
//     (the recipient's system/peer content_hash, taken directly from
//     the path segment per SI-8 — no PeerID-to-hash resolution required).
//     Parent points at the handler's grant or the delegator's role-derived
//     cap (per §5.6).
//  2. Encode + put into the content store.
//  3. Bind the cap at system/capability/grants/role-derived/{context}/{peer_id_hex}/{token_hash_hex}.
//  4. Sign the cap's content hash with the local peer's keypair and
//     bind the signature ONLY at the V7 §3.5 invariant pointer path
//     /{signer}/system/signature/{target_hex}. ROLE deliberately does
//     not keep a sibling {capPath}/signature copy: EXTENSION-ROLE pins
//     the cap *storage* path but is silent on the signature path and
//     delegates chain verification to V7 (§ "Identity-entity
//     availability ... is V7's responsibility, not role's"), so V7 §3.5
//     governs and the invariant pointer is the single canonical
//     location. (Contrast EXTENSION-IDENTITY §6.0e/PI-10, which
//     normatively mandates the sibling for controller caps.) v7.44 MUST:
//     a role-derived cap is the B-rooted chain root for cross-peer
//     continuations (EXTENSION-CONTINUATION §4.2 case 3) and must be
//     discoverable to the standard chain-transport collector.
//
// The linkage entity (SI-5) is written separately by callers that
// need it — assign + re-derive call writeRoleDerivedTokenLink after
// this function. Delegate does NOT write linkage (the (C, role)
// linkage slot belongs to C's own assignment, if any; delegation caps
// don't participate in unassign-by-linkage lookup).
func issueRoleDerivedCap(
	hctx *handler.HandlerContext,
	kp crypto.Keypair,
	localIdentity entity.Entity,
	context string,
	granteeHash hash.Hash,
	derivedGrants []types.GrantEntry,
	parent hash.Hash,
	createdAt uint64,
	expiresAt *uint64,
	caveats *types.DelegationCaveats,
) (issuedCap, error) {
	tok := types.CapabilityTokenData{
		Grants:    derivedGrants,
		Granter:   types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:   granteeHash,
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
		Nonce:     capability.NewNonce(),
		// Core -N rule 4: the depth a mint at a caller's request leaves
		// (roleMintCarry); nil for a mint no caller's chain restricts.
		DelegationCaveats: caveats,
	}
	if !parent.IsZero() {
		p := parent
		tok.Parent = &p
	}
	if err := tok.ValidateStructure(); err != nil {
		return issuedCap{}, err
	}
	capEnt, err := tok.ToEntity()
	if err != nil {
		return issuedCap{}, err
	}
	if _, err := hctx.Store.Put(capEnt); err != nil {
		return issuedCap{}, err
	}
	capPath := RoleDerivedTokenPath(context, granteeHash, capEnt.ContentHash)

	// Sign the cap, and keep the signature at the V7 §3.5 invariant pointer
	// through system/signature:keep (companion DRAFT 8 item 25: ROLE §5.1's
	// local peer keeps through keep) before the cap is bound: a statement is
	// not reachable before it is verifiable, so the cap is retained until its
	// binding (DRAFT 9 item 6). ROLE keeps no sibling copy — see the function
	// doc, step 4.
	sig := kp.Sign(capEnt.ContentHash.Bytes())
	sigData := types.SignatureData{
		Target: capEnt.ContentHash,
		Signer: localIdentity.ContentHash,

		Signature: sig,
	}
	sigEnt, err := sigData.ToEntity()
	if err != nil {
		return issuedCap{}, err
	}
	kept, release, err := hctx.KeepSignatureAhead(sigEnt, localIdentity)
	defer release()
	if err != nil {
		return issuedCap{}, fmt.Errorf("keep role-derived cap signature: %w", err)
	}
	if _, err := hctx.TreeSet(capPath, capEnt.ContentHash, "role-derived-cap"); err != nil {
		return issuedCap{}, fmt.Errorf("bind role-derived cap %s: %w", capPath, err)
	}
	// Core -K K3 (ROLE companion): a role-derived ROOT is recorded at mint,
	// before it leaves; a delegated one is a child and is not.
	if tok.Parent == nil {
		if err := hctx.RecordIssuance(capEnt); err != nil {
			return issuedCap{}, fmt.Errorf("role-derived cap: %w", err)
		}
	}
	sigInvariantPath := kept.Path

	return issuedCap{
		CapHash:          capEnt.ContentHash,
		CapPath:          capPath,
		SigInvariantPath: sigInvariantPath,
	}, nil
}

// writeRoleDerivedTokenLink writes the (peer, role) linkage entity
// pointing at capHash so unassign / re-derive can locate the cap by
// (peer, role) tuple per SI-5. Called by assign + re-derive; NOT
// called by delegate (delegation caps don't participate in this
// lookup — their lifecycle is governed by chain validation against
// the delegator's parent cap).
func writeRoleDerivedTokenLink(
	hctx *handler.HandlerContext,
	context string,
	peerHash hash.Hash,
	roleName string,
	capHash hash.Hash,
	issuedAt uint64,
) error {
	linkData := types.RoleDerivedTokenLinkData{
		TokenHash: capHash,
		IssuedAt:  issuedAt,
	}
	linkEnt, err := linkData.ToEntity()
	if err != nil {
		return err
	}
	if _, err := hctx.Store.Put(linkEnt); err != nil {
		return err
	}
	if _, err := hctx.TreeSet(DerivedTokenLinkPath(context, peerHash, roleName), linkEnt.ContentHash, "role-derived-token-link"); err != nil {
		return fmt.Errorf("bind role-derived token link: %w", err)
	}
	return nil
}

// roleDerivedCapSigInvariantPath returns the V7 §3.5 invariant pointer
// path the role-derived cap's signature was bound at by
// issueRoleDerivedCap (signer = the local peer; target = capHash). The
// sweeps bind/unbind via this so the invariant path is removed in
// lock-step with the cap, matching the bind side exactly (no drift —
// hctx.LocalPeerID is the same peer_id string issueRoleDerivedCap
// recovers from localIdentity).
func roleDerivedCapSigInvariantPath(hctx *handler.HandlerContext, capHash hash.Hash) string {
	return types.InvariantSignaturePath(hctx.LocalPeerID.String(), capHash)
}

// sweepRoleDerivedTokens deletes every role-derived cap binding for
// `peerHash` in `context` and returns the hashes of the removed tokens.
// Implements §6.1 layer 1 (exclusion → token revocation) and the §4.4
// IA12 step-3 sweep for unassign. Both flows converge on V7 §5.1's
// standard `is_revoked` mechanism for downstream rejection.
//
// Per v1.6 SI-7: broad sweep — deletes every cap bound at the subtree on
// this peer regardless of which fleet peer issued. Linkage entities at
// the sibling subtree are also removed (callers responsible for any
// per-role narrowing).
//
// The role-derived cap's signature lives only at the V7 §3.5 invariant
// pointer path (keyed by cap hash, in a different subtree — removed
// explicitly per cap). Returned hashes are the cap entity hashes (not
// signatures or linkage entities).
//
// A listing or a revocation the store could not complete is an error (G-5):
// the caller answers it, never 200 with what it could not revoke left live.
func sweepRoleDerivedTokens(hctx *handler.HandlerContext, context string, peerHash hash.Hash) ([]hash.Hash, error) {
	if hctx == nil || hctx.LocationIndex == nil {
		return nil, nil
	}
	prefix := RoleDerivedPeerPrefix(context, peerHash)
	entries, err := store.ListChecked(hctx.LocationIndex, prefix)
	if err != nil {
		return nil, err
	}
	// ROLE 2.10: every marker is written before any index is removed. A
	// marker that does not land returns before anything is unbound, so no
	// token is left live behind an index that is already gone.
	revoked := make([]hash.Hash, 0, len(entries))
	for _, e := range entries {
		if err := revokeRoleDerived(hctx, e.Hash, "role-derived-sweep"); err != nil {
			return nil, err
		}
		revoked = append(revoked, e.Hash)
	}
	for _, e := range entries {
		hctx.TreeRemove(e.Path, "role-derived-sweep")
		hctx.TreeRemove(roleDerivedCapSigInvariantPath(hctx, e.Hash), "role-derived-sweep-invariant-sig")
	}
	// Also clear linkage entities for this peer (all roles).
	linkPrefix := roleRoot + "/" + context + "/" + derivedSeg + "/" + HashHex(peerHash) + "/"
	for _, e := range hctx.LocationIndex.List(linkPrefix) {
		hctx.TreeRemove(e.Path, "role-derived-link-sweep")
	}
	return revoked, nil
}

// sweepRoleDerivedTokensForRole revokes role-derived caps for a specific
// (peer, role) — used by unassign when a single role is being removed
// (per §4.4 IA12). Looks up the linkage entity to find the cap to
// revoke. Returns the hashes of caps whose bindings were removed.
//
// If no linkage exists for the (peer, role) tuple, returns an empty
// slice (no caps to revoke — assignment may have predated v1.6 linkage,
// or the cap was already revoked).
func sweepRoleDerivedTokensForRole(hctx *handler.HandlerContext, context string, peerHash hash.Hash, roleName string) ([]hash.Hash, error) {
	if hctx == nil || hctx.LocationIndex == nil || hctx.Store == nil {
		return nil, nil
	}
	link, ok, err := loadDerivedTokenLinkChecked(hctx.Store, hctx.LocationIndex, context, peerHash, roleName)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	revoked := []hash.Hash{}
	if err := revokeRoleDerived(hctx, link.TokenHash, "unassign-revoke"); err != nil {
		return nil, err
	}
	capPath := RoleDerivedTokenPath(context, peerHash, link.TokenHash)
	// The marker above is the revocation; the unbind is housekeeping, and a
	// failed one is not reported as removed.
	if _, removed, _, err := hctx.TreeRemove(capPath, "unassign-revoke"); err == nil && removed {
		revoked = append(revoked, link.TokenHash)
	}
	hctx.TreeRemove(roleDerivedCapSigInvariantPath(hctx, link.TokenHash), "unassign-revoke-invariant-sig")
	hctx.TreeRemove(DerivedTokenLinkPath(context, peerHash, roleName), "unassign-link-remove")
	return revoked, nil
}

// revokeReDerivedOld revokes T_old after re-derive has issued T_new (§5.5
// issue-first): exactly the token the (peer, role) linkage named before the
// re-derive, never the peer's whole prefix. That prefix also holds the caps
// of the peer's other roles and the delegations it received, which §2.2
// multi-role keeps live. Returns the revoked hash, or nothing when there was
// no prior linkage or it already named T_new.
func revokeReDerivedOld(hctx *handler.HandlerContext, context string, peerHash hash.Hash, old, fresh hash.Hash) []hash.Hash {
	if hctx == nil || hctx.LocationIndex == nil || old.IsZero() || old == fresh {
		return nil
	}
	if err := revokeRoleDerived(hctx, old, "re-derive-revoke"); err != nil {
		// Not reported as revoked: T_old's marker was not written. The
		// cascade's error channel is G-5's remainder.
		return nil
	}
	hctx.TreeRemove(RoleDerivedTokenPath(context, peerHash, old), "re-derive-revoke")
	hctx.TreeRemove(roleDerivedCapSigInvariantPath(hctx, old), "re-derive-revoke-invariant-sig")
	return []hash.Hash{old}
}

// rollBackIssuedCap is §6.6(a): a cap issued while an exclusion landed is
// revoked by marker, then unbound as bookkeeping. It was bound and readable,
// and anyone who fetched it in that window holds a cap only a marker ends.
func rollBackIssuedCap(hctx *handler.HandlerContext, cap issuedCap, reason string) {
	_ = revokeRoleDerived(hctx, cap.CapHash, reason) // best effort on a path already failing
	hctx.TreeRemove(cap.CapPath, reason)
	hctx.TreeRemove(cap.SigInvariantPath, reason)
}

// revokeRoleDerived writes the revocation marker for a role-derived
// capability (core rev 3 S-7: markers are the sole revocation authority).
// Unassign, exclude and re-derive are the role layer's explicit decision that
// the token no longer stands, so each writes a marker; the path removals that
// follow are housekeeping of the index and revoke nothing on their own.
// Non-capability entries under a swept prefix are skipped.
//
// A read or a marker write that fails is returned, never reported as a
// revocation (G-5, S-2's class): a sweep that answers 200 having written no
// marker leaves every token it names live.
func revokeRoleDerived(hctx *handler.HandlerContext, h hash.Hash, reason string) error {
	if hctx == nil || hctx.Store == nil {
		return nil
	}
	ent, ok, err := store.GetEntityChecked(hctx.Store, h)
	if err != nil {
		return err
	}
	if !ok || ent.Type != types.TypeCapToken {
		return nil
	}
	_, err = hctx.RevokeCapability(h, reason)
	return err
}

// roleMintCarry is core -N rule 4 at a role-derived mint, which is a root
// minted at a caller's request (ROLE §5.1, §5.3 item 4, RL2): it stands as a
// child of the caller's presented leaf, whichever handler makes it (-N Am. 1
// §10.5, R-A6). So the rule reads the caller's chain, never the role
// handler's grant: that grant bounds the token's lifetime (§5.3 item 1),
// never its position. denied reports that a delegation caveat of that chain
// forbids the mint (403 capability_denied, before RL2); the carry is still
// returned, for a caller that does not refuse. A mint with no grants is
// never refused for a caveat (N-e); the caller decides that.
func roleMintCarry(hctx *handler.HandlerContext, createdAt uint64) (carry capability.MintCarry, denied error) {
	return hctx.MintCaveats(hctx.CallerCapability, createdAt)
}

// roleMintExpiry is a role-derived token's expires_at at a mint at
// createdAt: §5.3's MIN_DEFINED over the handler grant's expires_at, the
// role's ttl (a duration, roleTTLBound) and the caller's expires_at, then
// clamped within the least max_delegation_ttl of the caller's chain (core -N
// rule 4; -N Am. 1 §10.3: an overflowing bound drops out).
func roleMintExpiry(carry capability.MintCarry, createdAt uint64, handlerGrant, roleTTL, caller *uint64) *uint64 {
	return carry.ClampExpiry(createdAt, effectiveExpiresAt(handlerGrant, roleTTLBound(createdAt, roleTTL), caller))
}
