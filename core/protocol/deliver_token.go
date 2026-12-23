package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The internal deliver_token — EXTENSION-CONTINUATION §4.2 Step 4, the second
// line:
//
//	execute.deliver_to    = continuation.data.deliver_to
//	execute.deliver_token = generate_internal_deliver_token(continuation.data.deliver_to)
//
// Go implemented the first line and not the second, for as long as cross-peer
// continuations have existed. The gap is invisible same-impl and fatal
// cross-impl, and the reason is worth keeping next to the fix.
//
// When a dispatched EXECUTE carries `deliver_to`, the peer that SERVICES it
// (B) authors the result delivery back to the requester (A). The far side runs
// V7 §5.2's `grantee == author` check on whatever capability that delivery
// presents, so B needs a cap naming B as grantee. Nothing in the request
// carried one: the remote branch passed `callerCtx.HandlerGrant`, which is the
// grant the CALLER holds — its grantee is the caller, never B.
//
// With no usable token, B has to improvise the delivery's authority, and the
// three implementations improvise differently:
//
//   - go's B sees a token that does not name it (`tokenGranteeIs` fails) and
//     falls back to the connection's session capability. On a dialed
//     connection that cap happens to be the one the far side granted us, so it
//     verifies — which is why go→go passed. async.go's own comment already
//     called this "works by accident."
//   - rust's B presents the inbound dispatch capability, whose grantee is A,
//     and authors as itself — so A refuses `403 capability_denied,
//     grantee != author`, and the result never lands.
//
// Neither peer is wrong. The dispatch was malformed at the source: it named a
// delivery it did not authorize. This mint is that missing authorization.
//
// Shape, per §4.2's authority table (the "result deliver_token" row): rooted
// at the installer (self-rooted here — we are the peer whose inbox receives
// the delivery, so we are the root), granted to the result-delivering peer
// (B's engine), scoped to exactly the one delivery — one handler, one
// resource path, one operation.
//
// mintDeliverToken returns the cap entity, its detached signature, and the
// local identity entity. All three MUST travel in the dispatched envelope's
// `included`: the far side walks cap → signature → granter identity, and a
// root cap with no signature is rejected `missing_signature` at the §5.5 chain
// walk.
//
// It refuses to mint — and the caller keeps the pre-existing behaviour — when
// the delivery target is not us. A peer cannot root authority over a third
// peer's inbox, and the §4.2 table does not ask it to: the token's root and
// the delivery's destination are the same seat by construction.
//
// The token lives no longer than the dispatch window (§3.6a: `expires_at <=
// the continuation's own dispatch window`; §4.3: the dispatch capability's
// TTL bounds that window): the earliest expires_at on the chain of window,
// the capability the dispatch that asks for this delivery runs under. A
// window with no end gets DeliverTokenLifetimeMs, because §3.6a names no value
// for that case and a token naming a delivery should not outlive any plausible
// one. A window already ended mints nothing (§6.2 Mints at a caller's request,
// rule 2): ErrCapabilityExpired.
func (d *Dispatcher) mintDeliverToken(targetPeerID crypto.PeerID, deliverTo *types.DeliverySpec, window entity.Entity, included map[hash.Hash]entity.Entity) (capEnt, sigEnt, identEnt entity.Entity, err error) {
	// The grantee is the SERVICING peer's identity-entity content hash —
	// what verify resolves and compares to the author — never the peer_id
	// string. Conflating the two mints a cap that fails `grantee_mismatch`
	// one field over (the same hazard BuildReentryGrantEnvelope documents).
	granteeHash, err := ResolveRemoteIdentityHash(targetPeerID, nil)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf("deliver_token: grantee hash underivable: %w", err)
	}

	grant, err := d.DeliverTokenGrant(deliverTo)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, err
	}

	localIdentity, err := d.LocalKeypair.IdentityEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf("deliver_token: local identity: %w", err)
	}

	now := capability.FreshnessNow()
	// Core -N rule 4: what the token passes on is bounded by the delegation
	// caveats of the capability it is minted at the request of. Refused
	// before anything is signed or recorded.
	carry, err := d.deliverTokenCarry(window, included, now)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, err
	}
	end := now + DeliverTokenLifetimeMs
	if w, ok := d.dispatchWindowEnd(window, included); ok && w < end {
		end = w
	}
	if c := carry.ClampExpiry(now, &end); c != nil {
		end = *c
	}
	if end <= now {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf(
			"%w: deliver_token: the dispatch window ended at %d, not later than the mint at %d", ecerrors.ErrCapabilityExpired, end, now)
	}

	capEnt, err = types.CapabilityTokenData{
		Grants:            []types.GrantEntry{grant},
		Granter:           types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:           granteeHash,
		CreatedAt:         now,
		Nonce:             capability.NewNonce(),
		ExpiresAt:         &end,
		DelegationCaveats: carry.Caveats(),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf("deliver_token: build cap entity: %w", err)
	}

	sigEnt, err = types.SignatureData{
		Target: capEnt.ContentHash,
		Signer: localIdentity.ContentHash,

		Signature: d.LocalKeypair.Sign(capEnt.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf("deliver_token: build cap signature entity: %w", err)
	}

	// Core -K K3: the token is presented back to this peer's inbox, so it is
	// recorded before it leaves; a mint that cannot record delivers nothing.
	if err := capability.RecordIssuance(d.Store, d.issuanceBind(), capEnt); err != nil {
		return entity.Entity{}, entity.Entity{}, entity.Entity{}, fmt.Errorf("deliver_token: %w", err)
	}

	return capEnt, sigEnt, localIdentity, nil
}

// deliverTokenCarry is core -N rule 4 (§6.2 Mints at a caller's request,
// §5.7 mint_caveats) on a result deliver_token: CONTINUATION §3.6a's Bounded
// by the installer is rules 1-4 (-N Am. 1 §10.7: rule 4 at a result delivery token), and -N Am. 1 §10.5 puts a
// mint at a caller's request as a child of the caller's presented leaf,
// whichever handler makes it. window is that capability: the resumer's at a
// resume (§3.7), the continuation's dispatch_capability at an advance (§3.6b:
// the advance's caller capability), else the dispatching handler's own grant,
// whose chain continues through its minted_under (Am. 1 §10.2). The token
// carries the max_delegation_depth that remains and lives within the least
// max_delegation_ttl in force; a caveat that forbids a child refuses the mint,
// 403 capability_denied. No window — the peer's own act — imposes nothing.
// A chain that does not resolve refuses, never mints unbounded.
func (d *Dispatcher) deliverTokenCarry(window entity.Entity, included map[hash.Hash]entity.Entity, now uint64) (capability.MintCarry, error) {
	if window.Type == "" {
		return capability.MintCarry{}, nil
	}
	resolve := func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if d.Store == nil {
			return entity.Entity{}, false
		}
		return d.Store.Get(h)
	}
	carry, err := capability.MintCaveatsFor(window, resolve, now)
	if err != nil {
		return capability.MintCarry{}, fmt.Errorf("deliver_token: %w", err)
	}
	return carry, nil
}

// DeliverTokenLifetimeMs is how long a result deliver_token lives when the
// dispatch window it is minted in has no end. EXTENSION-CONTINUATION §3.6a
// bounds the token by that window and names no value for an unbounded one;
// this is go's choice for that case, short enough that a token minted for one
// delivery is not a standing grant, and long enough for the dispatched work.
const DeliverTokenLifetimeMs uint64 = 10 * 60_000

// DeliverTokenGrant is the one grant a result deliver_token carries for
// deliverTo (§3.6a scope [MUST]: one handler, one path, one operation). It is
// exported so that what install bounds against the installer's capability
// (§3.6a v1.27, via HandlerContext.DeliverTokenGrant) is exactly what this
// peer will later mint.
func (d *Dispatcher) DeliverTokenGrant(deliverTo *types.DeliverySpec) (types.GrantEntry, error) {
	if deliverTo == nil || deliverTo.URI == "" {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: no delivery spec")
	}
	// delivery-spec.uri is a system/tree/path (core §3.11), and §1.4 lets a
	// path in a protocol message be fully qualified or peer-relative — a
	// relative one is scoped to the local peer. Qualify it before the
	// not-another-peer guard below, which a relative path satisfies by
	// meaning. (Requiring the entity:// scheme refused every spec-legal
	// relative deliver_to, surfacing as missing_deliver_token:
	// entity-workbench-go ROUTING-2026-11-11-b §1.)
	absURI := qualifyDeliveryURI(deliverTo.URI, d.LocalPeerID)
	parsed, err := entity.ParseURI(absURI)
	if err != nil {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: parse delivery URI %q: %w", deliverTo.URI, err)
	}
	if parsed.PeerID != string(d.LocalPeerID) {
		return types.GrantEntry{}, fmt.Errorf(
			"deliver_token: delivery target %s is not this peer — we cannot root authority over another peer's inbox", parsed.PeerID)
	}
	if parsed.Path == "" {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: delivery URI names no path")
	}
	// §3.6a scope [MUST]: exactly one path and one operation. A `*` in either
	// makes the grant a pattern — a standing grant over the inbox namespace,
	// not one delivery (py ROUTING-2026-11-07-b §4, B-9).
	if DeliverToNamesAPattern(deliverTo) {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: delivery spec %s %s names a pattern, not one path and one operation (CONTINUATION §3.6a)", deliverTo.URI, deliverTo.EffectiveOperation())
	}

	// The handler dimension is checked against the RESOLVED handler pattern
	// at the receiving side, not against the request path. We are that
	// receiving side, so resolve it exactly rather than guessing a prefix —
	// a grant naming `system/inbox/rexec-result-x` where the check compares
	// `system/inbox` is a cap that verifies nothing.
	if d.Registry == nil {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: no handler registry to resolve the delivery pattern")
	}
	_, handlerPattern, ok := d.Registry.Resolve(parsed.Path)
	if !ok {
		return types.GrantEntry{}, fmt.Errorf("deliver_token: no handler serves %s", parsed.Path)
	}

	// Resources in ABSOLUTE `/{peer_id}/rest` form. Cap resource patterns
	// canonicalize against the GRANTER's namespace (V7 §5.5 / PR-8) and we
	// are the granter, so the peer-relative form would resolve to the same
	// place here — but the absolute form says so explicitly and survives the
	// token being re-verified anywhere else in the chain.
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{entity.NormalizePath(absURI)}},
		Operations: types.CapabilityScope{Include: []string{deliverTo.EffectiveOperation()}},
	}, nil
}

// qualifyDeliveryURI returns uri as an entity URI: an entity URI unchanged,
// an absolute path `/{peer_id}/rest` (§1.4: HasPrefix "/") as its URI, and a
// peer-relative path in the local peer's namespace.
func qualifyDeliveryURI(uri string, local crypto.PeerID) string {
	switch {
	case strings.HasPrefix(uri, entity.Scheme):
		return uri
	case strings.HasPrefix(uri, "/"):
		return entity.PathToURI(uri)
	}
	return entity.PathToURI(store.QualifyPath(string(local), uri))
}

// dispatchWindowEnd is the earliest expires_at on window's chain, its parents
// resolved from included, then the store. A chain that does not resolve past
// the leaf is read as far as it does: the window is never later than what was
// read. false when no link read has an end, or window is not a capability.
func (d *Dispatcher) dispatchWindowEnd(window entity.Entity, included map[hash.Hash]entity.Entity) (uint64, bool) {
	var end uint64
	found := false
	seen := map[hash.Hash]bool{}
	cur := window
	for i := 0; i < 64 && cur.Type != "" && !seen[cur.ContentHash]; i++ {
		seen[cur.ContentHash] = true
		cd, err := types.CapabilityTokenDataFromEntity(cur)
		if err != nil {
			break
		}
		if cd.ExpiresAt != nil && (!found || *cd.ExpiresAt < end) {
			end, found = *cd.ExpiresAt, true
		}
		if cd.Parent == nil {
			break
		}
		next, ok := included[*cd.Parent]
		if !ok || next.ContentHash != *cd.Parent {
			if next, ok = d.Store.Get(*cd.Parent); !ok {
				break
			}
		}
		cur = next
	}
	return end, found
}

// deliverTokenExtras folds a minted token's three entities into an
// AsyncDelivery's Extras map, allocating it if needed. Over-inclusion is free
// (content-addressed dedup at the receiver); omission is a chain the far side
// cannot walk.
func deliverTokenExtras(ad *AsyncDelivery, ents ...entity.Entity) {
	if ad.Extras == nil {
		ad.Extras = make(map[hash.Hash]entity.Entity, len(ents))
	}
	for _, e := range ents {
		ad.Extras[e.ContentHash] = e
	}
}

// DeliverToNamesAPattern reports whether a delivery spec's path or operation
// carries a `*`, so the deliver_token minted for it would name a pattern
// where CONTINUATION §3.6a requires one path and one operation.
func DeliverToNamesAPattern(deliverTo *types.DeliverySpec) bool {
	return strings.Contains(deliverTo.URI, "*") || strings.Contains(deliverTo.EffectiveOperation(), "*")
}

// issuanceBind is the bind an issuance record written by the dispatcher
// itself goes through (core -K K3): the peer's own tree, or nil when this
// dispatcher has none, which RecordIssuance refuses.
func (d *Dispatcher) issuanceBind() func(string, hash.Hash) error {
	if d.LocationIndex == nil {
		return nil
	}
	return d.LocationIndex.Set
}

// resultDeliverToken is the deliver_token a dispatch carrying
// execOpts.DeliverTo presents to servicing, the peer that executes it and
// authors the delivery: the one execOpts carries, minted ahead by
// HandlerContext.MintDeliverToken, else one minted now. what names the
// delivery in a refusal. A mint the dispatcher cannot make is refused here,
// before anything is dispatched: 403 capability_expired when the dispatch
// window has ended (§6.2 Mints at a caller's request, rule 2), else
// 400 missing_deliver_token.
func (d *Dispatcher) resultDeliverToken(servicing crypto.PeerID, execOpts handler.ExecuteOpts, callerCtx *handler.HandlerContext, what string) (handler.DeliverToken, *handler.Response) {
	window := dispatchWindow(execOpts, callerCtx)
	included := includedByHash(execOpts.IncludedChain)
	// The window's chain as this dispatch carries it: a resumer's arrives in
	// the resume request's included, never in the dispatch's own chain.
	if callerCtx != nil {
		for h, e := range callerCtx.Included {
			if _, ok := included[h]; !ok {
				included[h] = e
			}
		}
	}
	if t := execOpts.DeliverToken; t != nil {
		if err := d.isTheTokenWeWouldMint(*t, servicing, execOpts.DeliverTo, window, included); err != nil {
			resp, _ := handler.NewErrorResponse(400, "missing_deliver_token", "cannot authorize "+what+": "+err.Error())
			return handler.DeliverToken{}, resp
		}
		return *t, nil
	}
	capEnt, sigEnt, identEnt, err := d.mintDeliverToken(servicing, execOpts.DeliverTo, window, included)
	if capability.IsMintCaveatDenied(err) {
		resp, _ := handler.NewErrorResponse(403, "capability_denied", "cannot authorize "+what+": "+err.Error())
		return handler.DeliverToken{}, resp
	}
	if errors.Is(err, ecerrors.ErrCapabilityExpired) {
		resp, _ := handler.NewErrorResponse(403, "capability_expired", err.Error())
		return handler.DeliverToken{}, resp
	}
	if err != nil {
		resp, _ := handler.NewErrorResponse(400, "missing_deliver_token", "cannot authorize "+what+": "+err.Error())
		return handler.DeliverToken{}, resp
	}
	return handler.DeliverToken{Capability: capEnt, Signature: sigEnt, Identity: identEnt}, nil
}

// isTheTokenWeWouldMint checks a deliver_token minted ahead of its dispatch
// against what mintDeliverToken would mint for it now: rooted at this peer
// and signed by it, granted to the servicing peer, carrying exactly the one
// grant DeliverTokenGrant gives deliverTo, and ending no later than the
// dispatch window. A token minted for another dispatch is not presented.
func (d *Dispatcher) isTheTokenWeWouldMint(t handler.DeliverToken, servicing crypto.PeerID, deliverTo *types.DeliverySpec, window entity.Entity, included map[hash.Hash]entity.Entity) error {
	td, err := types.CapabilityTokenDataFromEntity(t.Capability)
	if err != nil {
		return fmt.Errorf("deliver_token minted ahead: %w", err)
	}
	// The identity mintDeliverToken roots and signs under.
	local, err := d.LocalKeypair.IdentityEntity()
	if err != nil {
		return fmt.Errorf("deliver_token minted ahead: local identity: %w", err)
	}
	if granter, single := td.Granter.SingleHash(); !single || granter != local.ContentHash || td.Parent != nil {
		return fmt.Errorf("deliver_token minted ahead is not rooted at this peer")
	}
	if t.Signature.Type != types.TypeSignature || t.Identity.ContentHash != local.ContentHash {
		return fmt.Errorf("deliver_token minted ahead travels without this peer's signature and identity")
	}
	if sd, err := types.SignatureDataFromEntity(t.Signature); err != nil || sd.Target != t.Capability.ContentHash || sd.Signer != local.ContentHash {
		return fmt.Errorf("deliver_token minted ahead: its signature is not this peer's over it")
	}
	granteeHash, err := ResolveRemoteIdentityHash(servicing, nil)
	if err != nil || td.Grantee != granteeHash {
		return fmt.Errorf("deliver_token minted ahead is not granted to the servicing peer %s", servicing)
	}
	grant, err := d.DeliverTokenGrant(deliverTo)
	if err != nil {
		return err
	}
	want, _ := ecf.Encode([]types.GrantEntry{grant})
	got, _ := ecf.Encode(td.Grants)
	if !bytes.Equal(want, got) {
		return fmt.Errorf("deliver_token minted ahead does not grant this dispatch's deliver_to %s %s", deliverTo.URI, deliverTo.EffectiveOperation())
	}
	if end, ok := d.dispatchWindowEnd(window, included); ok && (td.ExpiresAt == nil || *td.ExpiresAt > end) {
		return fmt.Errorf("deliver_token minted ahead outlives the dispatch window (§3.6a)")
	}
	// Core -N rule 4, as at the mint: the depth it carries is the one that
	// remains under the window's chain, and it lives within the ttl in force.
	carry, err := d.deliverTokenCarry(window, included, td.CreatedAt)
	if err != nil {
		return err
	}
	want, _ = ecf.Encode(carry.Caveats())
	got, _ = ecf.Encode(td.DelegationCaveats)
	if !bytes.Equal(want, got) {
		return fmt.Errorf("deliver_token minted ahead does not carry the delegation restrictions that remain under the capability it was minted at the request of (core §6.2 rule 4)")
	}
	if c := carry.ClampExpiry(td.CreatedAt, nil); c != nil && (td.ExpiresAt == nil || *td.ExpiresAt > *c) {
		return fmt.Errorf("deliver_token minted ahead outlives the max_delegation_ttl in force (core §6.2 rule 4)")
	}
	return nil
}

// servicingPeer is the peer that executes a dispatch of uri: the peer uri
// names when it is another, else this one. It is the branch makeLocalExecute
// takes, so a token minted ahead names the peer the dispatch reaches.
func (d *Dispatcher) servicingPeer(uri string) (crypto.PeerID, error) {
	if !isRemoteURI(uri, d.LocalPeerID) {
		return d.LocalPeerID, nil
	}
	parsed, err := entity.ParseURI(uri)
	if err != nil {
		return "", err
	}
	return crypto.PeerID(parsed.PeerID), nil
}

// makeDeliverTokenMint is HandlerContext.MintDeliverToken for callerCtx: the
// mint makeLocalExecute makes at dispatch, made ahead of it.
func (d *Dispatcher) makeDeliverTokenMint(callerCtx *handler.HandlerContext) func(uri string, opts ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
	return func(uri string, opts ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
		execOpts := handler.ApplyOpts(opts)
		execOpts.DeliverToken = nil
		if execOpts.DeliverTo == nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "MintDeliverToken: the options carry no deliver_to")
			return handler.DeliverToken{}, resp
		}
		servicing, err := d.servicingPeer(uri)
		if err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_request", "sub-dispatch uri: "+err.Error())
			return handler.DeliverToken{}, resp
		}
		return d.resultDeliverToken(servicing, execOpts, callerCtx, "the result delivery")
	}
}
