package peerwiring

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

// RemoteTreeInboxRelayResolver reads §3.5 inbox-relay declarations from
// a remote peer's tree (the REGISTRY primary holder per §3.5, or any
// secondary holder that serves the canonical path). For each lookup it
// issues `system/tree:get` to one or more configured registry peers in
// order; the first verifying decl wins. All forged-redirection defenses
// from the local-tree resolver are repeated here — the response is
// returned only if the V7 §5.2 signature verifies against the destination
// peer-id.
//
// The resolver does not depend on any particular REGISTRY binding shape.
// It expects the registry peer to expose the same canonical path
// `system/peer/inbox-relay/{dest_peer_id}` + `/{dest_peer_id}/system/signature/{decl_hash}`
// in its tree as the local-tree resolver does. Per spec §3.5 the
// REGISTRY is named as the primary HOLDER (not as a binding-shape), so
// any registry-substrate impl that exposes the standard tree under
// REGISTRY's namespace satisfies this contract.
//
// Use composed with the local-tree resolver via ChainedInboxRelayResolver
// to honor the §3.5 "REGISTRY primary, secondary holders may serve too"
// arrangement:
//
//	peer.WithRelayInboxRelayResolver(peerwiring.Chain(
//	    peerwiring.NewRemoteTreeInboxRelayResolver(p, registryPeerIDs...),
//	    peerwiring.NewTreeInboxRelayResolver(p),
//	))
type RemoteTreeInboxRelayResolver struct {
	peer        *peer.Peer
	registryIDs []string
	// timeout bounds each per-registry remote tree:get round-trip so a
	// slow/unreachable registry can't stall the relay handler. The full
	// chain may pay (len(registryIDs) × timeout) in the worst case.
	timeout time.Duration
}

// NewRemoteTreeInboxRelayResolver wires a remote-tree resolver to *peer.Peer
// targeting one or more registry peers (consulted in the given order).
// Default per-call timeout: 3 seconds.
func NewRemoteTreeInboxRelayResolver(p *peer.Peer, registryPeerIDs ...string) *RemoteTreeInboxRelayResolver {
	return &RemoteTreeInboxRelayResolver{
		peer:        p,
		registryIDs: append([]string(nil), registryPeerIDs...),
		timeout:     3 * time.Second,
	}
}

// SetTimeout overrides the per-call remote tree:get timeout.
func (r *RemoteTreeInboxRelayResolver) SetTimeout(d time.Duration) {
	if d > 0 {
		r.timeout = d
	}
}

var _ relay.InboxRelayResolver = (*RemoteTreeInboxRelayResolver)(nil)

// Resolve walks the configured registry chain in order; returns the first
// decl that passes V7 §5.2 verification, or (_, false) if none match.
func (r *RemoteTreeInboxRelayResolver) Resolve(destinationPeerID string) (types.InboxRelayData, bool) {
	return r.ResolveContext(context.Background(), destinationPeerID)
}

var _ relay.ContextInboxRelayResolver = (*RemoteTreeInboxRelayResolver)(nil)

// ResolveContext is Resolve for a caller with a ctx. Only go's dial-only option
// (core/handler's package doc) is taken from it: a lookup made for a dial-only
// forward reads a registry only over a session already open. Each lookup keeps
// its own timeout, as Resolve's does.
func (r *RemoteTreeInboxRelayResolver) ResolveContext(ctx context.Context, destinationPeerID string) (types.InboxRelayData, bool) {
	if destinationPeerID == "" || len(r.registryIDs) == 0 {
		return types.InboxRelayData{}, false
	}
	base := context.Background()
	if handler.OpenConnectionOnlyFrom(ctx) {
		base = handler.ContextOpenConnectionOnly(base)
	}
	for _, regID := range r.registryIDs {
		if decl, ok := r.resolveFrom(base, regID, destinationPeerID); ok {
			return decl, true
		}
	}
	return types.InboxRelayData{}, false
}

func (r *RemoteTreeInboxRelayResolver) resolveFrom(base context.Context, registryPeerID, destinationPeerID string) (types.InboxRelayData, bool) {
	ctx, cancel := context.WithTimeout(base, r.timeout)
	defer cancel()

	// 1) Fetch the decl entity from the registry's tree at the canonical
	//    path. Peer-relative form — the registry namespaces it under its
	//    own peer-id.
	declPath := types.InboxRelayStoragePath(destinationPeerID)
	declEnt, err := r.fetchTree(ctx, registryPeerID, declPath)
	if err != nil {
		return types.InboxRelayData{}, false
	}
	if declEnt.Type != types.TypePeerInboxRelay {
		return types.InboxRelayData{}, false
	}
	decl, err := types.InboxRelayDataFromEntity(declEnt)
	if err != nil {
		return types.InboxRelayData{}, false
	}

	// 2) Fetch the decl's signature from the registry's tree at its
	//    SIGNER's invariant pointer, /{destination}/system/signature/{hex}
	//    (core §3.5; S-10). The registry holds it there: its own slot,
	//    system/signature/{hex} relative, binds only the registry's own
	//    signature, so a decl the destination signed could never resolve.
	sigPath := "/" + destinationPeerID + "/system/signature/" + hex.EncodeToString(declEnt.ContentHash.Bytes())
	sigEnt, err := r.fetchTree(ctx, registryPeerID, sigPath)
	if err != nil {
		return types.InboxRelayData{}, false
	}
	// The signature counts when its bytes verify over the declaration under
	// the destination's key (§3.5's read recipe; no field is compared at a
	// pointer, C DRAFT 3 item 2; strict, item 7). The key comes from the
	// destination's peer_id when it is identity-form, else from the identity
	// the signature's signer field locates, which must derive that peer_id.
	if !capability.IsSignatureByPeer(sigEnt, nil, destinationPeerID, declEnt.ContentHash) {
		return types.InboxRelayData{}, false
	}

	return decl, true
}

func (r *RemoteTreeInboxRelayResolver) fetchTree(ctx context.Context, registryPeerID, path string) (entity.Entity, error) {
	params, resource, err := tree.CreateGetRequest(path, "entity")
	if err != nil {
		return entity.Entity{}, err
	}
	// The lookup is RELAY's own code: it goes out through the outbound gate
	// under RELAY's grant, presenting the grant the registry delivered on
	// connect (core -C Am. 8 §14; arch -11-o G-11o-1). Until 2026-12-11 it
	// went out under the session's authority, with no gate.
	grant, chain, err := r.peer.HeldGrant(ctx, crypto.PeerID(registryPeerID))
	if err != nil {
		return entity.Entity{}, err
	}
	uri := "entity://" + registryPeerID + "/system/tree"
	resp, err := r.peer.Dispatcher().OwnCodeRemoteExecute(ctx, relay.HandlerPattern, uri, "get", params, resource, grant, chain)
	if err != nil {
		return entity.Entity{}, err
	}
	if resp.Status != 200 {
		return entity.Entity{}, fmt.Errorf("tree get %s on %s: status %d", path, registryPeerID, resp.Status)
	}
	return resp.Result, nil
}

// ChainedInboxRelayResolver tries each composed resolver in order and
// returns the first verified decl. Empty chain = "no declaration known"
// (equivalent to NopInboxRelayResolver).
//
// Use the Chain() helper to construct.
type ChainedInboxRelayResolver struct {
	resolvers []relay.InboxRelayResolver
}

// Chain returns a resolver that walks its children in order. Skipped if
// no children. Per spec §3.5 the recommended order is
// (REGISTRY-served, local-tree-fallback).
func Chain(resolvers ...relay.InboxRelayResolver) *ChainedInboxRelayResolver {
	return &ChainedInboxRelayResolver{
		resolvers: append([]relay.InboxRelayResolver(nil), resolvers...),
	}
}

var _ relay.InboxRelayResolver = (*ChainedInboxRelayResolver)(nil)

func (c *ChainedInboxRelayResolver) Resolve(destinationPeerID string) (types.InboxRelayData, bool) {
	return c.ResolveContext(context.Background(), destinationPeerID)
}

var _ relay.ContextInboxRelayResolver = (*ChainedInboxRelayResolver)(nil)

// ResolveContext walks the chain, passing ctx to each child that takes one.
func (c *ChainedInboxRelayResolver) ResolveContext(ctx context.Context, destinationPeerID string) (types.InboxRelayData, bool) {
	for _, r := range c.resolvers {
		if r == nil {
			continue
		}
		if decl, ok := relay.ResolveInboxRelay(ctx, r, destinationPeerID); ok {
			return decl, true
		}
	}
	return types.InboxRelayData{}, false
}
