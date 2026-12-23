package protocol

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DispatchLocalEnvelopePresenting is DispatchLocalEnvelope for a delivery a
// handler makes under a credential it was given: a subscription's
// deliver_token (EXTENSION-SUBSCRIPTION §1.2). A local target is dispatched
// presenting that credential, and this peer's dispatch chain checks it as it
// checks any arrival (dispatchLocalPresenting). A remote one goes through the
// §6.8 / §5.2 outbound gate (authorizeOutboundSubdispatch), with handlerGrant as the ceiling on what the
// delivery may do and presented as the target-rooted credential that lets it
// reach the target. It is then sent under presented, with presented's chain in
// included, so the receiver authorizes it by the token its own inbox's owner
// signed, not by whatever this peer's connection carries.
//
// It refuses, and sends nothing, when presented is absent, does not name this
// peer as grantee, or does not pass the gate. There is no fallback to the
// connection's capability: that fallback is the defect this replaces.
//
// DispatchLocalEnvelope's own remote branch is unchanged: NETWORK sends on it
// under a handler grant, and it must not start honouring an envelope's
// capability.
func (d *Dispatcher) DispatchLocalEnvelopePresenting(ctx context.Context, env entity.Envelope, presented, handlerGrant entity.Entity) (entity.Envelope, error) {
	if env.Root.Type != types.TypeExecute {
		return entity.Envelope{}, fmt.Errorf("presenting dispatch: root is %s, not %s", env.Root.Type, types.TypeExecute)
	}
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("presenting dispatch: %w", err)
	}
	if !isRemoteURI(execData.URI, d.LocalPeerID) {
		return d.dispatchLocalPresenting(ctx, env, execData, presented, handlerGrant)
	}
	if d.RemoteExecute == nil {
		return entity.Envelope{}, fmt.Errorf("remote execute not available for URI %s", execData.URI)
	}
	if presented.Type == "" {
		return entity.Envelope{}, fmt.Errorf("refusing remote delivery to %s: no deliver_token to present (no fallback to the connection's capability)", execData.URI)
	}
	if !tokenGranteeIs(presented, d.LocalIdentityHash) {
		return entity.Envelope{}, fmt.Errorf("refusing remote delivery to %s: the deliver_token does not name this peer as grantee", execData.URI)
	}
	chain, err := capability.CollectChainBundle(presented, d.Store, d.LocationIndex)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("refusing remote delivery to %s: bundle the deliver_token's chain: %w", execData.URI, err)
	}
	links := make([]entity.Entity, 0, len(chain))
	for _, e := range chain {
		links = append(links, e)
	}
	if refused := d.openOnlyRefusal(ctx, execData.URI); refused != nil {
		return d.makeResponse(execData.RequestID, refused)
	}
	if code, msg, ok := d.authorizeOutboundSubdispatch(execData.URI, execData.Operation, execData.Resource, presented, links, handlerGrant); !ok {
		return entity.Envelope{}, fmt.Errorf("refusing remote delivery to %s: %s: %s", execData.URI, code, msg)
	}

	var params entity.Entity
	if len(execData.Params) > 0 {
		var p entity.Entity
		if err := ecf.Decode(execData.Params, &p); err == nil {
			params = p
		}
	}
	extras := make(map[hash.Hash]entity.Entity, len(chain)+len(env.Included))
	for h, e := range env.Included {
		extras[h] = e
	}
	for h, e := range chain {
		extras[h] = e
	}
	tok := presented
	resp, err := d.RemoteExecute(ctx, execData.URI, execData.Operation, params, execData.Resource, &AsyncDelivery{
		CapabilityOverride: &tok,
		Extras:             extras,
		Bounds:             execData.Bounds,
	})
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("remote dispatch: %w", err)
	}
	return d.makeResponse(execData.RequestID, resp)
}

// dispatchLocalPresenting is a delivery into a local target under presented
// (deliver-token proposal DRAFT 2 §2.4; SUBSCRIPTION §4.2 v3.23, INBOX §4.3
// v5.16). The envelope must be authored under presented; presented's chain is
// carried with it; and the local dispatch chain judges it as it judges any
// arriving request: chain to a root this peer issued, scope against the
// resolved handler, path and operation, validity, revocation and the issuance
// record. handlerGrant confines what the deliverer may SEND (§6.8); it never
// authorizes the arrival.
//
// Until DRAFT 2 a local delivery dispatched under the subscription handler's
// own grant (handlers *, op receive, resources /*/*) and the deliver token was
// never presented, so a remote subscriber could write into any local inbox,
// and advance the continuation bound there, under a token it minted itself.
func (d *Dispatcher) dispatchLocalPresenting(ctx context.Context, env entity.Envelope, execData types.ExecuteData, presented, handlerGrant entity.Entity) (entity.Envelope, error) {
	if presented.Type == "" {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: no deliver_token to present (a deliverer's own grant never authorizes an arrival)", execData.URI)
	}
	if execData.Capability != presented.ContentHash {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: the envelope is not authored under the deliver_token it presents", execData.URI)
	}
	if handlerGrant.Type == "" {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: the delivering handler holds no grant to confine what it sends (§6.8)", execData.URI)
	}
	hg, err := types.CapabilityTokenDataFromEntity(handlerGrant)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: decode handler grant: %w", execData.URI, err)
	}
	hgGranter, err := capability.ResolveGranterPeerID(hg.Granter, d.Store, d.LocalPeerID)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: handler-grant granter unresolvable: %w", execData.URI, err)
	}
	if hp := entity.ExtractHandlerPath(execData.URI); !capability.CheckPermissionRelaxPeersForHandler(execData, hg, hp, d.LocalPeerID, hgGranter, false, d.constraintKeysOf(hp)) {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: the delivering handler's grant does not cover %s there (§6.8)", execData.URI, execData.Operation)
	}
	chain, err := capability.CollectChainBundle(presented, d.Store, d.LocationIndex)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("refusing local delivery to %s: bundle the deliver_token's chain: %w", execData.URI, err)
	}
	for _, e := range chain {
		env.Include(e)
	}
	return d.DispatchEnvelope(ctx, env, nil)
}
