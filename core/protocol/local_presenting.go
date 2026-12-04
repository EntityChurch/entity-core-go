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
// deliver_token (EXTENSION-SUBSCRIPTION §1.2). A local target dispatches as
// before. A remote one goes through the §6.8 / §5.2 outbound gate
// (authorizeOutboundSubdispatch), with handlerGrant as the ceiling on what the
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
		return d.DispatchEnvelope(ctx, env, nil)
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
