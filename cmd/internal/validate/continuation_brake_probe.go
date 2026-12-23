package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// SendExecuteWithBounds is SendExecute with the EXECUTE's bounds member set.
func (c *PeerClient) SendExecuteWithBounds(ctx context.Context, uri, operation string, params entity.Entity, resource *types.ResourceTarget, bounds *types.BoundsData) (types.ExecuteResponseData, error) {
	requestID := c.NextRequestID()
	env, err := protocol.CreateAuthenticatedExecute(c.keypair, c.identityEntity, c.capEntity, requestID, uri, operation, params, resource,
		&protocol.AsyncDelivery{Bounds: bounds})
	if err != nil {
		return types.ExecuteResponseData{}, fmt.Errorf("create execute: %w", err)
	}
	for h, ent := range c.authenticateIncluded {
		env.Include(entity.Entity{Type: ent.Type, Data: ent.Data, ContentHash: h})
	}
	raw, err := c.sendAndReadResponse(ctx, requestID, env)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	var resp entity.Envelope
	if err := ecf.Decode(raw, &resp); err != nil {
		return types.ExecuteResponseData{}, fmt.Errorf("decode response: %w", err)
	}
	return types.ExecuteResponseDataFromEntity(resp.Root)
}

// brakeAnswer is how a peer answers an inbound request whose
// bounds.chain_depth is past any ceiling (EXTENSION-CONTINUATION §3.9; -D Am.
// 5 §10.2): braked reports 429 bounds_exceeded; suspendedAt is the answer's
// suspended_at member, empty when it carries none.
type brakeAnswer struct {
	braked      bool
	status      uint
	code        string
	suspendedAt string
}

// probeInboundBrake sends a tree:get whose bounds.chain_depth is 2^32: past
// any ceiling a peer declares (§8.4 SHOULD default to 64). The receiver
// initializes from the incoming value (core §3.11), so the request crosses
// the brake.
func probeInboundBrake(ctx context.Context, client *PeerClient, path string) (brakeAnswer, error) {
	depth := uint64(1) << 32
	params, err := types.GetRequestData{Mode: "entity"}.ToEntity()
	if err != nil {
		return brakeAnswer{}, err
	}
	rd, err := client.SendExecuteWithBounds(ctx, fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID()), "get", params,
		&types.ResourceTarget{Targets: []string{path}}, &types.BoundsData{ChainDepth: &depth})
	if err != nil {
		return brakeAnswer{}, err
	}
	a := brakeAnswer{status: rd.Status, code: errorCodeOf(rd)}
	a.braked = rd.Status == 429 && a.code == "bounds_exceeded"
	if a.braked && len(rd.Result) > 0 {
		var res entity.Entity
		if ecf.Decode(rd.Result, &res) == nil {
			var m map[string]cbor.RawMessage
			if ecf.Decode(res.Data, &m) == nil {
				if raw, ok := m["suspended_at"]; ok {
					var p string
					if ecf.Decode(raw, &p) == nil {
						a.suspendedAt = p
					}
				}
			}
		}
	}
	return a, nil
}
