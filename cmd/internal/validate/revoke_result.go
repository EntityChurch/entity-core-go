package validate

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// decodeRevokeResult reads what `revoke` answers (core post-0.8.3.25 rev 7
// G-3): a system/capability/revoke-result {path?, record?, cached}, with the
// bound record carried in the response's included. It returns the result and
// the record entity (zero when the result names none). A peer that answers
// the record itself, or nothing, as revoke did before rev 7, is an error here:
// the row cannot learn from the response what the revoke did.
func decodeRevokeResult(resp entity.Envelope) (types.CapabilityRevokeResultData, entity.Entity, error) {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return types.CapabilityRevokeResultData{}, entity.Entity{}, fmt.Errorf("decode response: %w", err)
	}
	var ent entity.Entity
	if err := ecf.Decode(rd.Result, &ent); err != nil {
		return types.CapabilityRevokeResultData{}, entity.Entity{}, fmt.Errorf("decode result entity: %w", err)
	}
	inner, wrapped, err := unwrapResultEnvelope(ent)
	if err != nil {
		return types.CapabilityRevokeResultData{}, entity.Entity{}, err
	}
	if inner.Type != types.TypeCapRevokeResult {
		return types.CapabilityRevokeResultData{}, entity.Entity{}, fmt.Errorf("revoke answered a %q, not a %s (core rev 7 G-3)", inner.Type, types.TypeCapRevokeResult)
	}
	var res types.CapabilityRevokeResultData
	if err := ecf.Decode(inner.Data, &res); err != nil {
		return types.CapabilityRevokeResultData{}, entity.Entity{}, fmt.Errorf("decode revoke-result: %w", err)
	}
	if res.Record.IsZero() {
		return res, entity.Entity{}, fmt.Errorf("revoke-result names no record; a 200 always means a record is bound (core rev 10 S-7)")
	}
	for _, inc := range []map[hash.Hash]entity.Entity{wrapped, resp.Included} {
		if rec, ok := inc[res.Record]; ok && rec.ContentHash == res.Record {
			return res, rec, nil
		}
	}
	return res, entity.Entity{}, fmt.Errorf("revoke-result names record %s, and the response's included does not carry it", res.Record)
}
