package handler

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// IssueTreeOperation is the mutation-context operation an issuance record is
// bound under.
const IssueTreeOperation = "issue"

// RecordIssuance writes root's issuance record (core -K K3, §5.1), a charged
// write in this request's chain. The PEER writes it, as part of the mint, not
// under the minting handler's grant or the caller's capability (-K DRAFT 3
// §3.2, keystone F285): its mutation context names no capability. A handler
// that signs a presentable root calls it before the root leaves in its
// response; a non-nil error fails the mint (500 storage_error / 507
// storage_full) and nothing is delivered.
func (hctx *HandlerContext) RecordIssuance(root entity.Entity) error {
	return capability.RecordIssuance(hctx.Store, func(path string, h hash.Hash) error {
		ctx := hctx.mutationContext(path, IssueTreeOperation)
		ctx.CapabilityHash, ctx.CallerCapabilityHash = hash.Hash{}, hash.Hash{}
		cw, ok := hctx.LocationIndex.(store.ContextualWriter)
		if !ok {
			return hctx.LocationIndex.Set(path, h)
		}
		_, err := cw.SetWithContext(path, h, ctx)
		return err
	}, root)
}
