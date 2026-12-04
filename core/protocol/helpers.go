package protocol

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

func decodeEntity(data []byte, v interface{}) error {
	return ecf.Decode(data, v)
}

func decodeRawEntity(data []byte, e *entity.Entity) error {
	return ecf.Decode(data, e)
}

func encodeToRaw(e entity.Entity) ([]byte, error) {
	return ecf.Encode(e)
}

// CreateAuthenticatedExecute creates a fully authenticated EXECUTE envelope.
// The envelope includes the identity, capability, and signature entities needed
// for the remote peer to verify the capability chain.
// AsyncDelivery holds optional extras for the EXECUTE entity.
//
// Despite the name, this struct also carries `Extras` — additional
// entities that must land in the receiving handler's hctx.Included
// regardless of async delivery. The cross-peer subscribe path is the
// motivating case: the subscription handler reads its deliver_token
// from hctx.Included (per EXTENSION-SUBSCRIPTION.md), so any token
// referenced via subReq.DeliverToken must accompany the EXECUTE on
// the wire even though it has nothing to do with async delivery of
// this request's response. Without Extras, cross-peer subscribe
// using a params-referenced deliver_token returns
// `400 missing_deliver_token`.
//
// See the workbench review of cross-peer feedback included-extras for
// context.
type AsyncDelivery struct {
	DeliverTo    *types.DeliverySpec
	DeliverToken entity.Entity     // capability token entity (included in envelope)
	Bounds       *types.BoundsData // optional bounds (cascade_depth, chain_id, etc.)
	// Extras is a map of additional entities to include in the EXECUTE
	// envelope's Included field. Used when the receiving handler reads
	// from hctx.Included entities that are referenced via params hashes
	// (e.g. subscription.deliver_token, continuation.dispatch_capability)
	// rather than carried as auth-chain entities. Nil and empty maps
	// are equivalent.
	Extras map[hash.Hash]entity.Entity
	// CapabilityOverride, when non-nil, replaces the connection's session
	// capability as the dispatched EXECUTE's `capability`. Used for
	// cross-peer continuation dispatch so the EXECUTE is authorized by the
	// scoped dispatch_capability (B-rooted, installer in-chain) rather than
	// silently riding the broader connection authority — V7 §6.8 "no
	// silent escalation" / EXTENSION-CONTINUATION §4.2 case 3. The cap's
	// full chain MUST also be in Extras. Nil = connection default.
	CapabilityOverride *entity.Entity
	// ExpiresAt, when non-nil, is the author's signed deadline
	// (carried-request DRAFT 2 §3): required on a request the receiving
	// channel cannot protect — a carried one, or any over a binding that is
	// not secure. RequestDeadline gives the default.
	ExpiresAt *uint64
}

// DefaultRequestLifetimeMs is how long after authoring a request go signs as
// its deadline when it must carry one (carried-request DRAFT 2 §3). It bounds
// how long a party holding the request can present it again at its audience.
// This implementation's choice; the receiver adds its skew S.
const DefaultRequestLifetimeMs uint64 = 60_000

// RequestDeadline is expires_at for a request authored at now (ms).
func RequestDeadline(now uint64) *uint64 {
	e := now + DefaultRequestLifetimeMs
	return &e
}

// WithExpiry returns async with its first element's ExpiresAt set to exp,
// copying rather than mutating the caller's AsyncDelivery. A nil exp returns
// async unchanged.
func WithExpiry(async []*AsyncDelivery, exp *uint64) []*AsyncDelivery {
	if exp == nil {
		return async
	}
	var ad AsyncDelivery
	if len(async) > 0 && async[0] != nil {
		ad = *async[0]
	}
	if ad.ExpiresAt == nil {
		ad.ExpiresAt = exp
	}
	out := append([]*AsyncDelivery{&ad}, async[min(1, len(async)):]...)
	return out
}

func CreateAuthenticatedExecute(
	kp crypto.Keypair,
	identityEntity entity.Entity,
	capEntity entity.Entity,
	requestID, uri, operation string,
	params entity.Entity,
	resource *types.ResourceTarget,
	async ...*AsyncDelivery,
) (entity.Envelope, error) {
	return CreateAuthenticatedExecuteFormat(entity.DefaultHashAlgorithm(), kp, identityEntity, capEntity, requestID, uri, operation, params, resource, async...)
}

// CreateAuthenticatedExecuteFormat is CreateAuthenticatedExecute with the
// EXECUTE and its signature authored under format — on a connection, its
// active content_hash_format (§4.5a item 1), which a home that negotiated down
// does not share. params and the carried entities keep their own format.
func CreateAuthenticatedExecuteFormat(
	format byte,
	kp crypto.Keypair,
	identityEntity entity.Entity,
	capEntity entity.Entity,
	requestID, uri, operation string,
	params entity.Entity,
	resource *types.ResourceTarget,
	async ...*AsyncDelivery,
) (entity.Envelope, error) {
	paramsRaw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}

	execData := types.ExecuteData{
		RequestID:  requestID,
		URI:        uri,
		Operation:  operation,
		Resource:   resource,
		Params:     cbor.RawMessage(paramsRaw),
		Author:     identityEntity.ContentHash,
		Capability: capEntity.ContentHash,
		// Core post-0.8.3.25 S-5: the request names its receiver. A peer that
		// does not enforce S-5 ignores it (unknown fields are MUST-ignore).
		Audience: requestAudience(uri),
	}

	// Include optional fields from AsyncDelivery.
	if len(async) > 0 && async[0] != nil {
		execData.DeliverTo = async[0].DeliverTo
		execData.DeliverToken = async[0].DeliverToken.ContentHash
		execData.Bounds = async[0].Bounds
		execData.ExpiresAt = async[0].ExpiresAt
	}
	execEntity, err := execData.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}

	sig := kp.Sign(execEntity.ContentHash.Bytes())
	sigData := types.SignatureData{
		Target: execEntity.ContentHash,
		Signer: identityEntity.ContentHash,

		Signature: sig,
	}
	sigEntity, err := sigData.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}

	included := map[hash.Hash]entity.Entity{
		identityEntity.ContentHash: identityEntity,
		capEntity.ContentHash:      capEntity,
		sigEntity.ContentHash:      sigEntity,
	}

	// Include deliver_token entity in envelope if async delivery.
	if len(async) > 0 && async[0] != nil && !async[0].DeliverToken.ContentHash.IsZero() {
		included[async[0].DeliverToken.ContentHash] = async[0].DeliverToken
	}

	// Include any caller-supplied extras (e.g. cross-peer subscribe's
	// deliver_token + signature). Auth-chain entries above (identity /
	// cap / sig / deliver_token) win on hash collision.
	if len(async) > 0 && async[0] != nil {
		for h, ent := range async[0].Extras {
			if _, exists := included[h]; exists {
				continue
			}
			included[h] = ent
		}
	}

	return entity.NewEnvelope(execEntity, included), nil
}

// requestAudience is the peer an EXECUTE to uri is for (S-5's audience): the
// uri's peer segment, or "" for a bare handler path.
func requestAudience(uri string) string {
	if pid, ok := capability.ExtractPeerStrict(uri); ok {
		return string(pid)
	}
	return ""
}
