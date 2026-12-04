package types

import (
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// Delivery, inbox, and subscription type constants.
const (
	TypeDeliverySpec  = "system/delivery-spec"
	TypeInboxDelivery = "system/inbox/delivery"
	// TypeInboxCarried is a signed request delivered as content by a party
	// other than its author (EXTENSION-INBOX v5.10 §2.4).
	TypeInboxCarried = "system/inbox/carried"
	// InboxAdmittedPrefix is where carried admission records live
	// (EXTENSION-INBOX §3.2a step 4): system/inbox/admitted/{hex(hash)}.
	InboxAdmittedPrefix = "system/inbox/admitted"
	// TypeSubscriptionNotification was `system/protocol/inbox/notification`.
	// RATIFIED 2026-08-10 (EXTENSION-SUBSCRIPTION §2.2): the mis-homing
	// `protocol/` prefix is stripped and the type is re-homed INBOX →
	// SUBSCRIPTION (owner-not-problem-domain — a subscription event belongs
	// to the spec that defines subscriptions). Its sibling
	// `system/inbox/delivery` correctly stays INBOX-owned, which is why only
	// this one moved namespace.
	//
	// Cut in ONE ROUND with `system/inbox/delivery` [MUST] — there is no
	// dual-kind acceptance window for either, and a peer holding undelivered
	// mail at cut time MUST drain it first: a notification written under the
	// old string is not matched by an upgraded handler and stalls its
	// continuation SILENTLY (the §3.2 silent-drop class, no loud error).
	TypeSubscriptionNotification = "system/subscription/notification"
	TypeSubscription             = "system/subscription"
	TypeSubscriptionRequest      = "system/subscription/request"
	TypeSubscriptionLimits       = "system/subscription/limits"
	TypeSubscriptionCancel       = "system/subscription/cancel"
	TypeSubscriptionRedirect     = "system/subscription/redirect"
)

// DeliverySpec is the data for system/delivery-spec. Operation is optional
// and defaults to DefaultDeliveryOperation (core §3.11, NATIVE §10.7): a
// reader asks EffectiveOperation, never Operation, and an absent operation is
// written absent, never as "".
type DeliverySpec struct {
	URI       string `cbor:"uri"`
	Operation string `cbor:"operation,omitempty"`
}

// DefaultDeliveryOperation is the operation a delivery spec that names none
// invokes (NATIVE §10.7).
const DefaultDeliveryOperation = "receive"

// EffectiveOperation is the operation d invokes: its own, or the default.
func (d DeliverySpec) EffectiveOperation() string {
	if d.Operation == "" {
		return DefaultDeliveryOperation
	}
	return d.Operation
}

// InboxDeliveryData is the data payload for system/inbox/delivery.
type InboxDeliveryData struct {
	OriginalRequestID string          `cbor:"original_request_id"`
	Status            uint            `cbor:"status"`
	Result            cbor.RawMessage `cbor:"result"`
}

// ToEntity creates a system/inbox/delivery entity.
func (d InboxDeliveryData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeInboxDelivery, cbor.RawMessage(raw))
}

// InboxDeliveryDataFromEntity decodes an inbox delivery entity's data.
func InboxDeliveryDataFromEntity(e entity.Entity) (InboxDeliveryData, error) {
	var d InboxDeliveryData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return InboxDeliveryData{}, err
	}
	return d, nil
}

// SubscriptionNotificationData is the data payload for system/subscription/notification.
type SubscriptionNotificationData struct {
	SubscriptionID string `cbor:"subscription_id"`
	Event          string `cbor:"event"`
	// URI, Hash and PreviousHash are carried only to a subscriber whose
	// capability covers `get` over the pattern (A-67 DRAFT 3 Amendment 2
	// §14.1, G-20d-3; SUBSCRIPTION §2.3/§4.2), so all three are optional. A
	// notification to an `event` subscriber carries none of them: no
	// operation reveals a path without its hash.
	URI          string    `cbor:"uri,omitempty"`
	Hash         hash.Hash `cbor:"hash,omitzero"`
	PreviousHash hash.Hash `cbor:"previous_hash,omitzero"`
}

// ToEntity creates a system/subscription/notification entity.
func (d SubscriptionNotificationData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeSubscriptionNotification, cbor.RawMessage(raw))
}

// SubscriptionNotificationDataFromEntity decodes an inbox notification entity's data.
func SubscriptionNotificationDataFromEntity(e entity.Entity) (SubscriptionNotificationData, error) {
	var d SubscriptionNotificationData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SubscriptionNotificationData{}, err
	}
	return d, nil
}

// SubscriptionData is the data payload for system/subscription.
type SubscriptionData struct {
	SubscriptionID     string                  `cbor:"subscription_id"`
	Pattern            string                  `cbor:"pattern"` // qualified path pattern, e.g. "{peerID}/data/*"
	Events             []string                `cbor:"events"`
	DeliverURI         string                  `cbor:"deliver_uri"`
	DeliverOperation   string                  `cbor:"deliver_operation"`
	SubscriberIdentity hash.Hash               `cbor:"subscriber_identity"`
	DeliverToken       hash.Hash               `cbor:"deliver_token"`
	CreatedAt          uint64                  `cbor:"created_at"`
	Limits             *SubscriptionLimitsData `cbor:"limits,omitempty"`
	// IncludePayload bundles the changed entity into the delivery envelope's
	// `included` map (EXTENSION-SUBSCRIPTION v3.12/v3.14, §2.1). Persisted
	// from the subscribe request; engine reads it at delivery (§4.2). Default
	// false — existing subscribers see the lean hashes-only shape.
	IncludePayload bool `cbor:"include_payload,omitempty"`
	// Disclosure is the verdict subscribe reached over the pattern (A-67
	// DRAFT 3 Amendment 1 §13.1): what each notification may carry. One of
	// SubscriptionDisclosure{Hashes,Event}; any other value, or none, is
	// never armed — `paths` included, the level G-20d-3 removed.
	Disclosure string `cbor:"disclosure,omitempty"`
	// SubscriberCapability is the content hash of the capability the
	// subscriber carried into subscribe, whose entity subscribe stores (A-67
	// DRAFT 3 Amendment 1 §13.1). The verdict was reached under it, and the
	// engine checks it is still live at every delivery. A record without it
	// is never armed. The member name is go's; the ruling names the content,
	// not the field.
	SubscriberCapability hash.Hash `cbor:"subscriber_capability,omitzero"`
}

// The disclosure levels a subscription's notifications are built at, decided
// at subscribe over the pattern as include_payload's read is (A-67 DRAFT 3
// Amendment 1 §13.1). Partial coverage of the pattern takes the narrower one.
// There are two (Amendment 2 §14.1, G-20d-3): the middle `paths` level named a
// `list` operation the tree handler does not have — a listing is a `get` whose
// entries carry their hash (core §3.9) — so no capability could reach it.
const (
	// SubscriptionDisclosureHashes: the subscriber may `get` the pattern; a
	// notification carries uri, hash and previous_hash.
	SubscriptionDisclosureHashes = "hashes"
	// SubscriptionDisclosureEvent: it may not; a notification carries
	// subscription_id and event only.
	SubscriptionDisclosureEvent = "event"
)

// ValidSubscriptionDisclosure reports whether d is one of the two levels.
func ValidSubscriptionDisclosure(d string) bool {
	switch d {
	case SubscriptionDisclosureHashes, SubscriptionDisclosureEvent:
		return true
	}
	return false
}

// ToEntity creates a system/subscription entity.
func (d SubscriptionData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeSubscription, cbor.RawMessage(raw))
}

// SubscriptionDataFromEntity decodes a subscription entity's data.
func SubscriptionDataFromEntity(e entity.Entity) (SubscriptionData, error) {
	var d SubscriptionData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SubscriptionData{}, err
	}
	return d, nil
}

// SubscriptionRequestData is the data payload for system/subscription/request.
type SubscriptionRequestData struct {
	Events       []string                `cbor:"events,omitempty"`
	DeliverTo    DeliverySpec            `cbor:"deliver_to"`
	DeliverToken hash.Hash               `cbor:"deliver_token"`
	Limits       *SubscriptionLimitsData `cbor:"limits,omitempty"`
	// IncludePayload opts in to entity bundling in the delivery envelope's
	// `included` map (EXTENSION-SUBSCRIPTION v3.12/v3.13/v3.14, §2.3). When
	// true, the subscribe handler MUST verify the caller has tree:get on the
	// resource (else 403 payload_unauthorized — v3.13 security pin) and
	// persists the flag onto the subscription. Default false.
	IncludePayload bool `cbor:"include_payload,omitempty"`
}

// ToEntity creates a system/subscription/request entity.
func (d SubscriptionRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeSubscriptionRequest, cbor.RawMessage(raw))
}

// SubscriptionRequestDataFromEntity decodes a subscription request entity's data.
func SubscriptionRequestDataFromEntity(e entity.Entity) (SubscriptionRequestData, error) {
	var d SubscriptionRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SubscriptionRequestData{}, err
	}
	return d, nil
}

// SubscriptionLimitsData is the data payload for system/subscription/limits.
type SubscriptionLimitsData struct {
	MaxEvents          *uint64 `cbor:"max_events,omitempty"`
	MaxDurationMs      *uint64 `cbor:"max_duration_ms,omitempty"`
	RateLimit          *uint64 `cbor:"rate_limit,omitempty"`
	NotificationBudget *uint64 `cbor:"notification_budget,omitempty"`
}

// SubscriptionCancelData is the data payload for system/subscription/cancel.
type SubscriptionCancelData struct {
	SubscriptionID string `cbor:"subscription_id"`
}

// ToEntity creates a system/subscription/cancel entity.
func (d SubscriptionCancelData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeSubscriptionCancel, cbor.RawMessage(raw))
}

// SubscriptionCancelDataFromEntity decodes a subscription cancel entity's data.
func SubscriptionCancelDataFromEntity(e entity.Entity) (SubscriptionCancelData, error) {
	var d SubscriptionCancelData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SubscriptionCancelData{}, err
	}
	return d, nil
}

// SubscriptionRedirectData is the data payload for system/subscription/redirect.
// Returned with status 303 when a peer is at subscription capacity for a prefix.
type SubscriptionRedirectData struct {
	Reason       string      `cbor:"reason"`                 // "at_capacity"
	Prefix       string      `cbor:"prefix"`                 // The prefix at capacity
	Alternatives []hash.Hash `cbor:"alternatives,omitempty"` // Identity hashes of current subscribers
	Capacity     *uint64     `cbor:"capacity,omitempty"`     // Configured limit
}

// ToEntity creates a system/subscription/redirect entity.
func (d SubscriptionRedirectData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeSubscriptionRedirect, cbor.RawMessage(raw))
}

// SubscriptionRedirectDataFromEntity decodes a subscription redirect entity's data.
func SubscriptionRedirectDataFromEntity(e entity.Entity) (SubscriptionRedirectData, error) {
	var d SubscriptionRedirectData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SubscriptionRedirectData{}, err
	}
	return d, nil
}

// InboxCarriedData is system/inbox/carried (EXTENSION-INBOX v5.10 §2.4):
// signed by the carried EXECUTE's author, who alone decides how long it may
// be executed. Audience repeats the EXECUTE's own audience.
type InboxCarriedData struct {
	Audience  string    `cbor:"audience"`
	ExpiresAt uint64    `cbor:"expires_at"`
	Request   hash.Hash `cbor:"request"`
}

func (d InboxCarriedData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeInboxCarried, cbor.RawMessage(raw))
}

func InboxCarriedDataFromEntity(e entity.Entity) (InboxCarriedData, error) {
	var d InboxCarriedData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return InboxCarriedData{}, err
	}
	return d, nil
}
