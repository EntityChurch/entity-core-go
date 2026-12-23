package types

import (
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// Protocol type constants.
const (
	TypeHello           = "system/protocol/connect/hello"
	TypeAuthenticate    = "system/protocol/connect/authenticate"
	TypeResourceTarget  = "system/protocol/resource-target"
	TypeExecute         = "system/protocol/execute"
	TypeExecuteResponse = "system/protocol/execute/response"
	TypeError           = "system/protocol/error"
)

// HelloData is the data payload for system/protocol/connect/hello.
type HelloData struct {
	PeerID      string   `cbor:"peer_id"`
	Nonce       []byte   `cbor:"nonce"`
	Protocols   []string `cbor:"protocols"`
	Timestamp   uint64   `cbor:"timestamp"`
	HashFormats []string `cbor:"hash_formats,omitempty"`
	KeyTypes    []string `cbor:"key_types,omitempty"`
	Compression []string `cbor:"compression,omitempty"`
	Encryption  []string `cbor:"encryption,omitempty"`
}

// ToEntity creates a system/protocol/connect/hello entity.
//
// A hello is authored under the FLOOR, ECFv1-SHA-256, whatever the process
// default (§4.7 / §8.5, 0.8.3.14: both legs of hello; there is no active
// format yet). Every hello in go is built here or beside it, so the rule lives
// in the constructor: the validator's custom hellos called this under
// -hash-format sha384 and were refused at the floor check before reaching the
// step each probe tested — three FAILs and one vacuous PASS on that gate.
func (d HelloData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, TypeHello, cbor.RawMessage(raw))
}

// HelloDataFromEntity decodes a hello entity's data.
func HelloDataFromEntity(e entity.Entity) (HelloData, error) {
	var d HelloData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return HelloData{}, err
	}
	return d, nil
}

// AuthenticateData is the data payload for system/protocol/connect/authenticate.
type AuthenticateData struct {
	PeerID    string `cbor:"peer_id"`
	PublicKey []byte `cbor:"public_key"`
	KeyType   string `cbor:"key_type"`
	Nonce     []byte `cbor:"nonce"`
}

// ToEntity creates a system/protocol/connect/authenticate entity.
func (d AuthenticateData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeAuthenticate, cbor.RawMessage(raw))
}

// AuthenticateDataFromEntity decodes an authenticate entity's data.
func AuthenticateDataFromEntity(e entity.Entity) (AuthenticateData, error) {
	var d AuthenticateData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return AuthenticateData{}, err
	}
	return d, nil
}

// ResourceTarget specifies which resources an EXECUTE targets.
type ResourceTarget struct {
	Targets []string `cbor:"targets"`
	Exclude []string `cbor:"exclude,omitempty"`
}

// ExecuteData is the data payload for system/protocol/execute.
type ExecuteData struct {
	RequestID    string          `cbor:"request_id"`
	URI          string          `cbor:"uri"`
	Operation    string          `cbor:"operation"`
	Resource     *ResourceTarget `cbor:"resource,omitempty"`
	Params       cbor.RawMessage `cbor:"params"`
	Bounds       *BoundsData     `cbor:"bounds,omitempty"`
	Author       hash.Hash       `cbor:"author,omitzero"`
	Capability   hash.Hash       `cbor:"capability,omitzero"`
	DeliverTo    *DeliverySpec   `cbor:"deliver_to,omitempty"`
	DeliverToken hash.Hash       `cbor:"deliver_token,omitzero"`
	// Core post-0.8.3.25 S-5: a signed request names its receiver — the peer
	// it is for. Required on every EXECUTE that carries author where S-5 is
	// enforced (a session).
	Audience string `cbor:"audience,omitempty"`
	// ExpiresAt is the author's deadline, ms since the epoch, signed with the
	// request (carried-request proposal DRAFT 2 §3). Optional on a request
	// sent on its author's own session over a secure binding; required on
	// every other authored request — one whose author is not the session's
	// peer, and any on a binding that is not secure.
	ExpiresAt *uint64 `cbor:"expires_at,omitempty"`
}

// executeDecode is ExecuteData with its system/hash members decoded as
// addresses. The outer fields shadow the embedded ones of the same key.
type executeDecode struct {
	ExecuteData
	// author, capability and deliver_token are addresses (§1.2): a code this
	// peer does not run decodes, and is refused by name where it is resolved,
	// never at member types (-41-B G4, DRAFT 5). A deliver_token that is no
	// system/hash at all fails member types like any §3.2 member: it has been
	// one since 0.8.4.11, and core -C Am. 9 row 66 retires D-9's reading that
	// left it to EXTENSION-INBOX.
	Author       hash.Address `cbor:"author,omitzero"`
	Capability   hash.Address `cbor:"capability,omitzero"`
	DeliverToken hash.Address `cbor:"deliver_token,omitzero"`
}

// ExecuteDefaults, when set, fills fields of an EXECUTE before it is encoded
// — the validator's seam for stamping S-5's audience onto every
// request it builds by hand while it validates a session peer. A peer never
// sets it: its requests are stamped where they are authored.
var ExecuteDefaults func(*ExecuteData)

// ToEntity creates a system/protocol/execute entity.
func (d ExecuteData) ToEntity() (entity.Entity, error) {
	return d.ToEntityFormat(entity.DefaultHashAlgorithm())
}

// ToEntityFormat authors the EXECUTE under content_hash_format alg: the
// framing of a request on a connection is the connection's active format
// (§4.5a item 1), and a session authenticate the floor (item 1b).
func (d ExecuteData) ToEntityFormat(alg byte) (entity.Entity, error) {
	if ExecuteDefaults != nil {
		ExecuteDefaults(&d)
	}
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(alg, TypeExecute, cbor.RawMessage(raw))
}

// ExecuteDataFromEntity decodes an execute entity's data. Its error is core
// member types (§5.2): only §3.2's members can fail it.
func ExecuteDataFromEntity(e entity.Entity) (ExecuteData, error) {
	var w executeDecode
	if err := ecf.Decode(e.Data, &w); err != nil {
		return ExecuteData{}, err
	}
	d := w.ExecuteData
	d.Author, d.Capability, d.DeliverToken = hash.Hash(w.Author), hash.Hash(w.Capability), hash.Hash(w.DeliverToken)
	return d, nil
}

// ExecuteResponseData is the data payload for system/protocol/execute/response.
type ExecuteResponseData struct {
	RequestID string          `cbor:"request_id"`
	Status    uint            `cbor:"status"`
	Result    cbor.RawMessage `cbor:"result"`
	// Request is the content hash of the EXECUTE this answers
	// (carried-request DRAFT 2 §3a), signed with the response. Absent on
	// §4.11's uncorrelated refusal and on a response from a peer built to
	// the landed §3.3, which has no such field.
	Request hash.Hash `cbor:"request,omitzero"`
	// BudgetConsumed is core §3.3's optional field: a peer MAY report what
	// the request consumed. The type carries it whether or not go emits it
	// (arch -27-a §3.2); go never sets it today.
	BudgetConsumed *uint64 `cbor:"budget_consumed,omitempty"`
}

// ToEntity creates a system/protocol/execute/response entity.
func (d ExecuteResponseData) ToEntity() (entity.Entity, error) {
	return d.ToEntityFormat(entity.DefaultHashAlgorithm())
}

// ToEntityFormat authors the EXECUTE_RESPONSE under content_hash_format alg:
// on a wire, the connection's active format (§4.5a item 1).
func (d ExecuteResponseData) ToEntityFormat(alg byte) (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(alg, TypeExecuteResponse, cbor.RawMessage(raw))
}

// ExecuteResponseDataFromEntity decodes an execute response entity's data.
func ExecuteResponseDataFromEntity(e entity.Entity) (ExecuteResponseData, error) {
	var d ExecuteResponseData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return ExecuteResponseData{}, err
	}
	return d, nil
}

// ErrorData is the data payload for system/protocol/error.
//
// RejectedMarker carries the content hash of a receiver-side chain-error
// rejected marker per EXTENSION-CONTINUATION v1.20 §3.10.4 mirror-pointer
// pattern. When the receiver binds a `rejected` chain-error marker (cap-
// rejected inbound chain dispatch), it SHOULD populate this field on the
// outgoing 403 response so the sender can bind a corresponding `lost`
// marker referencing the receiver-side marker hash. Additive, backward-
// compatible — absence is conformant; cross-peer audit walking the pair
// is best-effort.
type ErrorData struct {
	Code           string    `cbor:"code"`
	Message        string    `cbor:"message,omitempty"`
	RejectedMarker hash.Hash `cbor:"rejected_marker,omitzero"`
	// MissingHash and DeclaredBy are EXTENSION-TREE §3.8 R3's cut point,
	// carried by 502 incomplete_walk: the declared node that did not
	// resolve, and the node that declared it.
	MissingHash hash.Hash `cbor:"missing_hash,omitzero"`
	DeclaredBy  hash.Hash `cbor:"declared_by,omitzero"`
	// RemoteStatus and RemoteCode are carried by REVISION pull's 502
	// remote_refused: the status and code the remote answered this peer
	// (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-
	// NAMES-ITS-PREFIX §3k.1, H-14). Never the remote's message.
	RemoteStatus *uint64 `cbor:"remote_status,omitempty"`
	RemoteCode   string  `cbor:"remote_code,omitempty"`
	// Version is carried by REVISION's 409 shallow_history: the version
	// whose parents are not held, past which the walk had no answer
	// (PROPOSAL-FOLLOWING-IS-FETCH-… R-3 §11.3, §12.1, §14.1).
	Version hash.Hash `cbor:"version,omitzero"`
}

// ToEntity creates a system/protocol/error entity.
func (d ErrorData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeError, cbor.RawMessage(raw))
}

// ErrorDataFromEntity decodes an error entity's data.
func ErrorDataFromEntity(e entity.Entity) (ErrorData, error) {
	var d ErrorData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return ErrorData{}, err
	}
	return d, nil
}
