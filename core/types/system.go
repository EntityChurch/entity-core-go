package types

import (
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// System type constants.
const (
	// TypeCoreEntity is the type_ref marker for "this slot holds a
	// materialized entity {type, data, content_hash}." See TYPE-SYSTEM §8.1
	// and PROPOSAL-TYPE-NAMESPACE-CONVENTIONS. Bare "entity" (the abstract
	// structural root, 2 fields) has no Go constant — nothing references it
	// by name.
	TypeCoreEntity         = "core/entity"
	TypeBounds             = "system/bounds"
	TypeHandler            = "system/handler"
	TypeCapToken           = "system/capability/token"
	TypeCapGrant           = "system/capability/grant"
	TypeCapGrantEntry      = "system/capability/grant-entry"
	TypeCapDelegation      = "system/capability/delegation-caveats"
	TypeCapPathScope       = "system/capability/path-scope"
	TypeCapIDScope         = "system/capability/id-scope"
	TypeCapRequest         = "system/capability/request"
	TypeCapRevocation      = "system/capability/revocation"
	TypeCapRevokeRequest   = "system/capability/revoke-request"
	TypeCapDelegateRequest = "system/capability/delegate-request"
	TypeCapPolicyEntry     = "system/capability/policy-entry"
	TypeValidateReq        = "system/type/validate-request"
	TypeValidateRes        = "system/type/validate-result"

	TypeHandlerManifest    = "system/handler/manifest"
	TypeHandlerRegisterReq = "system/handler/register-request"
	TypeHandlerRegisterRes = "system/handler/register-result"
	// Unregister takes no params (pattern moved to EXECUTE.resource per V7
	// §3.2 path-as-resource convention; uses empty primitive/any per the
	// empty-params wire shape).

	TypeEnvelope         = "system/envelope"
	TypeTreePath         = "system/tree/path"
	TypeTypeName         = "system/type/name"
	TypePeerID           = "system/peer-id"
	TypeHandlerInterface = "system/handler/interface"
	TypeTreeListingEntry = "system/tree/listing-entry"
)

// DefaultChainTTL is the uniform TTL seeded into a continuation chain's bounds
// when no TTL is inherited (a root chain). Before this existed, Go seeded
// nothing: a root chain rode the wire with ttl absent, so TTL bounded the chain
// only if some *other* peer happened to seed it. That is the "TTL is
// unspecified cross-peer" divergence — Go and Rust seed nothing (the chain runs
// to the §3.9 depth ceiling), Python seeds and decrements more than once per
// hop (the chain dies on TTL long before depth). Same chain, three outcomes.
//
// The magnitude is deliberately NOT core/protocol.DefaultMaxChainDepth (64).
// When the TTL seed equals the depth ceiling the two brakes race and no
// observer can tell which bound the chain — the confound that made
// EXTENSION-CONTINUATION §3.9's global depth brake undemonstrable cross-peer.
// PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION §4a Ruling 2 requires ceiling <= TTL
// budget so chain_depth is the deterministic primary brake and TTL is a pure
// resource backstop.
//
// What the RATIO means (the number alone means little). The two counters do not
// tick together: `chain_depth` increments only on a continuation ADVANCEMENT
// (ext/continuation advanceForward is the sole incrementing site), while `ttl`
// is decremented by EVERY dispatch — including the internal sub-dispatches one
// advancement makes, which inherit chain_depth unchanged (core/protocol/local.go
// takes the inherit branch for depth and the decrement branch for bounds). So:
//
//	seed / ceiling = the dispatch operations one causal level may spend
//	                 before TTL, not depth, becomes the binding brake.
//
// At 512/64 that is 8. A chain advancing plainly (one dispatch per level) always
// hits the depth-64 brake first, deterministically, which is what §3.9 claims
// and what anchor 1 measures. A chain fanning out more than ~8 dispatches per
// level trips the resource backstop instead — the "expensive/fan-out step" case
// Ruling 2 describes.
//
// NOT cohort-pinned. Ruling 1 requires every impl to seed the SAME default, and
// §8 anchor 1 requires the same hop count on every impl pair, but the proposal
// names no magnitude. 512 is Go's choice pending that pin, routed to arch
// 2026-07-19 as the unpinned chain-TTL seed magnitude.
// Operators override per-peer via continuation.WithChainTTLSeed.
const DefaultChainTTL uint64 = 512

// BoundsData is the data payload for system/bounds.
type BoundsData struct {
	TTL           *uint64  `cbor:"ttl,omitempty"`
	Budget        *uint64  `cbor:"budget,omitempty"`
	CascadeDepth  *uint64  `cbor:"cascade_depth,omitempty"` // Current cascade depth in emit pathway (G-3, V7 §3.11)
	ChainDepth    *uint64  `cbor:"chain_depth,omitempty"`   // Continuation causal-chain depth; wire-carried and inherited across the peer boundary exactly as cascade_depth (§3.11; PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION §4). Non-reset by ttl/budget refill.
	ChainID       string   `cbor:"chain_id,omitempty"`
	ParentChainID string   `cbor:"parent_chain_id,omitempty"` // Parent chain's chain_id; set when continuation dispatches sub-chain (G-7, V7 §3.11)
	Visited       []string `cbor:"visited,omitempty"`
}

// ToEntity creates a system/bounds entity.
func (d BoundsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeBounds, cbor.RawMessage(raw))
}

// BoundsDataFromEntity decodes a bounds entity's data.
func BoundsDataFromEntity(e entity.Entity) (BoundsData, error) {
	var d BoundsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return BoundsData{}, err
	}
	return d, nil
}

// HandlerManifestData is the data payload for system/handler/manifest.
// This is the registration input — what handler code provides via Manifest().
// The peer builder decomposes it into a handler entity + interface entity.
type HandlerManifestData struct {
	Pattern        string                          `cbor:"pattern,omitempty"` // optional (§3.7; -41-C F4): "" is never sent for absent
	Name           string                          `cbor:"name"`
	Operations     map[string]HandlerOperationSpec `cbor:"operations"`
	MaxScope       []GrantEntry                    `cbor:"max_scope,omitzero"` // omitzero: a declared [] is kept (-41-A Z6)
	InternalScope  []GrantEntry                    `cbor:"internal_scope,omitempty"`
	ExpressionPath string                          `cbor:"expression_path,omitempty"`
	// ConstraintKeys are the grant `constraints` keys the handler enforces
	// (core rev 4 S-13, §3.6); absent means none.
	ConstraintKeys []string `cbor:"constraint_keys,omitempty"`
}

// ToEntity creates a system/handler/manifest entity.
func (d HandlerManifestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeHandlerManifest, cbor.RawMessage(raw))
}

// HandlerManifestDataFromEntity decodes a handler manifest entity's data.
func HandlerManifestDataFromEntity(e entity.Entity) (HandlerManifestData, error) {
	var d HandlerManifestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return HandlerManifestData{}, err
	}
	return d, nil
}

// HandlerData is the data payload for system/handler.
// This is the dispatch target stored at the pattern path. It references the
// interface entity by path and holds private configuration (scope, expression).
type HandlerData struct {
	Interface      string       `cbor:"interface"`
	MaxScope       []GrantEntry `cbor:"max_scope,omitzero"` // a declared [] is kept (-41-A Z6)
	InternalScope  []GrantEntry `cbor:"internal_scope,omitempty"`
	ExpressionPath string       `cbor:"expression_path,omitempty"`
	// Expression is the content hash bound at ExpressionPath when register
	// ran; dispatch runs only that expression (core PROPOSAL-POST-0.8.4-J
	// DRAFT 1, J1). Absent when ExpressionPath is absent or was unbound.
	// Stored here and read by dispatch; not yet in the published
	// system/handler definition (RegisterCoreTypes removes it until -J folds).
	Expression *hash.Hash `cbor:"expression,omitempty"`
	// ConstraintKeys are the grant `constraints` keys this handler enforces
	// (core rev 4 S-13, §3.6). The dispatcher reads them from here — the stored
	// system/handler — never from a compiled declaration. Absent means none.
	ConstraintKeys []string `cbor:"constraint_keys,omitempty"`
}

// ToEntity creates a system/handler entity.
func (d HandlerData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeHandler, cbor.RawMessage(raw))
}

// HandlerDataFromEntity decodes a handler entity's data.
func HandlerDataFromEntity(e entity.Entity) (HandlerData, error) {
	var d HandlerData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return HandlerData{}, err
	}
	return d, nil
}

// HandlerInterfaceData is the data payload for system/handler/interface.
// This is the public-facing subset of HandlerData — pattern, name, operations
// only. No scope fields. Used for handler index entries in the tree.
type HandlerInterfaceData struct {
	Pattern    string                          `cbor:"pattern"`
	Name       string                          `cbor:"name"`
	Operations map[string]HandlerOperationSpec `cbor:"operations"`
}

// ToEntity creates a system/handler/interface entity.
func (d HandlerInterfaceData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeHandlerInterface, cbor.RawMessage(raw))
}

// HandlerInterfaceDataFromEntity decodes a handler/interface entity's data.
func HandlerInterfaceDataFromEntity(e entity.Entity) (HandlerInterfaceData, error) {
	var d HandlerInterfaceData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return HandlerInterfaceData{}, err
	}
	return d, nil
}

// InterfaceData returns the public-facing subset of this handler manifest.
func (d HandlerManifestData) InterfaceData() HandlerInterfaceData {
	return HandlerInterfaceData{
		Pattern:    d.Pattern,
		Name:       d.Name,
		Operations: d.Operations,
	}
}

// HandlerOperationSpec is the data for system/handler/operation-spec.
type HandlerOperationSpec struct {
	InputType  string `cbor:"input_type,omitempty"`
	OutputType string `cbor:"output_type,omitempty"`
}

// CapabilityTokenData is the data payload for system/capability/token.
//
// The Granter field is polymorphic per PROPOSAL-MULTISIG-CORE-PRIMITIVE M1:
// it is either a single identity hash (single-sig) or a MultiGranter struct
// (multi-sig, root-only per M3). The two shapes are distinguished on the wire
// by CBOR major type — see core/types/granter.go.
type CapabilityTokenData struct {
	Grants  []GrantEntry `cbor:"grants"`
	Granter Granter      `cbor:"granter"`
	Grantee hash.Hash    `cbor:"grantee"`
	Parent  *hash.Hash   `cbor:"parent,omitempty"`
	// MintedUnder is S-15 rule 3's link (core post-0.8.3.25 B C-10, ruled):
	// on a grant minted at a caller's request, the caller's token that
	// authorized it. Not a §5.5 chain link — that is Parent. A presented
	// capability that carries it is refused 403 capability_denied.
	MintedUnder       *hash.Hash         `cbor:"minted_under,omitempty"`
	CreatedAt         uint64             `cbor:"created_at"`
	ExpiresAt         *uint64            `cbor:"expires_at,omitempty"`
	NotBefore         *uint64            `cbor:"not_before,omitempty"`
	DelegationCaveats *DelegationCaveats `cbor:"delegation_caveats,omitempty"`
	// Nonce is core -K §3.6's optional `nonce` (Amendments 2–3): 16 bytes from
	// a cryptographically secure source, chosen by the MINTER, never taken
	// from a request. It gives a runtime token an identity of its own, so a
	// root re-minted after a restart is never a revoked root's bytes again
	// (§3.4, F280). Nothing reads or verifies it. Configured authority the
	// peer re-issues at every start omits it (capability.NewNonce).
	Nonce []byte `cbor:"nonce,omitempty"`
}

// MarshalCBOR writes a nil Grants as [] — the CapabilityScope hazard one
// level up. `grants` is a list_of field and null is not a value of one;
// fxamacker/cbor encodes a nil slice as CBOR null, so a token minted with no
// grants went on the wire as `grants: null` and a peer that refuses null
// answered 400 where the token's real defect — it authorizes nothing — is
// 403 (rust ROUTING-2026-10-19-a-…-a-null-grants-blocked-four-of-your-rows §4).
func (d CapabilityTokenData) MarshalCBOR() ([]byte, error) {
	type onWire CapabilityTokenData
	w := onWire(d)
	if w.Grants == nil {
		w.Grants = []GrantEntry{}
	}
	return ecf.Encode(w)
}

// ValidateStructure enforces structural constraints on the token:
//
//   - M3 granter shape (K, N, dedupe via Granter.Validate).
//   - M3 multi-sig root-only rule: multi-sig granter ⇒ parent: null.
//   - SEC-18 zero-grantee rejection (defense-in-depth, fail-fast at
//     issuance — V7 v7.39 PR-3 already rejects unresolvable grantees
//     at chain-walk via `unresolvable_grantee 401`; this check fails
//     a never-resolvable cap at mint time so it doesn't sit in the
//     tree as a confusing audit-trail artifact). Per PLAN-LIFECYCLE-
//     INTEGRATION-VALIDATION.md docket §4.1 option (a). The zero hash
//     cannot correspond to any real `system/peer` entity (no keypair
//     hashes to all-zeros), so a cap with `grantee: zero-hash` is
//     unusable by construction; rejecting at structure-check surfaces
//     the error to the issuer instead of leaving a dud cap bound.
//
// MUST run at chain-walk entry per PROPOSAL-MULTISIG-CORE-PRIMITIVE
// §3.3; SHOULD run at content-store insertion.
func (d CapabilityTokenData) ValidateStructure() error {
	if err := d.Granter.Validate(); err != nil {
		return err
	}
	if d.Granter.IsMulti() && d.Parent != nil {
		return fmt.Errorf("multi-sig capability MUST have parent: null (M3)")
	}
	if d.Grantee.IsZero() {
		// Wrap ErrUnresolvableGrantee so the chain-walk error contract
		// (V7 v7.39 §3.6 / PR-3) holds uniformly whether rejection
		// fires here at structure-check or at the per-link grantee
		// resolution in delegation.go's VerifyChain.
		return fmt.Errorf("%w: capability grantee MUST be a non-zero hash (SEC-18 / V7 v7.39 PR-3 — zero-hash never resolves to a system/peer entity)", ecerrors.ErrUnresolvableGrantee)
	}
	return nil
}

// ToEntity creates a system/capability/token entity.
func (d CapabilityTokenData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapToken, cbor.RawMessage(raw))
}

// ToEntityFormat creates a system/capability/token entity under format alg —
// a token minted for a connection is authored under its active format (V7
// §4.5a item 1), and a child under its chain's (item 5).
func (d CapabilityTokenData) ToEntityFormat(alg byte) (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(alg, TypeCapToken, cbor.RawMessage(raw))
}

// UnmarshalCBOR decodes the token with its chain addresses — `grantee` and
// `parent` — read as addresses (§1.2): a code this peer does not run
// decodes, to a hash that resolves nothing, and is refused by name where the
// chain resolves it (-41-B G4, DRAFT 5). Every other member decodes as before.
func (d *CapabilityTokenData) UnmarshalCBOR(b []byte) error {
	type onWire CapabilityTokenData
	var w struct {
		onWire
		Grantee hash.Address  `cbor:"grantee"`
		Parent  *hash.Address `cbor:"parent,omitempty"`
	}
	if err := ecf.Decode(b, &w); err != nil {
		return err
	}
	*d = CapabilityTokenData(w.onWire)
	d.Grantee = hash.Hash(w.Grantee)
	d.Parent = nil
	if w.Parent != nil {
		p := hash.Hash(*w.Parent)
		d.Parent = &p
	}
	return nil
}

// CapabilityTokenDataFromEntity decodes a capability token entity's data.
func CapabilityTokenDataFromEntity(e entity.Entity) (CapabilityTokenData, error) {
	var d CapabilityTokenData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return CapabilityTokenData{}, err
	}
	return d, nil
}

// CapabilityScope defines include/exclude lists for a single capability dimension.
type CapabilityScope struct {
	Include []string `cbor:"include" json:"include"`
	Exclude []string `cbor:"exclude,omitempty" json:"exclude,omitempty"`
}

// MarshalCBOR encodes the scope so an unset Include serializes as an empty
// array (`0x80`), not CBOR null (`0xf6`). `include` is typed `list_of(pattern)`
// per V7 §3.6; the ECF corpus pins `[]` and `null` as DISTINCT canonical
// forms (ecf-conformance/conformance-vectors-v1.diag length.1 vs primitive.1)
// and null is not a valid value of a `list_of` field. Without this method,
// fxamacker/cbor encodes a Go nil slice as CBOR null and produces
// cross-impl divergence with Rust + Python (both of which always emit `[]`
// for an empty include list — surfaced by the v7.67 Phase-2 byte-pin
// cohort round-trip).
func (s CapabilityScope) MarshalCBOR() ([]byte, error) {
	include := s.Include
	if include == nil {
		include = []string{}
	}
	type onWire struct {
		Include []string `cbor:"include"`
		Exclude []string `cbor:"exclude,omitempty"`
	}
	return ecf.Encode(onWire{Include: include, Exclude: s.Exclude})
}

// GrantEntry is the data for system/capability/grant-entry.
type GrantEntry struct {
	Handlers   CapabilityScope  `cbor:"handlers" json:"handlers"`
	Resources  CapabilityScope  `cbor:"resources" json:"resources"`
	Operations CapabilityScope  `cbor:"operations" json:"operations"`
	Peers      *CapabilityScope `cbor:"peers,omitempty" json:"peers,omitempty"`
	// NOTE: constraints/allowances are raw CBOR in memory; over JSON they would
	// encode as base64, not the keystone schema's object shape. They are
	// intentionally omitted from JSON here (the seed-policy convention grants
	// that use them are not yet cross-impl aligned — flagged in the 2026-08-14
	// cross-impl seed-policy report). The operator-admin/floor grants carry none.
	Constraints cbor.RawMessage `cbor:"constraints,omitempty" json:"-"` // primitive/map — narrowing fields
	Allowances  cbor.RawMessage `cbor:"allowances,omitempty" json:"-"`  // primitive/map — expanding fields

	// unreadable records that the received bytes failed §5.2 grant_readable's
	// shape test (0.8.3.24). It is set only by UnmarshalCBOR; a grant built in
	// code is readable. capability.GrantReadable is the predicate every grant
	// loop opens with.
	unreadable bool
}

// ShapeReadable reports whether the grant passed the shape half of §5.2
// grant_readable when it was decoded: it was a map; handlers, resources and
// operations were each PRESENT and a readable scope; peers, if present and not
// null, was a readable scope; constraints and allowances, if present and not
// null, were maps. The other half — every peers value is "*" or a canonical
// peer-id — needs core/crypto, so capability.GrantReadable adds it.
func (g GrantEntry) ShapeReadable() bool { return !g.unreadable }

// ErrUnreadableGrant is returned when encoding a grant that was decoded
// unreadable. Re-encoding one would emit a well-formed grant the granter never
// signed — repairing a received capability — so it is refused.
var ErrUnreadableGrant = fmt.Errorf("grant is unreadable (§5.2 grant_readable): it is not re-encoded")

// MarshalCBOR encodes the grant field-for-field, and refuses an unreadable one.
func (g GrantEntry) MarshalCBOR() ([]byte, error) {
	if g.unreadable {
		return nil, ErrUnreadableGrant
	}
	type wire GrantEntry // drops the methods, keeps the tags
	return ecf.Encode(wire(g))
}

// UnmarshalCBOR implements the received-grant half of §3.6/§5.2 (ENTITY-CORE-
// PROTOCOL 0.8.3.24, grant_readable). It never fails on a grant's SHAPE: an
// unreadable grant decodes, is marked, and satisfies nothing, while a readable
// sibling in the same token still authorizes (per grant, and per grant pair at
// attenuation — keystone G-5). Before 0.8.3.24 an ill-typed scope failed the
// whole token's decode, which voided readable siblings, and a MISSING or null
// dimension decoded silently to an empty scope, which authorized a request
// carrying no resource (keystone G-2, measured live in go).
//
// The test reads CBOR major types on the raw bytes rather than trusting a typed
// decode, because the decoder turns a null into a nil slice without error.
// An unreadable grant is zeroed apart from its mark, so a consumer that forgot
// the gate still finds empty includes.
func (g *GrantEntry) UnmarshalCBOR(data []byte) error {
	*g = GrantEntry{}
	if !g.decodeReadable(data) {
		*g = GrantEntry{unreadable: true}
	}
	return nil
}

func (g *GrantEntry) decodeReadable(data []byte) bool {
	if cborMajor(data) != cborMajorMap {
		return false
	}
	var m map[interface{}]cbor.RawMessage
	if err := ecf.Decode(data, &m); err != nil {
		return false
	}
	for _, d := range []struct {
		key string
		dst *CapabilityScope
	}{{"handlers", &g.Handlers}, {"resources", &g.Resources}, {"operations", &g.Operations}} {
		raw, ok := m[d.key]
		if !ok || !scopeShapeReadable(raw) { // required, no default
			return false
		}
		if err := ecf.Decode(raw, d.dst); err != nil {
			return false
		}
	}
	if raw, ok := m["peers"]; ok && !cborIsNull(raw) {
		if !scopeShapeReadable(raw) {
			return false
		}
		var s CapabilityScope
		if err := ecf.Decode(raw, &s); err != nil {
			return false
		}
		g.Peers = &s
	}
	for _, d := range []struct {
		key string
		dst *cbor.RawMessage
	}{{"constraints", &g.Constraints}, {"allowances", &g.Allowances}} {
		raw, ok := m[d.key]
		if !ok || cborIsNull(raw) { // a present null on an optional field is absent
			continue
		}
		if cborMajor(raw) != cborMajorMap {
			return false
		}
		*d.dst = append(cbor.RawMessage(nil), raw...)
	}
	return true
}

// scopeShapeReadable is §5.2 scope_readable without the peers clause: a map
// whose include is an array of text strings, and whose exclude, if present and
// not null, is one too.
func scopeShapeReadable(raw []byte) bool {
	if cborMajor(raw) != cborMajorMap {
		return false
	}
	var m map[interface{}]cbor.RawMessage
	if err := ecf.Decode(raw, &m); err != nil {
		return false
	}
	inc, ok := m["include"]
	if !ok || !textArray(inc) {
		return false
	}
	if exc, ok := m["exclude"]; ok && !cborIsNull(exc) && !textArray(exc) {
		return false
	}
	return true
}

func textArray(raw []byte) bool {
	if cborMajor(raw) != cborMajorArray {
		return false
	}
	var items []cbor.RawMessage
	if err := ecf.Decode(raw, &items); err != nil {
		return false
	}
	for _, it := range items {
		if cborMajor(it) != cborMajorText {
			return false
		}
	}
	return true
}

const (
	cborMajorText  = 3
	cborMajorArray = 4
	cborMajorMap   = 5
)

// cborMajor returns the major type of the first data item, or -1 for no bytes.
func cborMajor(raw []byte) int {
	if len(raw) == 0 {
		return -1
	}
	return int(raw[0] >> 5)
}

func cborIsNull(raw []byte) bool { return len(raw) == 1 && raw[0] == 0xf6 }

// CapabilityGrantData is the data payload for system/capability/grant.
type CapabilityGrantData struct {
	Token hash.Hash `cbor:"token"`
}

// ToEntity creates a system/capability/grant entity.
func (d CapabilityGrantData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapGrant, cbor.RawMessage(raw))
}

// DelegationCaveats is the data for system/capability/delegation-caveats.
type DelegationCaveats struct {
	NoDelegation       *bool   `cbor:"no_delegation,omitempty"`
	MaxDelegationDepth *uint64 `cbor:"max_delegation_depth,omitempty"`
	MaxDelegationTTL   *uint64 `cbor:"max_delegation_ttl,omitempty"`

	// Unread names what this verifier could not read in a received value: an
	// unknown key, a known key of the wrong type, or the whole value when it
	// is not a map. Set only by decoding, never encoded. Core -K K1: it denies
	// every link delegated from the carrier (checkDelegationCaveats), never
	// the carrier, so it must not fail the carrier's decode.
	Unread string `cbor:"-"`
}

// knownDelegationCaveats are the `delegation_caveats` keys go enforces.
var knownDelegationCaveats = map[string]bool{
	"no_delegation":        true,
	"max_delegation_depth": true,
	"max_delegation_ttl":   true,
}

// UnmarshalCBOR decodes a received `delegation_caveats` value without failing
// on what it cannot read: that is recorded in Unread (core -K K1). Typed
// decoding drops an unknown key silently, so the keys are read from the raw
// map first (core rev 3 S-13).
func (d *DelegationCaveats) UnmarshalCBOR(b []byte) error {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(b, &m); err != nil {
		*d = DelegationCaveats{Unread: "<delegation_caveats is not a map>"}
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !knownDelegationCaveats[k] {
			*d = DelegationCaveats{Unread: k}
			return nil
		}
	}
	type plain DelegationCaveats
	var p plain
	if err := ecf.Decode(b, &p); err != nil {
		*d = DelegationCaveats{Unread: "<a delegation_caveats field is mistyped>"}
		return nil
	}
	*d = DelegationCaveats(p)
	return nil
}

// MarshalCBOR refuses a value decoded with something unread: re-encoding it
// would drop a restriction and widen the link (§2.10).
func (d DelegationCaveats) MarshalCBOR() ([]byte, error) {
	if d.Unread != "" {
		return nil, fmt.Errorf("%w: delegation_caveats carries %q, which this verifier cannot read, so it cannot be re-encoded", ecerrors.ErrCapabilityDenied, d.Unread)
	}
	type plain DelegationCaveats
	return ecf.Encode(plain(d))
}

// CapabilityRequestData is the data payload for system/capability/request.
type CapabilityRequestData struct {
	Grants []GrantEntry `cbor:"grants"`
	TTLMs  *uint64      `cbor:"ttl_ms,omitempty"`
}

// ToEntity creates a system/capability/request entity.
func (d CapabilityRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapRequest, cbor.RawMessage(raw))
}

// CapabilityRevocationData is the data payload for system/capability/revocation
// — the persisted revocation MARKER bound at system/capability/revocations/{cap_hash_hex}.
// Per V7 v7.62 §6.2 + §2a, `revoked_at` is handler-set wall-clock millis since
// Unix epoch and caller-supplied values are ignored at the input boundary
// (replay-surface defense). The input type for the revoke op is
// CapabilityRevokeRequestData, not this.
type CapabilityRevocationData struct {
	Token     hash.Hash `cbor:"token"`
	Reason    string    `cbor:"reason,omitempty"`
	RevokedAt uint64    `cbor:"revoked_at"`
}

// ToEntity creates a system/capability/revocation entity.
func (d CapabilityRevocationData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapRevocation, cbor.RawMessage(raw))
}

// CapabilityRevokeRequestData is the input type for system/capability:revoke.
// Per V7 v7.62 §10. Same shape as CapabilityRevocationData minus revoked_at,
// which the handler sets from server wall-clock at marker construction.
type CapabilityRevokeRequestData struct {
	Token  hash.Hash `cbor:"token"`
	Reason string    `cbor:"reason,omitempty"`
}

// ToEntity creates a system/capability/revoke-request entity.
func (d CapabilityRevokeRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapRevokeRequest, cbor.RawMessage(raw))
}

// CapabilityDelegateRequestData is the input type for system/capability:delegate.
// Per V7 v7.62 §9. Self-attenuation only in v1 — the handler enforces
// `parent.grantee == caller's authenticated identity` (direct-hold). No
// `grantee` field; future amendment may introduce third-party delegation
// with explicit auth rules.
type CapabilityDelegateRequestData struct {
	Parent hash.Hash    `cbor:"parent"`
	Grants []GrantEntry `cbor:"grants"`
	TTLMs  *uint64      `cbor:"ttl_ms,omitempty"`
}

// ToEntity creates a system/capability/delegate-request entity.
func (d CapabilityDelegateRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapDelegateRequest, cbor.RawMessage(raw))
}

// CapabilityPolicyEntryData is the data payload for system/capability/policy-entry,
// also the input type for system/capability:configure. Per V7 v7.62 §4.
//
// PeerPattern is one of exactly three §6.2 forms (validatePeerPattern):
//   - A specific peer identity hash in V7 §3.5 invariant-pointer hex form
//     (66 or 98 hex chars including the format-code byte).
//   - A canonical Base58 peer-id (the pre-contact affordance; §1.5 admits one
//     form per key_type).
//   - The literal "default" segment (fallback for unknown peers).
//
// Anything else is refused at configure (P-8): a value that decodes as a peer-id
// in a non-canonical form → 400 unsupported_key_type; any other string (partial
// prefix, wildcard, slash, empty) → 400 invalid_request. The path the entry is
// bound at is system/capability/policy/{peer_pattern}.
type CapabilityPolicyEntryData struct {
	PeerPattern string       `cbor:"peer_pattern"`
	Grants      []GrantEntry `cbor:"grants"`
	TTLMs       *uint64      `cbor:"ttl_ms,omitempty"`
	Notes       string       `cbor:"notes,omitempty"`
	// ExpiresAt and MintedUnder are core post-0.8.3.25 rev 14 S-15 rules 2
	// and 3 (the field named minted_under by B C-10): set by `configure` at a
	// caller's request from the caller's presented capability, and absent on
	// an entry the peer writes itself. A mint under the entry treats it as
	// absent once either fails.
	ExpiresAt   *uint64    `cbor:"expires_at,omitempty"`
	MintedUnder *hash.Hash `cbor:"minted_under,omitempty"`
}

// ToEntity creates a system/capability/policy-entry entity.
func (d CapabilityPolicyEntryData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeCapPolicyEntry, cbor.RawMessage(raw))
}

// CapabilityPolicyEntryDataFromEntity decodes a policy-entry entity's data.
func CapabilityPolicyEntryDataFromEntity(e entity.Entity) (CapabilityPolicyEntryData, error) {
	var d CapabilityPolicyEntryData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return CapabilityPolicyEntryData{}, err
	}
	return d, nil
}

// ValidateRequestData is the data payload for system/type/validate-request,
// core §3.10 as -38-D D1 states it: the entity, and the type to check it
// against, type_name, optional — absent, the entity's own type.
type ValidateRequestData struct {
	Entity   cbor.RawMessage `cbor:"entity"`
	TypeName string          `cbor:"type_name,omitempty"`
}

// ToEntity creates a system/type/validate-request entity.
func (d ValidateRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeValidateReq, cbor.RawMessage(raw))
}

// ValidateResultData is the data payload for system/type/validate-result.
// Per EXTENSION-TYPE v1.1 §8.4: violations carry kind ∈ {structural,
// constraint, unknown_constraint}; unevaluated_fields lists open-type
// extension fields the validator detected but could not interpret.
type ValidateResultData struct {
	Valid             bool        `cbor:"valid"`
	Violations        []Violation `cbor:"violations,omitempty"`
	UnevaluatedFields []string    `cbor:"unevaluated_fields,omitempty"`
}

// ToEntity creates a system/type/validate-result entity.
func (d ValidateResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeValidateRes, cbor.RawMessage(raw))
}

// RegisterRequestData is the data payload for system/handler/register-request.
// V7 §3.12: register-request carries a manifest (system/handler/manifest)
// rather than inline name/pattern/operations fields.
type RegisterRequestData struct {
	Manifest       HandlerManifestData       `cbor:"manifest"`
	Types          map[string]TypeDefinition `cbor:"types,omitempty"`
	RequestedScope []GrantEntry              `cbor:"requested_scope,omitempty"`
}

// ToEntity creates a system/handler/register-request entity.
func (d RegisterRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeHandlerRegisterReq, cbor.RawMessage(raw))
}

// RegisterResultData is the data payload for system/handler/register-result.
// V7 §3.12: result carries the confirmed pattern and the handler's capability token.
type RegisterResultData struct {
	Pattern string              `cbor:"pattern"`
	Grant   CapabilityTokenData `cbor:"grant"`
}

// ToEntity creates a system/handler/register-result entity.
func (d RegisterResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeHandlerRegisterRes, cbor.RawMessage(raw))
}
