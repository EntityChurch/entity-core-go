// Capability gate per RULING-NAMED-CAPABILITY-MAPPING +
// PROPOSAL-TRANSPORT-FAMILY-CHUNK-C-AMENDMENTS D-2.
//
// The named cap `system/capability/content-substitute-consult` referenced
// in SUBSTITUTE-SOURCES §2.5 reduces to a grant on (handler-pattern,
// operation-id) = (system/substitute/sources, consult), checked by V7
// §5.2 check_permission. Per-cap narrowing — source_peer_id,
// substitute_types — lives in the grant's `constraints` map (byte-equal
// under delegation, V7 §5.6).
//
// Per D-2 the **resource axis = the triggering CONTENT EXECUTE's
// `resource_target`** (the target namespace the consumer is reading
// into). A static chain-namespace resource (which Go's initial cap-fix
// used) is BANNED by D-2 — it didn't compose with delegation across
// peers. The orchestrator is invoked from the CONTENT miss-resolver, so
// hctx.Resource is the inbound content:get's resource_target — exactly
// what the spec pins.
//
// Fail closed: absent a matching grant the gate denies. "Any token
// present" is NOT a grant match.

package storagesubstitutesources

import (
	"fmt"
	"slices"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// HandlerPatternSources is the handler pattern the consult gate checks
// against per the ruling §4 mapping. Stable cohort identifier.
const HandlerPatternSources = "system/substitute/sources"

// OperationConsult is the operation id the consult gate checks against
// per the ruling §4 mapping. Stable cohort identifier.
const OperationConsult = "consult"

// ConsultGateDenied is the descriptive error returned when a consult
// check fails. The orchestrator maps it to OutcomeDisabled so the
// chain aborts at the gate (no leakage of which axis denied).
type ConsultGateDenied struct {
	Reason string
}

func (e *ConsultGateDenied) Error() string {
	return "consult denied: " + e.Reason
}

// checkConsultGrant applies the ruling's check_permission to the consult
// gate per D-2's pinned resource axis. Returns nil when the caller's
// grant permits consultation against the claimed source for the
// triggering CONTENT request's namespace; *ConsultGateDenied otherwise.
//
// Fail-closed default: an empty CallerCapability denies. The pinned
// shape is:
//
//	handler   = HandlerPatternSources
//	operation = OperationConsult
//	resource  = hctx.Resource (D-2: triggering CONTENT resource_target)
//	peers     = (default — chain root is the local peer)
//
// Constraint narrowing: when the grant carries a `source_peer_id`
// constraint, the claimed source MUST equal it byte-for-byte.
// consultGateDisabled removes the fail-closed gate below. Test-only: it is
// unexported, defaults false, and is set solely by the mutation arm of
// TestConsultFailClosedMutationHasTeeth. Production behaviour is
// byte-identical to the gate being unconditional.
//
// It exists because the §3 chain is NOT wire-drivable in any of the three
// impls (see cmd/internal/validate/substitute.go), so the fail-closed rule is
// satisfied in-process and declared as an exclusion — and per
// GUIDE-CONFORMANCE §5.2b.1 an exclusion is only honest if the substitute test
// is shown capable of failing. A mutation nobody runs is a claim.
var consultGateDisabled bool

func (o *Orchestrator) checkConsultGrant(hctx *handler.HandlerContext, claimedSourcePeerID hash.Hash) error {
	passing, err := o.consultPassing(hctx)
	if err != nil {
		return err
	}
	if !anyAdmits(passing, claimedSourcePeerID, "") {
		return &ConsultGateDenied{Reason: "no passing entry admits source_peer_id " + claimedSourcePeerID.String()}
	}
	return nil
}

// consultPassing is check_permission for the consult (RULING §4): every
// entry of the caller's capability that passes for (HandlerPatternSources,
// OperationConsult, the inbound resource), in order. Fail closed: no
// capability, an undecodable one, no resource, or no passing entry.
func (o *Orchestrator) consultPassing(hctx *handler.HandlerContext) ([]types.GrantEntry, error) {
	if consultGateDisabled {
		return []types.GrantEntry{{}}, nil
	}
	if hctx.CallerCapability.ContentHash.IsZero() {
		return nil, &ConsultGateDenied{Reason: "no caller capability (fail closed)"}
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return nil, &ConsultGateDenied{Reason: "invalid caller capability: " + err.Error()}
	}

	// D-2: resource axis is the inbound CONTENT EXECUTE's resource_target
	// (the namespace the consumer is reading into). Without one the
	// triggering content:get is malformed — fail closed.
	if hctx.Resource == nil || len(hctx.Resource.Targets) == 0 {
		return nil, &ConsultGateDenied{Reason: "no resource_target on inbound content:get (D-2)"}
	}

	execute := types.ExecuteData{
		Operation: OperationConsult,
		Resource:  hctx.Resource,
	}

	// Per VerifyChain Site 3 the chain root equals the local peer — use
	// LocalPeerID for both canonicalization axes (PR-8 self-issued case).
	//
	// §5.6: an entry carrying a constraint key this gate does not declare is
	// SKIPPED, so a readable sibling entry may still authorize.
	passing := capability.ScopePassingGrantsForHandler(execute, capData,
		HandlerPatternSources, hctx.LocalPeerID, hctx.LocalPeerID, consultConstraintKeys, nil)
	if len(passing) == 0 {
		return nil, &ConsultGateDenied{Reason: fmt.Sprintf(
			"no matching grant for (%s, %s, resource=%v)",
			HandlerPatternSources, OperationConsult, hctx.Resource.Targets)}
	}
	return passing, nil
}

// consultConstraintKeys are the constraint keys the consult declares
// (SUBSTITUTE 1.6 §3.1): its set for §5.6's per-entry skip.
var consultConstraintKeys = []string{"source_peer_id", "substitute_types"}

// consultConstraints are SUBSTITUTE 1.6 §8's two terms, both refusing:
// source_peer_id (system/hash, one publisher) and substitute_types ([tstr]).
// A nil field is absent and admits every value.
type consultConstraints struct {
	SourcePeerID    *hash.Hash `cbor:"source_peer_id,omitempty"`
	SubstituteTypes *[]string  `cbor:"substitute_types,omitempty"`
}

// readConsultConstraints decodes one entry's consult terms. Core rev 3 S-13:
// a key not declared, or a value that does not decode, admits nothing.
func readConsultConstraints(raw cbor.RawMessage) (consultConstraints, error) {
	var c consultConstraints
	if len(raw) == 0 {
		return c, nil
	}
	var keys map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &keys); err != nil {
		return c, &ConsultGateDenied{Reason: "constraints decode failed: " + err.Error()}
	}
	for k := range keys {
		if k != "source_peer_id" && k != "substitute_types" {
			return c, &ConsultGateDenied{Reason: "constraint " + k + " is not enforced here (a restriction not understood denies)"}
		}
	}
	if err := cbor.Unmarshal(raw, &c); err != nil {
		return c, &ConsultGateDenied{Reason: "constraints decode failed: " + err.Error()}
	}
	return c, nil
}

// enforceConsultConstraints reports whether an entry's terms admit a source
// (SUBSTITUTE 1.6 §8): source_peer_id absent or equal to the claimed one,
// and substitute_types absent or holding substituteType. substituteType ""
// asks no type (the gate before any source is listed).
func enforceConsultConstraints(raw cbor.RawMessage, claimedSourcePeerID hash.Hash, substituteType string) error {
	c, err := readConsultConstraints(raw)
	if err != nil {
		return err
	}
	if c.SourcePeerID != nil && *c.SourcePeerID != claimedSourcePeerID {
		return &ConsultGateDenied{Reason: "source_peer_id constraint mismatch"}
	}
	if substituteType != "" && c.SubstituteTypes != nil && !slices.Contains(*c.SubstituteTypes, substituteType) {
		return &ConsultGateDenied{Reason: "substitute_types does not hold " + substituteType}
	}
	return nil
}

// anyAdmits: each source the chain consults is its own access (SUBSTITUTE
// 1.6 §8; core §5.2 as -P DRAFT 3 amends it), authorized by the first
// passing entry whose terms admit it. Both terms refuse, so there is no
// narrowing fallback: a source no entry admits is not consulted.
func anyAdmits(passing []types.GrantEntry, claimedSourcePeerID hash.Hash, substituteType string) bool {
	if consultGateDisabled {
		return true
	}
	_, ok := capability.AuthorizingEntry(passing, func(g types.GrantEntry) bool {
		return enforceConsultConstraints(g.Constraints, claimedSourcePeerID, substituteType) == nil
	}, nil)
	return ok
}
