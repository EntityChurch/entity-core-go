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
	if consultGateDisabled {
		return nil
	}
	if hctx.CallerCapability.ContentHash.IsZero() {
		return &ConsultGateDenied{Reason: "no caller capability (fail closed)"}
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return &ConsultGateDenied{Reason: "invalid caller capability: " + err.Error()}
	}

	// D-2: resource axis is the inbound CONTENT EXECUTE's resource_target
	// (the namespace the consumer is reading into). Without one the
	// triggering content:get is malformed — fail closed.
	if hctx.Resource == nil || len(hctx.Resource.Targets) == 0 {
		return &ConsultGateDenied{Reason: "no resource_target on inbound content:get (D-2)"}
	}

	execute := types.ExecuteData{
		Operation: OperationConsult,
		Resource:  hctx.Resource,
	}

	// Per VerifyChain Site 3 the chain root equals the local peer — use
	// LocalPeerID for both canonicalization axes (PR-8 self-issued case).
	//
	// §5.6: an entry carrying a constraint key this gate does not enforce is
	// SKIPPED, so a readable sibling entry may still authorize. Until
	// 2026-12-09 this matched with FindMatchingGrant, which skips nothing, and
	// enforceConsultConstraints then denied the whole request on the first
	// entry's unknown key — fail-closed, but not §5.6.
	grant, ok := capability.FindMatchingGrantForHandler(execute, capData,
		HandlerPatternSources, hctx.LocalPeerID, hctx.LocalPeerID, consultConstraintKeys)
	if !ok {
		return &ConsultGateDenied{Reason: fmt.Sprintf(
			"no matching grant for (%s, %s, resource=%v)",
			HandlerPatternSources, OperationConsult, hctx.Resource.Targets)}
	}

	if err := enforceConsultConstraints(grant.Constraints, claimedSourcePeerID); err != nil {
		return err
	}
	return nil
}

// consultConstraintKeys are the constraint keys the consult gate enforces: its
// declared set for §5.6's per-entry skip.
var consultConstraintKeys = []string{"source_peer_id"}

// consultConstraints decodes the ruling §4 narrowing fields off a grant.
// Recognized and enforced: `source_peer_id`, byte-equal per V7 §5.6.
type consultConstraints struct {
	SourcePeerID *hash.Hash `cbor:"source_peer_id,omitempty"`
}

// enforceConsultConstraints enforces the consult-cap's narrowing fields.
//
// Core rev 3 S-13: a restriction a verifier does not understand DENIES. Every
// key other than `source_peer_id` is refused — including EXTENSION-SUBSTITUTE
// §7's `substitute_types`, which go does not yet enforce. Until 2026-10-06
// unknown keys "passed through for forward compatibility", so a consult-cap
// narrowed by substitute_types was silently as wide as one without it.
func enforceConsultConstraints(raw cbor.RawMessage, claimedSourcePeerID hash.Hash) error {
	if len(raw) == 0 {
		return nil
	}
	var keys map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &keys); err != nil {
		return &ConsultGateDenied{Reason: "constraints decode failed: " + err.Error()}
	}
	for k := range keys {
		if k != "source_peer_id" {
			return &ConsultGateDenied{Reason: "constraint " + k + " is not enforced here (a restriction not understood denies)"}
		}
	}
	var c consultConstraints
	if err := cbor.Unmarshal(raw, &c); err != nil {
		return &ConsultGateDenied{Reason: "constraints decode failed: " + err.Error()}
	}
	if c.SourcePeerID != nil && *c.SourcePeerID != claimedSourcePeerID {
		return &ConsultGateDenied{Reason: "source_peer_id constraint mismatch"}
	}
	return nil
}
