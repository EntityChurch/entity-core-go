// V7 v7.71 §A4-AUTHZ — authorization-denial status+code matrix.
//
// Seven vectors that exercise the §5.2 / §6.2 / §5.5 authorization-path
// boundaries and pin the exact `(status, result.data.code)` pair v7.71
// requires. Cohort gate per REQUEST-COHORT-V767-BYTE-FIXTURES-AND-AGILITY-
// RECONCILIATION §A4-AUTHZ.
//
// What this category is for: V7 §3.3 establishes a two-level error model
// (status centralized in §3.3; codes domain-scoped). v7.71 ratifies a
// normative MUST that the authorization path SHALL NOT emit catch-all
// codes (e.g. `verification_failed`) — every DENY surfaces a defined
// authorization code. This file is the conformance vector that enforces
// that prose, exactly as the §4.7 connection vectors enforce theirs.
//
// Spec sources:
//   - V7 §3.3 (status registry) — 401 / 403 mapping with authz pointers
//   - V7 §5.2 (verify_request) — dispatch-level cap-coverage check
//   - V7 §5.5 (chain verify) — granter resolution + revocation cascade
//   - V7 §5.6 (validity) — expires_at maps to default `capability_denied`
//   - V7 §6.2 (cap handler) — `request` op subset-validation
//   - PR-3 (v7.39) — unresolvable_grantee single 401 carve-out
//   - PR-8.2 — delegate cap-coverage check
//   - EXTENSION-ROLE §5.5 — in-flight revocation cascade
//
// Overlap notes (per v7.71 §3.3 dedup):
//   - `AUTHZ-SCOPE-EXCEEDS-1` (m) overlaps with the existing capability.go
//     vector `request_rejects_scope_widening` (the (a) specialization).
//     (a) tests the cap-handler `request` op specifically; (m) covers the
//     general §6.2 dispatch-layer case. Authored once here; (a) remains.
//   - `AUTHZ-REVOKED-1` complements the existing capability.go vector
//     `revoked_cap_denied_on_use` (the (i) specialization). (i) verifies
//     the marker mechanism wires through; this vector pins the surfaced
//     status+code per v7.71.

package validate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const catAuthz = "authz"

// runAuthz drives the v7.71 §A4-AUTHZ authorization-denial matrix.
func runAuthz(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catAuthz)

	r.Declare("authz_delegate_grant_1",
		"V7 v7.71 §A4-AUTHZ (AUTHZ-DELEGATE-GRANT-1): delegate without system/role:delegate grant (PR-8.2) MUST surface 403 capability_denied (not 501, not scope_exceeds_authority, not verification_failed)")
	// V7 v7.72 §9.0 carve-out: authz_delegate_grant_1 targets system/role
	// (EXTENSION-ROLE). Under --profile core a core peer 404s before the
	// PR-8.2 cap-coverage check fires (§6.5 resolution-first). The check
	// stays under --profile full; under --profile core it skips with
	// diagnostic in the runner below. §A4-AUTHZ scope-exceeds and
	// deny-default carry the core surface.
	r.Declare("authz_deny_default_1",
		"V7 v7.71 §A4-AUTHZ (AUTHZ-DENY-DEFAULT-1): generic verify_request DENY (cap does not cover op) MUST surface 403 capability_denied as the default authorization code")
	r.Declare("authz_scope_exceeds_1",
		"V7 v7.71 §A4-AUTHZ (AUTHZ-SCOPE-EXCEEDS-1): §6.2-dispatch-level request exceeds policy/caller authority MUST surface 403 scope_exceeds_authority (not capability_denied default)")
	r.Declare("authz_grantee_1",
		"V7 v7.71 §A4-AUTHZ (AUTHZ-GRANTEE-1) as amended by core post-0.8.3.25 rev 8 R-i (§5.2/§5.5): the leaf grantee is matched with the author by hash BEFORE it is resolved — a well-formed grantee that is not the author MUST surface 403 capability_denied, whatever the request carried; 401 unresolvable_grantee is kept for an absent, zero or malformed grantee, or the author's own that does not resolve")
	r.Declare("authz_revoked_1",
		"V7 §A4-AUTHZ (AUTHZ-REVOKED-1) as amended by core post-0.8.3.25 rev 4 L-18 (§3.3/§5.2a): the ROLE §5.5 401 carve-out is deleted — revocation is 403 capability_revoked everywhere, and under S-7 every verifier checks every link's marker, so it always knows the reason: a revoked cap presented on use MUST surface 403 capability_revoked")
	// V7 v7.72 §9.0 + RULING-CLASS-C-403-CAPABILITY-REVOKED-CORE:
	// three blessed surfaces for revoked-cap-on-use. (1) (403, capability_revoked)
	// — core, RECOMMENDED when the verifier knows the cap is revoked
	// (`is_revoked` returns true at the §5.2 step-4 rejection site); preserving
	// the revocation semantic is the v7.71 §3.3 line 900 "defined code where
	// one applies" principle. (2) (403, capability_denied) — core, legitimate
	// fallback when the verifier doesn't track the specific reason. (3)
	// (401, capability_revoked) — ROLE §5.5 in-flight cascade carve-out
	// (T_old yanked mid-EXECUTE → fail-fast retry). All three PASS. Outside
	// ROLE, (401, *) is the cascade-vocabulary footprint and remains PASS in
	// a ROLE-installed test env; the (403, verification_failed) catch-all
	// remains FAIL per v7.71's no-catch-all MUST.
	r.Declare("authz_revoked_core_1",
		"V7 §9.0 (AUTHZ-REVOKED-CORE-1) as amended by core post-0.8.3.25 rev 4 L-18 (§3.3/§5.2a): the ROLE §5.5 401 carve-out is deleted — revocation is 403 capability_revoked everywhere, and under S-7 every verifier checks every link's marker, so it always knows the reason: a revoked cap on use MUST surface 403 capability_revoked")
	r.Declare("authz_revoked_record_dropped_still_revoked",
		"V7 §3.3/§5.5 as amended by core post-0.8.3.33 -K §3.3 (DRAFT 2, kept by DRAFT 3): a root with a held revocation marker answers 403 capability_revoked whether or not its issuance record is held — revocation runs before the record step, so dropping a revoked root's record never turns its answer into capability_denied")
	r.Declare("authz_out_of_scope_revoked_root_record_held_and_dropped",
		"V7 §6.5 as amended by core post-0.8.3.33 -K DRAFT 3 §3.3, §8 (F278): scope runs before revocation and the issuance record, so a revoked root presented outside its scope answers scope's 403 capability_denied with its record held AND with it dropped — the same pair both times; the code never depends on record state the caller cannot observe")
	r.Declare("authz_expired_chain_root_record_dropped",
		"V7 §6.5 as amended by core post-0.8.3.33 -K DRAFT 3 §3.3, §8 (F277): the record is its own step after revocation, so an expired chain whose root's issuance record was dropped answers 403 capability_expired, never capability_denied; a live child of the same root answers 200 before the drop and 403 capability_denied after it (the record was dropped and is checked)")
	r.Declare("authz_no_catchall_1",
		"V7 v7.71 §A4-AUTHZ (AUTHZ-NO-CATCHALL-1): granter identity unresolvable during chain verify MUST surface 403 capability_denied (§5.5 `granter is null → DENY`) — explicit regression pin against the verification_failed catch-all")
	r.Declare("authz_expired_1",
		"V7 §5.2/§5.5 validity as amended by core post-0.8.3.25 rev 3 S-6/S-8 (AUTHZ-EXPIRED-1, reversing v7.71 §A4-AUTHZ): cap used past expires_at + S MUST surface 403 capability_expired — expiry has its own code, so a holder can tell renew from ask-for-more")
	r.Declare("authz_expired_out_of_scope_denied",
		"V7 §5.2/§5.5a as amended by core post-0.8.3.25 rev 7 G-1 (K-24): chain → scope → validity → revocation, each its own step — an EXPIRED cap whose bare `*` (granted by the connection's identity, so /{client}/* under §5.5a) does not cover the target MUST be 403 capability_denied: the grant's refusal wins, whatever else is true of the capability")
	r.Declare("f40_id_scope_include_control",
		"V7 §5.2 / F40 — control row A (VECTOR-SPEC-2026-07-27): the include-only grant (NO exclude) MUST allow a real `get`. This is the positive control that isolates the exclude entry so a Row-B deny is attributable to canonicalization and not an unrelated policy deny.")
	r.Declare("f40_id_scope_exclude_literal",
		"V7 §5.2 / F40 — operations/peers are id-scope (literal match): an operations exclude \"/*/get\" is a literal string that MUST NOT be canonicalized as a §5.4 path and block a real `get`. Scored on the A→B differential (VECTOR-SPEC-2026-07-27): (ALLOW,ALLOW)=PASS literal · (ALLOW,DENY)=FAIL canonicalization · (DENY,DENY)=unrelated deny, not F40.")
	r.Declare("f40_id_scope_include_no_overgrant",
		"V7 §5.2 / F40 — a path-syntax operations include (probed across /*/get, /{local}/get, /*/*, /*/{peer}) matches only the literal op string; none may canonicalize as a path and over-grant a real `get` (reject-path complement; a canonicalizing peer wrongly allows at least one)")
	r.Declare("peers_exclude_experimental_id_readable",
		"ENTITY-CORE-PROTOCOL §5.2 / §1.5 — is_canonical_peer_id reads the protocol's tables, never the evaluating peer's algorithm set (PROPOSAL-POST-0.8.3.24 X-5, check-set C-15): a declared-form 0xFE id (0xFE, 0x01 SHA-256-form, 32 B) in a grant's peers.exclude is a peer-id on EVERY peer, so the grant is READABLE and admits a local dispatch the exclude does not name. A peer that voids the grant (refuses) splits ALLOW from a table-reading peer on the same signed bytes. Control: the same child without the exclude is admitted.")
	r.Declare("peers_exclude_allocated_unimplemented_id_readable",
		"ENTITY-CORE-PROTOCOL §5.2 / §1.5 — the same rule for ML-DSA-65 (0x03), Allocated in the seed table with a declared form (0x01 SHA-256-form, 32 B) and implemented by no seat today (PROPOSAL-POST-0.8.3.24 X-5; go's extension of C-15): a grant whose peers.exclude names its canonical id is readable on every peer. go voided it until 2026-10-05 (its predicate knew only the key types it implements).")
	r.Declare("request_peers_wrong_length_unsupported_key_type",
		"ENTITY-CORE-PROTOCOL §3.6 / §1.5 (0.8.3.24; keystone V1a, request arm) — a requested grant whose peers value is Base58(01 00 ‖ 33 B), an Ed25519 identity-form id with a digest of the wrong length for its hash_type, decodes but is not in the one form §1.5 admits: 400 unsupported_key_type at mint. Control: the same grant naming the peer's own id mints. (delegate is same-peer only, so its arm is not reachable from a remote validator.)")
	r.Declare("peers_exclude_wrong_length_id_voids_grant",
		"ENTITY-CORE-PROTOCOL §5.2 / §3.6 (0.8.3.24; keystone V1c) — a RECEIVED grant whose peers.exclude names Base58(01 00 ‖ 33 B) is unreadable and satisfies nothing: 403 at dispatch, where it once read as a peer-id and granted. Control: the same grant without the exclude is admitted.")
	r.Declare("path_first_segment_wrong_length_invalid_path",
		"ENTITY-CORE-PROTOCOL §5.4 validate_absolute_path (0.8.3.24; keystone V1d) — an EXECUTE whose first path segment is Base58(01 00 ‖ 33 B) (≥ 46 chars, so is_peer_id's length floor does not decide it) is 400 invalid_path. Control: the same verifiable request at the local namespace is admitted.")
	r.Declare("established_foreign_namespace_bad_signature_address_first",
		"ENTITY-CORE-PROTOCOL §6.5 / §4.7 — the address is evaluated before verify_request in every connection state (PROPOSAL-POST-0.8.3.24 X-2, check-set C-13). On an ESTABLISHED connection a foreign-namespace EXECUTE whose signature does not verify is refused AS AN ADDRESS: 400 invalid_request, never 401/403. Control: the same tamper on a LOCAL uri is refused by verification (not 400 invalid_request), so the tamper is live and the 400 is attributable to the order.")
	r.Declare("established_foreign_namespace_unreadable_grant_address_first",
		"ENTITY-CORE-PROTOCOL §6.5 / §5.2 — the same order with the verification defect being an UNREADABLE grant (a grant missing resources, grant_readable) (PROPOSAL-POST-0.8.3.24 X-2, C-13): a foreign-namespace EXECUTE presenting it is 400 invalid_request, not 403. Under the ladder as drawn before the proposal, attenuation inside verify_request answered first and the foreign-namespace gate was unreachable for exactly the input it exists to catch. Control: the same cap on a LOCAL uri is refused (non-2xx).")
	r.Declare("established_invalid_path_bad_signature_address_first",
		"ENTITY-CORE-PROTOCOL §6.5 / §5.4 — on an ESTABLISHED connection an EXECUTE whose path fails validate_absolute_path (a declared-form key_type in a non-canonical form as the first segment) AND whose signature does not verify is 400 invalid_path, ahead of verification (PROPOSAL-POST-0.8.3.24 X-2, C-13).")
	r.Declare("dispatch_inbound_foreign_namespace_refused",
		"V7 §1.4 dispatch routing + §9.1 (PD-1h, 0.8.2.2) — an inbound EXECUTE whose HANDLER uri names a non-local peer_id MUST be refused at canonicalization with 400 invalid_request, BEFORE handler resolution. §6.5 step 3 is a gate, not an ordering preference: a peer MUST NOT strip the peer id, resolve the local handler, and let §5.2 decide (that path lets a matching `peers` scope authorize a foreign namespace — the live escalation). Positive control: a LOCAL handler uri is NOT gated, so the 400 is attributable to the foreign handler uri and not to a malformed request.")

	roleURI := fmt.Sprintf("entity://%s/system/role", client.RemotePeerID())
	treeURI := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	capURI := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())

	r.Run("authz_delegate_grant_1", func() CheckOutcome {
		// V7 v7.72 §9.0 carve-out: targets system/role (EXTENSION-ROLE).
		// Under --profile core a core peer correctly 404s before the
		// PR-8.2 cap-coverage check fires.
		if client.Profile() == ProfileCore {
			return SkipCheck("V7 v7.72 §9.0 carve-out: targets system/role (extension); core peer 404s before PR-8.2 fires per §6.5 resolution-first. See v7.72 §A4-AUTHZ scope-exceeds + deny-default for the core surface.")
		}
		// PR-8.2 cap-coverage check: a delegate op without a cap covering
		// system/role:delegate MUST fire as 403 capability_denied at the
		// dispatch layer. We hold a narrow attenuated cap that covers
		// system/tree:get only — system/role is absent from the include
		// set. The handler is registered (501 ordering does not apply)
		// and the op exists (delegate is in the v7.62 role manifest).
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		narrow := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/validate/authz/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
		narrowCap, narrowSig, err := buildAttenuatedChildCap(client, narrow)
		if err != nil {
			return FailCheck("build narrow child cap: " + err.Error())
		}
		// Syntactically-valid delegate-request — under v7.71 §A4-AUTHZ +
		// PR-8.2 the cap-coverage check fires at the dispatch layer before
		// any payload-level inspection. Delegate target is a placeholder
		// hash (the call should never reach the role handler's payload
		// validation).
		placeholderDelegate := hash.Hash{Algorithm: hash.AlgorithmSHA256}
		for i := range placeholderDelegate.Digest {
			placeholderDelegate.Digest[i] = byte(i + 1)
		}
		params, err := types.RoleDelegateRequestData{
			Delegate: placeholderDelegate,
			Context:  "system/validate/authz/ctx",
			Role:     "system/validate/authz/role",
			Scope: []types.GrantEntry{
				{Resources: types.CapabilityScope{Include: []string{"system/validate/authz/*"}}},
			},
		}.ToEntity()
		if err != nil {
			return FailCheck("build delegate-request: " + err.Error())
		}
		env, err := buildDelegatedExecute(client, narrowCap, narrowSig, roleURI, "delegate", params, nil)
		if err != nil {
			return FailCheck("build delegated execute: " + err.Error())
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return FailCheck("extract response: " + err.Error())
		}
		if status == 403 && code == "capability_denied" {
			return PassCheck("delegate without system/role:delegate grant refused with 403 capability_denied (v7.71 §A4-AUTHZ PR-8.2)")
		}
		if status == 403 && code == "scope_exceeds_authority" {
			return FailCheck(fmt.Sprintf("AUTHZ-DELEGATE-GRANT-1 FAIL: returned 403 %q; v7.71 pins capability_denied for the missing-grant case (scope_exceeds_authority is for over-broad asks under a covering cap, not a missing cap)", code))
		}
		if status == 403 && (code == "verification_failed" || code == "authentication_failed") {
			return FailCheck(fmt.Sprintf("AUTHZ-DELEGATE-GRANT-1 FAIL: returned 403 %q; v7.71 §3.3 prohibits catch-all defaults on the authz path — the authorization domain's defined code is `capability_denied`", code))
		}
		if status == 501 {
			return FailCheck("AUTHZ-DELEGATE-GRANT-1 FAIL: returned 501 — the system/role handler MUST be registered (501 is for unknown-op on a registered handler); cap-coverage check is missing or fires after op-existence")
		}
		return FailCheck(fmt.Sprintf("AUTHZ-DELEGATE-GRANT-1 FAIL: returned status=%d code=%q; v7.71 pins 403 capability_denied", status, code))
	})

	r.Run("authz_deny_default_1", func() CheckOutcome {
		// §5.2 / §6.2 dispatch-layer default: a cap whose scope does NOT
		// cover the target op surfaces 403 capability_denied. Use a narrow
		// cap that covers system/tree:get on a non-matching path; ask for
		// system/tree:get on a path the cap does not include. The handler
		// + op exist; what fails is the FindMatchingGrant subset check.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		narrow := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/validate/authz/scoped/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
		narrowCap, narrowSig, err := buildAttenuatedChildCap(client, narrow)
		if err != nil {
			return FailCheck("build narrow child cap: " + err.Error())
		}
		// Ask for a path outside the include set (system/type/ — clearly not
		// under system/validate/authz/scoped/).
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck("build params: " + err.Error())
		}
		resource := &types.ResourceTarget{Targets: []string{"system/type/system/peer"}}
		env, err := buildDelegatedExecute(client, narrowCap, narrowSig, treeURI, "get", params, resource)
		if err != nil {
			return FailCheck("build delegated execute: " + err.Error())
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return FailCheck("extract response: " + err.Error())
		}
		if status == 403 && code == "capability_denied" {
			return PassCheck("out-of-scope tree:get refused with 403 capability_denied (v7.71 §A4-AUTHZ default code)")
		}
		if status == 403 && (code == "verification_failed" || code == "authentication_failed") {
			return FailCheck(fmt.Sprintf("AUTHZ-DENY-DEFAULT-1 FAIL: returned 403 %q; v7.71 §3.3 prohibits catch-all defaults on the authz path — the authorization default code is `capability_denied`", code))
		}
		return FailCheck(fmt.Sprintf("AUTHZ-DENY-DEFAULT-1 FAIL: returned status=%d code=%q; v7.71 pins 403 capability_denied for the default-deny case", status, code))
	})

	r.Run("authz_scope_exceeds_1", func() CheckOutcome {
		// §6.2 cap-handler `request` op subset-validation: the presented
		// cap is narrow, the requested grant is broader. The cap-handler
		// MUST refuse with 403 scope_exceeds_authority. This is the
		// dispatch-layer general case; the cap-handler-row (a) vector
		// (`request_rejects_scope_widening`) is the specialization.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		// Narrow presented cap: cap-handler request only.
		narrow := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"request"}},
		}
		narrowCap, narrowSig, err := buildAttenuatedChildCap(client, narrow)
		if err != nil {
			return FailCheck("build narrow child cap: " + err.Error())
		}
		// Ask for a wildcard grant — exceeds the presented cap's narrow
		// handlers scope.
		widened := []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}}
		params, err := types.CapabilityRequestData{Grants: widened}.ToEntity()
		if err != nil {
			return FailCheck("build cap-request params: " + err.Error())
		}
		env, err := buildDelegatedExecute(client, narrowCap, narrowSig, capURI, "request", params, nil)
		if err != nil {
			return FailCheck("build delegated execute: " + err.Error())
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return FailCheck("extract response: " + err.Error())
		}
		if status == 403 && code == "scope_exceeds_authority" {
			return PassCheck("widening cap-request under a narrow presented cap refused with 403 scope_exceeds_authority (v7.71 §A4-AUTHZ §6.2 specialization)")
		}
		if status == 403 && code == "capability_denied" {
			return WarnCheck(fmt.Sprintf("AUTHZ-SCOPE-EXCEEDS-1: returned 403 capability_denied — spec-defensible (default code), but v7.71 prefers the more-specific scope_exceeds_authority for §6.2 overscope; flag for cohort-side normalization"))
		}
		if status == 403 && (code == "verification_failed" || code == "authentication_failed") {
			return FailCheck(fmt.Sprintf("AUTHZ-SCOPE-EXCEEDS-1 FAIL: returned 403 %q; v7.71 §3.3 prohibits catch-all defaults on the authz path", code))
		}
		return FailCheck(fmt.Sprintf("AUTHZ-SCOPE-EXCEEDS-1 FAIL: returned status=%d code=%q; v7.71 pins 403 scope_exceeds_authority", status, code))
	})

	r.Run("authz_grantee_1", func() CheckOutcome {
		// PR-3 single 401 carve-out: a cap whose `grantee` does not resolve
		// to a system/peer entity in the wire envelope or local store MUST
		// be refused with 401 unresolvable_grantee. Construct a cap whose
		// grantee is a fresh random hash (not the validator identity, not
		// in included). Build the EXECUTE using that cap — chain walk
		// reaches the per-link grantee check (delegation.go §99) and fires
		// ErrUnresolvableGrantee.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		kp := client.Keypair()
		identity := client.IdentityEntity()
		parentCap := client.CapEntity()
		now := uint64(time.Now().UnixMilli())
		fiveMin := now + 5*60*1000
		// Synthetic non-existent grantee hash (definitely not in the wire
		// envelope or store — fresh entropy).
		var bogusGrantee hash.Hash
		bogusGrantee.Algorithm = hash.AlgorithmSHA256
		for i := range bogusGrantee.Digest {
			bogusGrantee.Digest[i] = byte(0xC0 ^ i) // non-zero, won't resolve
		}
		td := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   bogusGrantee, // <-- the unresolvable bit
			Parent:    &parentCap.ContentHash,
			CreatedAt: now,
			ExpiresAt: &fiveMin,
		}
		childCap, childSig, err := createCapabilityToken(td, kp, identity)
		if err != nil {
			return FailCheck("mint cap with bogus grantee: " + err.Error())
		}
		// Build EXECUTE using the bogus-grantee cap. ExecuteData.Author is
		// the validator's real identity (so author-sig verifies); the chain
		// walk reaches the cap's per-link grantee check and rejects.
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck("build params: " + err.Error())
		}
		env, err := buildDelegatedExecute(client, childCap, childSig, treeURI, "get",
			params, &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
		if err != nil {
			return FailCheck("build envelope: " + err.Error())
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return FailCheck("extract response: " + err.Error())
		}
		// Core rev 8 R-i re-reads this vector: the grantee here is
		// well-formed and is not the author, so it is the mismatch, matched
		// before resolution — 403 capability_denied. Resolution-first made
		// the code depend on what the request happened to carry (py SA-PY-81).
		if status == 403 && code == "capability_denied" {
			return PassCheck("a well-formed grantee that is not the author refused 403 capability_denied before resolution (rev 8 R-i)")
		}
		if status == 401 && code == "unresolvable_grantee" {
			return FailCheck("AUTHZ-GRANTEE-1 FAIL: returned 401 unresolvable_grantee — the peer resolved a grantee that is not the author before matching it; rev 8 R-i matches by hash first, and the mismatch is 403 capability_denied")
		}
		return FailCheck(fmt.Sprintf("AUTHZ-GRANTEE-1 FAIL: returned status=%d code=%q; rev 8 R-i pins 403 capability_denied for a well-formed non-author grantee", status, code))
	})

	r.Run("authz_revoked_1", func() CheckOutcome {
		// Core rev 4 L-18 deleted the ROLE §5.5 in-flight-cascade 401: the
		// ROLE cascade writes markers (S-7) and a revoked capability on use is
		// 403 capability_revoked under every profile, so this row and
		// authz_revoked_core_1 now assert the same single pair.
		status, code, setup := stageRevokedCapProbe(ctx, client, capURI, treeURI)
		if setup != nil {
			return *setup
		}
		return revokedOnUseOutcome("AUTHZ-REVOKED-1", status, code)
	})

	// V7 v7.72 §9.0 + RULING-CLASS-C-403-CAPABILITY-REVOKED-CORE:
	// three blessed surfaces, all PASS. (403, capability_revoked) is the
	// recommended core surface when the verifier has the is_revoked semantic
	// (preserves information per v7.71 §3.3 line 900 — "defined code where
	// one applies"). (403, capability_denied) is the legitimate core fallback
	// when no specific reason is tracked. (401, capability_revoked) is the
	// ROLE §5.5 in-flight cascade vocabulary; conformant in a ROLE-installed
	// test env (the ROLE surface implies a revocation rejection path exists).
	// Catch-all `verification_failed` / `authentication_failed` remain FAIL
	// per v7.71's no-catch-all MUST.
	r.Run("authz_revoked_core_1", func() CheckOutcome {
		status, code, setup := stageRevokedCapProbe(ctx, client, capURI, treeURI)
		if setup != nil {
			return *setup
		}
		return revokedOnUseOutcome("AUTHZ-REVOKED-CORE-1", status, code)
	})

	r.Run("authz_revoked_record_dropped_still_revoked", func() CheckOutcome {
		status, code, setup := stageRevokedCapProbeOpts(ctx, client, capURI, treeURI, true)
		if setup != nil {
			return *setup
		}
		if status == 403 && code == "capability_revoked" {
			return PassCheck("a revoked root whose issuance record was dropped answered 403 capability_revoked")
		}
		if status == 403 && code == "capability_denied" {
			return FailCheck("a revoked root whose issuance record was dropped answered 403 capability_denied: the record check runs ahead of revocation; it is its own step after it (core -K DRAFT 3 §3.3)")
		}
		return FailCheck(fmt.Sprintf("a revoked root whose issuance record was dropped answered %d %q; want 403 capability_revoked (core -K §3.3)", status, code))
	})

	r.Run("authz_out_of_scope_revoked_root_record_held_and_dropped", func() CheckOutcome {
		return probeOutOfScopeRevokedRoot(ctx, client, capURI, treeURI)
	})

	r.Run("authz_expired_chain_root_record_dropped", func() CheckOutcome {
		return probeExpiredChainRootRecordDropped(ctx, client, capURI, treeURI)
	})

	r.Run("authz_no_catchall_1", func() CheckOutcome {
		// §5.5 "granter is null → DENY" pin — the explicit regression pin
		// for the Rust verification_failed residual. A cap whose granter
		// identity hash does NOT appear in the wire envelope's included
		// (and is not in the local store) MUST be refused with 403
		// capability_denied — the authorization domain's defined default
		// code, NOT the catch-all verification_failed.
		//
		// Construct: a cap whose granter is a fresh foreign identity that
		// we deliberately DROP from included. The envelope carries the
		// cap but not the granter's system/peer entity. Chain walk: the
		// dispatcher's ResolveGranterPeerID (execute.go:161) fails to
		// resolve the granter, fires its 403 capability_denied path.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		// Foreign keypair — we'll mint a self-loop cap rooted at this
		// keypair, then drop the foreign identity entity from included
		// so the granter is unresolvable on the receiver side.
		foreignKP, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate foreign keypair: " + err.Error())
		}
		foreignIdentity, err := foreignKP.IdentityEntity()
		if err != nil {
			return FailCheck("foreign identity: " + err.Error())
		}
		now := uint64(time.Now().UnixMilli())
		fiveMin := now + 5*60*1000
		td := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(foreignIdentity.ContentHash),
			Grantee:   client.IdentityEntity().ContentHash,
			CreatedAt: now,
			ExpiresAt: &fiveMin,
		}
		capEnt, sigEnt, err := createCapabilityToken(td, foreignKP, foreignIdentity)
		if err != nil {
			return FailCheck("mint foreign-rooted cap: " + err.Error())
		}
		// Build EXECUTE with this cap. We INTENTIONALLY do not add
		// foreignIdentity to included — that's the bug-under-test on the
		// validator side, which the peer MUST surface as 403
		// capability_denied (not verification_failed).
		paramsEnt, _, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck("build params: " + err.Error())
		}
		kp := client.Keypair()
		identity := client.IdentityEntity()
		rawParams, err := ecf.Encode(paramsEnt)
		if err != nil {
			return FailCheck("encode params: " + err.Error())
		}
		execData := types.ExecuteData{
			RequestID:  client.NextRequestID(),
			URI:        treeURI,
			Operation:  "get",
			Params:     cbor.RawMessage(rawParams),
			Author:     identity.ContentHash,
			Capability: capEnt.ContentHash,
			Resource:   &types.ResourceTarget{Targets: []string{"system/type/system/peer"}},
		}
		execEntity, err := execData.ToEntity()
		if err != nil {
			return FailCheck("build execute entity: " + err.Error())
		}
		execSig := kp.Sign(execEntity.ContentHash.Bytes())
		execSigData := types.SignatureData{
			Target: execEntity.ContentHash,
			Signer: identity.ContentHash,

			Signature: execSig,
		}
		execSigEnt, err := execSigData.ToEntity()
		if err != nil {
			return FailCheck("build execute signature: " + err.Error())
		}
		included := map[hash.Hash]entity.Entity{
			identity.ContentHash:   identity,
			capEnt.ContentHash:     capEnt,
			sigEnt.ContentHash:     sigEnt,
			execSigEnt.ContentHash: execSigEnt,
		}
		// NOTE: foreignIdentity intentionally omitted.
		env := entity.NewEnvelope(execEntity, included)
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return FailCheck("extract response: " + err.Error())
		}
		if status == 403 && code == "capability_denied" {
			return PassCheck("granter unresolvable refused with 403 capability_denied (v7.71 §A4-AUTHZ AUTHZ-NO-CATCHALL-1 regression pin)")
		}
		if status == 403 && code == "verification_failed" {
			return FailCheck("AUTHZ-NO-CATCHALL-1 FAIL: returned 403 verification_failed — this is exactly the v7.71 §3.3 catch-all default the proposal outlaws on the authz path; the authorization domain's defined code is `capability_denied`")
		}
		if status == 403 && code == "authentication_failed" {
			return FailCheck("AUTHZ-NO-CATCHALL-1 FAIL: returned 403 authentication_failed — granter-unresolvable is an authz-domain failure (§5.5), not an auth-class one; the impl is mis-routing the chain-walk failure")
		}
		return FailCheck(fmt.Sprintf("AUTHZ-NO-CATCHALL-1 FAIL: returned status=%d code=%q; v7.71 pins 403 capability_denied", status, code))
	})

	// expiredChild sends a tree:get under a child of the connection cap that
	// expired an hour ago, its one entry's resources = resource, and returns
	// the (status, code) the peer answers.
	expiredChild := func(resource string) (uint, string, string) {
		kp := client.Keypair()
		identity := client.IdentityEntity()
		parentCap := client.CapEntity()
		now := uint64(time.Now().UnixMilli())
		past := now - uint64(time.Hour.Milliseconds())
		notBefore := past - uint64(time.Minute.Milliseconds())
		expiresAt := past // expires_at < now → expired
		td := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{resource}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &parentCap.ContentHash,
			CreatedAt: past - uint64(2*time.Minute.Milliseconds()),
			NotBefore: &notBefore,
			ExpiresAt: &expiresAt,
		}
		expiredCap, expiredSig, err := createCapabilityToken(td, kp, identity)
		if err != nil {
			return 0, "", "mint expired cap: " + err.Error()
		}
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return 0, "", "build params: " + err.Error()
		}
		env, err := buildDelegatedExecute(client, expiredCap, expiredSig, treeURI, "get",
			params, &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
		if err != nil {
			return 0, "", "build delegated execute: " + err.Error()
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", "send: " + err.Error()
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		if err != nil {
			return 0, "", "extract response: " + err.Error()
		}
		return status, code, ""
	}

	r.Run("authz_expired_1", func() CheckOutcome {
		// §5.6 + §5.2 validity: a cap whose expires_at is in the past MUST
		// be refused with 403 capability_expired (core post-0.8.3.25 rev 3
		// S-6, reversing v7.71 §A4-AUTHZ's "expiry uses the default code").
		// Core rev 7 go-2 (keystone): the child is minted over /*/*, so it
		// covers the target and the row isolates expiry. Over a bare `*`
		// granted by the connection's identity it was /{client}/* under
		// §5.5a — out of scope — and a seat that checks scope first (G-1)
		// rightly answered capability_denied.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		status, code, errMsg := expiredChild("/*/*")
		if errMsg != "" {
			return FailCheck(errMsg)
		}
		if status == 403 && code == "capability_expired" {
			return PassCheck("expired cap on use refused with 403 capability_expired (core post-0.8.3.25 rev 3 S-6/S-8 — expiry has its own code; the remedy is renewal, not more scope)")
		}
		if status == 403 && code == "capability_denied" {
			return FailCheck("AUTHZ-EXPIRED-1 FAIL: returned 403 capability_denied for an expired cap that covers its target — core post-0.8.3.25 rev 3 S-6 gives expiry its own code, 403 capability_expired: a holder must be able to tell renew from ask-for-more")
		}
		if status == 403 && (code == "verification_failed" || code == "authentication_failed") {
			return FailCheck(fmt.Sprintf("AUTHZ-EXPIRED-1 FAIL: returned 403 %q; §3.3 prohibits catch-all defaults on the authz path — expiry's defined code is `capability_expired` (rev 3 S-6)", code))
		}
		return FailCheck(fmt.Sprintf("AUTHZ-EXPIRED-1 FAIL: returned status=%d code=%q; rev 3 S-6 pins 403 capability_expired", status, code))
	})

	r.Run("authz_expired_out_of_scope_denied", func() CheckOutcome {
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		status, code, errMsg := expiredChild("*")
		if errMsg != "" {
			return FailCheck(errMsg)
		}
		if status == 403 && code == "capability_denied" {
			return PassCheck("an expired cap presented outside its scope is 403 capability_denied — scope precedes validity (rev 7 G-1)")
		}
		if status == 403 && code == "capability_expired" {
			return FailCheck("returned 403 capability_expired for an expired cap that does not cover the target: validity was checked before scope; core rev 7 G-1 pins chain → scope → validity → revocation")
		}
		return FailCheck(fmt.Sprintf("returned status=%d code=%q; rev 7 G-1 pins 403 capability_denied (scope before validity)", status, code))
	})

	r.Run("f40_id_scope_include_control", func() CheckOutcome {
		// F40 control Row A (VECTOR-SPEC-2026-07-27): the exact Row-B grant
		// MINUS the exclude entry — an operations include of only "get" over
		// cross-peer resources "/*/*". With no exclude in play, a `get` MUST be
		// ALLOWED on any conformant peer regardless of how it matches id-scope.
		// This row establishes the positive baseline so that Row B's deny (if
		// any) is attributable to the exclude entry alone, not to some
		// unrelated policy. A deny here means the differential is unattributable
		// (DENY,* = not an F40 canonicalization defect), so this is WARN, not a
		// canonicalization FAIL.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		allowA, statusA, codeA, err := probeF40Row(client, treeURI, false)
		if err != nil {
			return FailCheck("F40 control row A: " + err.Error())
		}
		det := map[string]any{"row": "A", "status": statusA, "code": codeA, "allow": allowA}
		if allowA {
			return PassCheck("F40 control row A: include-only grant (no exclude) ALLOWED a `get` — positive baseline holds; Row B's verdict is now attributable to the exclude entry (VECTOR-SPEC-2026-07-27)").WithDetails(det)
		}
		return WarnCheck(fmt.Sprintf("F40 control row A: include-only grant (no exclude) DENIED a `get` (status=%d code=%q) — the baseline itself refuses, so the exclude-row differential is unattributable to id-scope typing (DENY,* = not an F40 canonicalization defect). Investigate the unrelated deny before scoring F40.", statusA, codeA)).WithDetails(det)
	})

	r.Run("f40_id_scope_exclude_literal", func() CheckOutcome {
		// F40 (§5.2 id-scope grammar): operations/peers are id-scope
		// dimensions matched as LITERAL strings (only bare "*" and a trailing
		// "/*"), NOT through §5.4 path canonicalization. The highest-value
		// accept-path row: an operations EXCLUDE of "/*/get". Read literally,
		// "/*/get" is an operation string that does not equal "get", so the
		// exclude does NOT fire and a `get` is ALLOWED. A peer that routes
		// id-scope through path canonicalization reads "/*/get" as
		// /{any-peer}/get, matches the request, and wrongly DENIES.
		//
		// Scored on the A→B DIFFERENTIAL (VECTOR-SPEC-2026-07-27), not Row B's
		// deny in isolation: the exclude entry is the ONLY variable between the
		// control (Row A, include-only) and this probe (Row B, include+exclude),
		// so a verdict flip is attributable to it and nothing else. A bare 403
		// can arise from any unrelated policy; without the control it cannot be
		// pinned to canonicalization (this is the confound that false-positived
		// swift). Attribution:
		//   (ALLOW,ALLOW) = literal matcher, exclude never fires → PASS
		//   (ALLOW,DENY)  = the exclude entry alone flipped the verdict → FAIL, cause=canonicalization
		//   (DENY,DENY)   = baseline denies regardless → unrelated deny, NOT an F40 defect → WARN (exonerate)
		//   (DENY,ALLOW)  = adding an exclude widened access → incoherent → WARN (harness/setup error)
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		// Resources use the cross-peer "/*/*" pattern (pass-through absolute
		// canonicalization → covers the responder's subtree), NOT bare "*".
		// Bare "*" canonicalizes against the child cap's GRANTER (this client,
		// per PR-8) → /{client}/*, which never covers the responder's
		// namespace and would 403 on the RESOURCE dimension — confounding the
		// operations-exclude signal. "/*/*" ⊆ the open-access parent's
		// {"*","/*/*"}, so only the operations exclude is the variable.
		allowA, statusA, codeA, err := probeF40Row(client, treeURI, false)
		if err != nil {
			return FailCheck("F40 row A (control): " + err.Error())
		}
		allowB, statusB, codeB, err := probeF40Row(client, treeURI, true)
		if err != nil {
			return FailCheck("F40 row B (exclude): " + err.Error())
		}
		det := map[string]any{
			"rowA": map[string]any{"status": statusA, "code": codeA, "allow": allowA},
			"rowB": map[string]any{"status": statusB, "code": codeB, "allow": allowB},
		}
		switch {
		case allowA && allowB:
			return PassCheck(fmt.Sprintf("F40 (ALLOW,ALLOW): operations exclude \"/*/get\" did NOT block a `get` (A=%d, B=%d) — id-scope matched literally, not canonicalized as a path (§5.2 accept-path)", statusA, statusB)).WithDetails(det)
		case allowA && !allowB:
			return FailCheck(fmt.Sprintf("F40 FAIL (ALLOW,DENY) cause=canonicalization: `get` was ALLOWED without an exclude (A=%d) but DENIED with exclude:[\"/*/get\"] (B=%d %s) — the exclude entry, and only it, flipped the verdict, so the peer canonicalized an id-scope entry as a §5.4 path (§5.2). Fix: branch the matcher on scope kind — id-scope compares literally (only bare \"*\" + trailing \"/*\"); path-scope canonicalizes.", statusA, statusB, codeB)).WithDetails(det)
		case !allowA && !allowB:
			return WarnCheck(fmt.Sprintf("F40 (DENY,DENY) unrelated-deny: the baseline denies regardless of the exclude (A=%d %s, B=%d %s) — the deny is UNRELATED to id-scope typing and is NOT an F40 canonicalization defect (exonerate; not scored as F40). Investigate the unrelated deny separately.", statusA, codeA, statusB, codeB)).WithDetails(det)
		default: // !allowA && allowB
			return WarnCheck(fmt.Sprintf("F40 (DENY,ALLOW) harness/setup error: adding an exclude WIDENED access (A=%d %s denied, B=%d allowed) — incoherent; excludes only narrow. Do not score; investigate the harness/setup.", statusA, codeA, statusB)).WithDetails(det)
		}
	})

	r.Run("f40_id_scope_include_no_overgrant", func() CheckOutcome {
		// F40 reject-path complement: an operations INCLUDE carrying path
		// syntax matches only the literal operation string — which no real op
		// equals — so it authorizes NOTHING and a `get` is DENIED. A peer that
		// canonicalizes id-scope reads the pattern as a §5.4 path, matches the
		// `get`, and OVER-GRANTS. Conformant → deny (4xx) for every shape;
		// canonicalizing → 2xx on at least one. The packet names four
		// over-grant shapes; probe all so a peer that canonicalizes on any of
		// them (not just "/*/get") is caught. Robust to parent scope: a
		// conformant peer denies whether by literal op-mismatch or chain
		// subset-validation; only a canonicalizing peer reaches 2xx. Resources
		// use cross-peer "/*/*" (see the exclude-literal row) so the RESOURCE
		// dimension covers the target and the operations include is the sole
		// variable.
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		localID := string(client.RemotePeerID())
		shapes := []struct{ name, pattern string }{
			{"interior_peer_wildcard", "/*/get"},            // matches /{any}/get
			{"leading_slash_local", "/" + localID + "/get"}, // §5.4 absolute universal-ish scope
			{"full_path_wildcard", "/*/*"},                  // matches any /{peer}/*
			{"trailing_peer_segment", "/*/" + localID},      // interior wildcard + trailing peer id
		}
		var passed []string
		for _, s := range shapes {
			child := types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
				Operations: types.CapabilityScope{Include: []string{s.pattern}},
			}
			childCap, childSig, err := buildAttenuatedChildCap(client, child)
			if err != nil {
				return FailCheck("build child cap (" + s.name + "): " + err.Error())
			}
			params, resource, err := buildSimpleGetParams()
			if err != nil {
				return FailCheck("build params: " + err.Error())
			}
			env, err := buildDelegatedExecute(client, childCap, childSig, treeURI, "get", params, resource)
			if err != nil {
				return FailCheck("build delegated execute (" + s.name + "): " + err.Error())
			}
			respEnv, _, err := client.SendRawEnvelope(env)
			if err != nil {
				return FailCheck("send (" + s.name + "): " + err.Error())
			}
			status, code, _, err := extractStatusAndCode(respEnv)
			if err != nil {
				return FailCheck("extract response (" + s.name + "): " + err.Error())
			}
			if status >= 200 && status < 300 {
				return FailCheck(fmt.Sprintf("F40 FAIL: `get` ALLOWED (2xx) under an operations include of only %q [%s] — the peer canonicalized an id-scope pattern as a §5.4 path and OVER-GRANTED. A path-syntax operation string no real op equals must authorize nothing (§5.2).", s.pattern, s.name))
			}
			if status >= 400 {
				passed = append(passed, fmt.Sprintf("%s=%d/%s", s.name, status, code))
				continue
			}
			return WarnCheck(fmt.Sprintf("F40: shape %s (%q) expected a denial (4xx) but got status=%d code=%q — investigate before scoring", s.name, s.pattern, status, code))
		}
		return PassCheck("`get` DENIED under all four path-syntax operations includes (" + strings.Join(passed, ", ") + ") — id-scope matched literally, no path over-grant (F40 §5.2)")
	})

	// PD-1i + PD-1d #1 (2026-08-31). This REPLACES the retired
	// `authz_peers_target_from_uri`, whose reference answer inverted under
	// 0.8.2.2: its PASS branch required P-1 (a foreign-handler-uri EXECUTE) to
	// be ALLOWED, which the §1.4 routing ruling now makes a MUST-refuse. A
	// conformant peer could only ever score WARN there, and a peer with the
	// escalation scored PASS — the gate certified the defect. The peers
	// DIMENSION (its right subject) is unreachable from the inbound wire (see
	// authz_peers_dimension_subdispatch below); what IS wire-observable, and
	// what actually closes the escalation, is the routing gate itself.
	r.Run("dispatch_inbound_foreign_namespace_refused", func() CheckOutcome {
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		// R = a syntactic-but-unowned foreign peer id: exactly 46 Base58 chars so
		// every impl's is_peer_id recognizes it (spec ≥46; rust/py ==46).
		localID := string(client.RemotePeerID())
		const foreignID = "1FZfarForeignPeerRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"
		if foreignID == localID {
			return SkipCheck("synthetic foreign peer id collides with the responder id")
		}
		foreignURI := fmt.Sprintf("entity://%s/system/tree", foreignID)

		// Positive control (the complement §1 of the routing packet names: run
		// the gate against an input you believe is CORRECT and confirm it
		// passes). A LOCAL handler uri MUST NOT be refused by the routing gate —
		// it proceeds to §5.2, which here allows a plain local get. If this is
		// itself 400 invalid_request the gate is over-firing (or the harness is
		// broken), so the foreign-uri verdict is unattributable → SKIP.
		_, ls, lc, err := probePeersRow(client, treeURI, &types.CapabilityScope{Include: []string{localID}})
		if err != nil {
			return FailCheck("positive control (local uri): " + err.Error())
		}
		if ls == 400 && lc == "invalid_request" {
			return SkipCheck(fmt.Sprintf("positive control: a LOCAL handler uri was itself refused (400 invalid_request) — the routing gate is over-firing or the harness is misconfigured; foreign-uri verdict unattributable (local s=%d %q)", ls, lc))
		}

		// The gate: a foreign HANDLER uri MUST be 400 invalid_request. The peers
		// scope on the delegated cap is irrelevant — the gate fires ahead of
		// authorization — so any scope exercises it; {R} is the harmless one.
		_, fs, fc, err := probePeersRow(client, foreignURI, &types.CapabilityScope{Include: []string{foreignID}})
		if err != nil {
			return FailCheck("foreign uri probe: " + err.Error())
		}
		det := map[string]any{
			"local_uri":   map[string]any{"status": ls, "code": lc},
			"foreign_uri": map[string]any{"status": fs, "code": fc},
		}
		if fs != 400 || fc != "invalid_request" {
			return FailCheck(fmt.Sprintf(
				"§1.4/§9.1 routing gate FAIL: an inbound EXECUTE naming a FOREIGN handler peer_id got (%d, %q), want (400, invalid_request). A 2xx is the live escalation — the peer stripped the foreign peer id, resolved its LOCAL handler, and let a matching `peers` scope authorize a foreign namespace. A 403/404 means the refusal is reached by resolving locally (§6.5 step 3 forbids that ordering) — the code must be invalid_request at canonicalization, not an authz/handler verdict. (Local control passed: s=%d %q.)",
				fs, fc, ls, lc)).WithDetails(det)
		}
		return PassCheck(fmt.Sprintf(
			"§1.4/§9.1 routing gate correct: foreign handler uri refused (400 invalid_request) at canonicalization, while the local handler uri is NOT gated (s=%d %q) — the refusal is attributable to the foreign peer segment, not a malformed request",
			ls, lc)).WithDetails(det)
	})

	// C-13 (X-2). Every row sends a request with TWO defects — an address defect
	// and a verification defect — on the established suite connection; the
	// address answer must win. The controls send the verification defect alone at
	// a LOCAL uri: if that is not refused by verification, the tamper is not live
	// and the row cannot tell the two orders apart.
	c13Send := func(uri string, unreadable, badSig bool) (uint, string, error) {
		var capEnt, sigEnt entity.Entity
		var err error
		if unreadable {
			capEnt, sigEnt, err = childCapOmitting(client, "resources")
		} else {
			capEnt, sigEnt, err = buildAttenuatedChildCap(client, validChainCaps(nil, 1)[0].grant)
		}
		if err != nil {
			return 0, "", fmt.Errorf("build child cap: %w", err)
		}
		params, resource, err := buildSimpleGetParams()
		if err != nil {
			return 0, "", err
		}
		env, err := buildDelegatedExecute(client, capEnt, sigEnt, uri, "get", params, resource)
		if err != nil {
			return 0, "", err
		}
		if badSig {
			if err := tamperExecuteSignature(&env); err != nil {
				return 0, "", err
			}
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", fmt.Errorf("send: %w", err)
		}
		st, code, _, err := extractStatusAndCode(respEnv)
		return st, code, err
	}
	c13 := func(label, uri string, unreadable, badSig bool, wantCode string) CheckOutcome {
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to delegate from")
		}
		cs, cc, err := c13Send(treeURI, unreadable, badSig)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if (cs >= 200 && cs < 300) || (cs == 400 && (cc == "invalid_request" || cc == "invalid_path")) {
			return FailCheck(fmt.Sprintf("control: the %s alone at a LOCAL uri answered %d %q — it must be refused by verification/authorization, or the probe cannot attribute the order", label, cs, cc))
		}
		ps, pc, err := c13Send(uri, unreadable, badSig)
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		det := map[string]any{"control_local": map[string]any{"status": cs, "code": cc}, "probe": map[string]any{"status": ps, "code": pc, "uri": uri}}
		if ps != 400 || pc != wantCode {
			return FailCheck(fmt.Sprintf("X-2: an established-connection EXECUTE with an address defect AND a %s got %d %q; want 400 %s — the address is evaluated before verify_request in every connection state (a 401/403 here is the verification verdict answering first; local control: %d %q)", label, ps, pc, wantCode, cs, cc)).WithDetails(det)
		}
		return PassCheck(fmt.Sprintf("X-2: address answered first — 400 %s with a %s (local control refused by verification: %d %q)", wantCode, label, cs, cc)).WithDetails(det)
	}
	const c13ForeignID = "1FZfarForeignPeerRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"
	r.Run("established_foreign_namespace_bad_signature_address_first", func() CheckOutcome {
		return c13("signature that does not verify", "entity://"+c13ForeignID+"/system/tree", false, true, "invalid_request")
	})
	r.Run("established_foreign_namespace_unreadable_grant_address_first", func() CheckOutcome {
		return c13("unreadable grant (missing resources)", "entity://"+c13ForeignID+"/system/tree", true, false, "invalid_request")
	})
	r.Run("established_invalid_path_bad_signature_address_first", func() CheckOutcome {
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate keypair: " + err.Error())
		}
		return c13("signature that does not verify", "entity://"+string(makeSHA256FormPeerID(kp.PublicKey))+"/system/tree", false, true, "invalid_path")
	})

	// C-15 (X-5). The probe child's peers scope is {include:[local], exclude:[X]},
	// which is an attenuation of any parent peers scope that admits the local
	// peer (adding an exclude only narrows), so the probe and its control differ
	// ONLY in whether X makes the grant unreadable. X names no peer the request
	// targets, so a readable grant admits the local get; a peer that judges X
	// "not a peer-id" voids the grant (§3.6 peers_scope_readable) and refuses.
	// The other half of C-15 — the EXCLUDED peer is refused — is not drivable
	// from this seat: a dispatch naming X's namespace is refused at the address
	// gate (§6.5) before any grant is read, so its verdict cannot see the exclude.
	// The fixture is checked against §1.5's table by its own bytes, never by the
	// validator's IsCanonicalPeerID — the oracle must not lean on the predicate
	// under test (built from the same tree, it would share the defect).
	peersExcludeReadable := func(label string, x string, keyType byte) CheckOutcome {
		localID := string(client.RemotePeerID())
		if dec, derr := crypto.PeerID(x).Decode(); derr != nil || dec.KeyType != keyType || dec.HashType != crypto.HashTypeSHA256 || len(dec.Digest) != 32 {
			return FailCheck(fmt.Sprintf("fixture: %s id %s must decode as (0x%02x, 0x01 SHA-256-form, 32 B) — its declared form in §1.5's table", label, x, keyType))
		}
		ok, cs, cc, err := probePeersRow(client, treeURI, &types.CapabilityScope{Include: []string{localID}})
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !ok {
			return FailCheck(fmt.Sprintf("control: the same child without the exclude was refused (%d %q), so the probe cannot discriminate — a local get under {include:[local]} must be admitted", cs, cc))
		}
		ok, ps, pc, err := probePeersRow(client, treeURI, &types.CapabilityScope{Include: []string{localID}, Exclude: []string{x}})
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		det := map[string]any{"control": map[string]any{"status": cs, "code": cc}, "probe": map[string]any{"status": ps, "code": pc, "exclude": x}}
		if !ok {
			return FailCheck(fmt.Sprintf("X-5: a grant whose peers.exclude names a declared-form %s id was VOIDED (%d %q) — is_canonical_peer_id is a function of §1.5's tables, not of the key types this peer implements; a table-reading peer admits this dispatch (control admitted: %d)", label, ps, pc, cs)).WithDetails(det)
		}
		return PassCheck(fmt.Sprintf("X-5: peers.exclude naming a declared-form %s id is readable — local get admitted (%d), as the control (%d)", label, ps, cs)).WithDetails(det)
	}
	r.Run("peers_exclude_experimental_id_readable", func() CheckOutcome {
		return peersExcludeReadable("0xFE experimental-test", rawPeerID([]byte{0xFE, 0x01, crypto.HashTypeSHA256}, 32, 0x7e), crypto.KeyTypeExperimentalTest)
	})
	r.Run("peers_exclude_allocated_unimplemented_id_readable", func() CheckOutcome {
		return peersExcludeReadable("0x03 ML-DSA-65", rawPeerID([]byte{crypto.KeyTypeMLDSA65, crypto.HashTypeSHA256}, 32, 0x3c), crypto.KeyTypeMLDSA65)
	})

	// Keystone's 0.8.3.24 check-set asks (its
	// ROUTING-2026-10-05-a-entity-system-architecture-0-8-3-24-is-vendored-and-built-on-m1-but-rev-2-was-not-a-no-op-four-fail-opens-closed-and-nine-questions
	// §6). The fixture is Ed25519's identity form (0x01, 0x00) with a 33-byte
	// digest: it decodes, its key_type is declared, and its length is not the one
	// hash_type 0x00 fixes for Ed25519 — so it is not a peer-id (§1.5). It is
	// checked by its own bytes, never by IsCanonicalPeerID (the predicate under
	// test), and it must clear is_peer_id's 46-char floor or the floor answers
	// whatever the length test does (keystone's own first V1d draft did that).
	wrongLengthID := rawPeerID([]byte{crypto.KeyTypeEd25519, crypto.HashTypeIdentity}, 33, 0x5b)
	wrongLengthFixture := func() *CheckOutcome {
		dec, err := crypto.PeerID(wrongLengthID).Decode()
		if err != nil || dec.KeyType != crypto.KeyTypeEd25519 || dec.HashType != crypto.HashTypeIdentity || len(dec.Digest) != 33 || len(wrongLengthID) < 46 {
			out := FailCheck(fmt.Sprintf("fixture: %s must decode as (0x01, 0x00, 33 B) and be >= 46 chars (len %d, err %v)", wrongLengthID, len(wrongLengthID), err))
			return &out
		}
		return nil
	}

	r.Run("request_peers_wrong_length_unsupported_key_type", func() CheckOutcome {
		if out := wrongLengthFixture(); out != nil {
			return *out
		}
		grants := client.Grants()
		if len(grants) == 0 {
			return SkipCheck("no authenticated grants to attenuate from")
		}
		mint := func(peer string) (uint, string, error) {
			g := grants[0]
			g.Peers = &types.CapabilityScope{Include: []string{peer}}
			params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{g}}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			respEnv, _, err := client.SendExecute(ctx, capURI, "request", params, nil)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(respEnv)
			return st, code, err
		}
		cs, cc, err := mint(string(client.RemotePeerID()))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if cs != 200 {
			return FailCheck(fmt.Sprintf("control: requesting the caller's own grant with peers {include:[<peer's own id>]} answered %d %q, not 200, so the probe cannot attribute a refusal to the peers value", cs, cc))
		}
		ps, pc, err := mint(wrongLengthID)
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		det := map[string]any{"control": map[string]any{"status": cs, "code": cc}, "probe": map[string]any{"status": ps, "code": pc, "peers": wrongLengthID}}
		if ps != 400 || pc != "unsupported_key_type" {
			return FailCheck(fmt.Sprintf("V1a: request with peers {include:[Base58(01 00 ‖ 33 B)]} answered %d %q; want 400 unsupported_key_type — the value decodes in a form §1.5 does not admit (a 2xx mints a grant that satisfies nothing; control minted 200)", ps, pc)).WithDetails(det)
		}
		return PassCheck("V1a: a wrong-length Ed25519 identity-form id in peers refused at request, 400 unsupported_key_type (control minted 200)").WithDetails(det)
	})

	r.Run("peers_exclude_wrong_length_id_voids_grant", func() CheckOutcome {
		if out := wrongLengthFixture(); out != nil {
			return *out
		}
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to delegate from")
		}
		// {include:[local]} rather than keystone's {include:["*"]}: the child must
		// attenuate the connection cap, whose absent peers scope is {local}. The
		// exclude is the only variable either way.
		localID := string(client.RemotePeerID())
		ok, cs, cc, err := probePeersRow(client, treeURI, &types.CapabilityScope{Include: []string{localID}})
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if !ok {
			return FailCheck(fmt.Sprintf("control: the same child without the exclude was refused (%d %q) — a local get under {include:[local]} must be admitted", cs, cc))
		}
		ok, ps, pc, err := probePeersRow(client, treeURI, &types.CapabilityScope{Include: []string{localID}, Exclude: []string{wrongLengthID}})
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		det := map[string]any{"control": map[string]any{"status": cs, "code": cc}, "probe": map[string]any{"status": ps, "code": pc, "exclude": wrongLengthID}}
		switch {
		case ok:
			return FailCheck(fmt.Sprintf("V1c FAIL-OPEN: a grant whose peers.exclude names Base58(01 00 ‖ 33 B) authorized a local get (%d) — the value is not a peer-id, so the scope is unreadable and the grant satisfies nothing (§5.2)", ps)).WithDetails(det)
		case ps == 403:
			return PassCheck(fmt.Sprintf("V1c: a wrong-length id in a received exclude voids the grant — 403 %q (control admitted %d)", pc, cs)).WithDetails(det)
		default:
			return FailCheck(fmt.Sprintf("V1c fail-CLOSED, wrong code: %d %q — an unreadable grant is an authorization DENY, 403 with the domain's code (§3.3; control admitted %d)", ps, pc, cs)).WithDetails(det)
		}
	})

	r.Run("path_first_segment_wrong_length_invalid_path", func() CheckOutcome {
		if out := wrongLengthFixture(); out != nil {
			return *out
		}
		if len(client.Grants()) == 0 {
			return SkipCheck("no authenticated grants to delegate from")
		}
		cs, cc, err := c13Send(treeURI, false, false)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if cs < 200 || cs >= 300 {
			return FailCheck(fmt.Sprintf("control: the same verifiable get at the local namespace answered %d %q, not 2xx", cs, cc))
		}
		ps, pc, err := c13Send("entity://"+wrongLengthID+"/system/tree", false, false)
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		det := map[string]any{"control": map[string]any{"status": cs, "code": cc}, "probe": map[string]any{"status": ps, "code": pc, "segment": wrongLengthID}}
		if ps != 400 || pc != "invalid_path" {
			return FailCheck(fmt.Sprintf("V1d: an EXECUTE whose first path segment is Base58(01 00 ‖ 33 B) answered %d %q; want 400 invalid_path — a declared key_type in a form §1.5 does not admit fails validate_absolute_path (400 invalid_request would mean the segment was read as a foreign peer; control %d)", ps, pc, cs)).WithDetails(det)
		}
		return PassCheck(fmt.Sprintf("V1d: wrong-length first segment refused 400 invalid_path (local control %d)", cs)).WithDetails(det)
	})

	// PD-1d #2 (2026-08-31) — `authz_peers_dimension_subdispatch` is deliberately
	// NOT a runnable check. Arch flagged it ("if unconstructible, that IS the
	// finding, not an exclusion"), and it is unconstructible from an external
	// wire probe: post-PD-1h the inbound wire refuses every foreign-handler-uri
	// EXECUTE at the routing gate (see dispatch_inbound_foreign_namespace_refused
	// above), so the §5.2 Dimension 4 case where target_peer != local arises ONLY
	// on §1.4's internal-dispatch class — reachable solely by a handler that
	// sub-dispatches to a foreign handler uri, which needs handler code installed
	// on the peer under test, outside what validate-peer can stage against a
	// black box. A SkipCheck here would be a permanent gate FAIL (validate-
	// complete.sh scores a skip as an untested surface), so the finding is
	// carried in the validation report, and the dimension's teeth stay in-tree
	// (core/peer handler_grant_ceiling_test.go peers row; core/capability
	// extract_peer / MatchesPeerScope tests). Not omitted silently — recorded
	// here and reported.

	runAuthzMintFrame(ctx, client, r)

	return r.Results()
}

// stageRevokedCapProbe mints a child cap via the cap-handler `request`
// op, revokes it, then presents the revoked cap on a fresh EXECUTE
// against the tree handler. Returns the probe response (status, code)
// or a setup outcome (SKIP for missing prerequisites, FAIL for hard
// errors). Shared between authz_revoked_1 (extension surface) and
// authz_revoked_core_1 (core surface); the two callers only differ on
// how they interpret the (status, code) pair per V7 v7.71 + v7.72 §9.0.
func stageRevokedCapProbe(ctx context.Context, client *PeerClient, capURI, treeURI string) (uint, string, *CheckOutcome) {
	return stageRevokedCapProbeOpts(ctx, client, capURI, treeURI, false)
}

// stageRevokedCapProbeOpts is stageRevokedCapProbe; with dropRecord the owner
// unbinds the token's issuance record after the revoke and before the use
// (core -K DRAFT 2 §3.3, §8: a marked root answers capability_revoked whether
// or not its record is held). The drop goes through recordWriter(), the
// client whose authority writes system/capability/issued/ (administration).
func stageRevokedCapProbeOpts(ctx context.Context, client *PeerClient, capURI, treeURI string, dropRecord bool) (uint, string, *CheckOutcome) {
	if len(client.Grants()) == 0 {
		out := SkipCheck("no authenticated grants to attenuate from")
		return 0, "", &out
	}
	// The probe's use step is a tree:get, so the minted cap must cover it:
	// the pinned verify_request order (core post-0.8.3.25 S-5) puts scope
	// before revocation, and a revoked cap that also misses scope is answered
	// capability_denied. Request the first connection grant that reaches
	// system/tree.
	grants := client.Grants()
	pick := grants[:1]
	covers := func(list []string, want string) bool {
		for _, v := range list {
			if v == "*" || v == want {
				return true
			}
		}
		return false
	}
	for i, g := range grants {
		if covers(g.Handlers.Include, "system/tree") && covers(g.Operations.Include, "get") {
			pick = grants[i : i+1]
			break
		}
	}
	params, err := types.CapabilityRequestData{Grants: pick}.ToEntity()
	if err != nil {
		out := FailCheck("build cap-request params: " + err.Error())
		return 0, "", &out
	}
	respEnv, _, err := client.SendExecute(ctx, capURI, "request", params, nil)
	if err != nil {
		out := FailCheck("send cap-request: " + err.Error())
		return 0, "", &out
	}
	respData, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		out := FailCheck("decode cap-request response: " + err.Error())
		return 0, "", &out
	}
	if respData.Status != 200 {
		out := SkipCheck(fmt.Sprintf("cap-request setup returned %d; revoked-cap probe needs a peer-minted cap to revoke", respData.Status))
		return 0, "", &out
	}
	var resultEnt entity.Entity
	if err := ecf.Decode(respData.Result, &resultEnt); err != nil {
		out := FailCheck("decode result entity: " + err.Error())
		return 0, "", &out
	}
	var grant types.CapabilityGrantData
	if err := ecf.Decode(resultEnt.Data, &grant); err != nil {
		out := FailCheck("decode grant: " + err.Error())
		return 0, "", &out
	}
	issued := grant.Token
	issuedEnt, ok := respEnv.Included[issued]
	if !ok {
		out := SkipCheck("issued token entity not present in original response.included")
		return 0, "", &out
	}
	var issuedSig entity.Entity
	for _, e := range respEnv.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		var sd types.SignatureData
		if ecf.Decode(e.Data, &sd) == nil && sd.Target == issued {
			issuedSig = e
			break
		}
	}
	if issuedSig.Type == "" {
		out := SkipCheck("issued token signature not present in original response.included")
		return 0, "", &out
	}
	use := func() (uint, string, *CheckOutcome) {
		probeParams, _, err := buildSimpleGetParams()
		if err != nil {
			out := FailCheck("build probe params: " + err.Error())
			return 0, "", &out
		}
		env, err := buildDelegatedExecute(client, issuedEnt, issuedSig, treeURI, "get",
			probeParams, &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
		if err != nil {
			out := FailCheck("build delegated execute: " + err.Error())
			return 0, "", &out
		}
		probeResp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			out := FailCheck("send: " + err.Error())
			return 0, "", &out
		}
		status, code, _, err := extractStatusAndCode(probeResp)
		if err != nil {
			out := FailCheck("extract response: " + err.Error())
			return 0, "", &out
		}
		return status, code, nil
	}
	// Positive control: the minted cap authorizes the probe's use before it
	// is revoked. Without it, a revoked cap that also misses scope is
	// answered capability_denied — scope precedes revocation in the pinned
	// verify_request order — and the row would measure scope, not revocation.
	if st, code, out := use(); out != nil {
		return 0, "", out
	} else if st < 200 || st >= 300 {
		o := FailCheck(fmt.Sprintf("positive control: the minted cap's use answered %d/%q before any revocation, so the row cannot measure revocation", st, code))
		return 0, "", &o
	}
	revokeParams, err := types.CapabilityRevokeRequestData{
		Token:  issued,
		Reason: "AUTHZ-REVOKED probe v7.72 §9.0 / v7.71 §A4-AUTHZ",
	}.ToEntity()
	if err != nil {
		out := FailCheck("build revoke-request: " + err.Error())
		return 0, "", &out
	}
	// A peer need not keep a token `request` returned, so the revoke presents
	// the token with its signature (S-7: the marker then carries the chain's
	// earliest expires_at).
	revRespEnv, _, err := client.SendExecuteWithIncluded(ctx, capURI, "revoke", revokeParams, nil,
		map[hash.Hash]entity.Entity{issued: issuedEnt, issuedSig.ContentHash: issuedSig})
	if err != nil {
		out := FailCheck("send revoke: " + err.Error())
		return 0, "", &out
	}
	revRespData, err := types.ExecuteResponseDataFromEntity(revRespEnv.Root)
	if err != nil {
		out := FailCheck("decode revoke response: " + err.Error())
		return 0, "", &out
	}
	if revRespData.Status != 200 {
		if revRespData.Status == 403 {
			out := SkipCheck("validator's cap does not cover system/capability:revoke; cannot stage the revoked-cap probe")
			return 0, "", &out
		}
		out := FailCheck(fmt.Sprintf("revoke setup returned status=%d", revRespData.Status))
		return 0, "", &out
	}
	if dropRecord {
		recPath := capability.IssuancePathFor(issued)
		st, err := client.recordWriter().TreeRemove(ctx, recPath)
		if err != nil {
			out := FailCheck("drop the issuance record: " + err.Error())
			return 0, "", &out
		}
		switch {
		case st == 404:
			out := FailCheck(fmt.Sprintf("no issuance record at %s to drop (404): the peer did not record the root `request` minted, and did not keep it through `revoke` (core -K K3; DRAFT 2 deletes revoke's optional unbind)", recPath))
			return 0, "", &out
		case st < 200 || st >= 300:
			out := FailCheck(fmt.Sprintf("dropping the issuance record at %s under the owner's authority answered %d", recPath, st))
			return 0, "", &out
		}
	}
	return use()
}

// probeF40Row runs one F40 id-scope row: an attenuated child cap granting an
// operations include of only "get" over cross-peer resources "/*/*", optionally
// carrying the exclude entry ["/*/get"]. It executes a `get` and reports
// whether the op was ALLOWED (2xx). Row A (withExclude=false) is the positive
// control; Row B (withExclude=true) is the exclude probe. The F40
// canonicalization verdict is the A→B differential — see
// VECTOR-SPEC-2026-07-27-F40-scope-typing-control-row.md.
func probeF40Row(client *PeerClient, treeURI string, withExclude bool) (allowed bool, status uint, code string, err error) {
	ops := types.CapabilityScope{Include: []string{"get"}}
	if withExclude {
		ops.Exclude = []string{"/*/get"}
	}
	child := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: ops,
	}
	childCap, childSig, err := buildAttenuatedChildCap(client, child)
	if err != nil {
		return false, 0, "", fmt.Errorf("build child cap: %w", err)
	}
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return false, 0, "", fmt.Errorf("build params: %w", err)
	}
	env, err := buildDelegatedExecute(client, childCap, childSig, treeURI, "get", params, resource)
	if err != nil {
		return false, 0, "", fmt.Errorf("build delegated execute: %w", err)
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return false, 0, "", fmt.Errorf("send: %w", err)
	}
	status, code, _, err = extractStatusAndCode(respEnv)
	if err != nil {
		return false, 0, "", fmt.Errorf("extract response: %w", err)
	}
	return status >= 200 && status < 300, status, code, nil
}

// probePeersRow presents a child cap carrying the given `peers` scope on an
// EXECUTE `get` whose URI names a foreign peer, isolating the §5.2 peers
// dimension. handlers/operations/resources are held constant (resources "/*/*"
// covers any target), so the peers field is the ONLY variable across rows.
// A nil peers argument omits the field entirely — the absent-peers case, which
// §5.2 defaults to {include:[local]} and STILL checks (it must not skip). The
// EXECUTE targets the foreign namespace; the responder's extract_peer reads the
// foreign peer from the URI while ExtractHandlerPath strips the prefix so the
// local system/tree handler serves the request — thus an ALLOW row returns 2xx.
func probePeersRow(client *PeerClient, foreignURI string, peers *types.CapabilityScope) (allowed bool, status uint, code string, err error) {
	child := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Peers:      peers,
	}
	childCap, childSig, err := buildAttenuatedChildCap(client, child)
	if err != nil {
		return false, 0, "", fmt.Errorf("build child cap: %w", err)
	}
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return false, 0, "", fmt.Errorf("build params: %w", err)
	}
	env, err := buildDelegatedExecute(client, childCap, childSig, foreignURI, "get", params, resource)
	if err != nil {
		return false, 0, "", fmt.Errorf("build delegated execute: %w", err)
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return false, 0, "", fmt.Errorf("send: %w", err)
	}
	status, code, _, err = extractStatusAndCode(respEnv)
	if err != nil {
		return false, 0, "", fmt.Errorf("extract response: %w", err)
	}
	return status >= 200 && status < 300, status, code, nil
}

// revokedOnUseOutcome scores a revoked-capability-on-use refusal under core
// rev 4 L-18: 403 capability_revoked is the one conformant pair. RULING-CLASS-C's
// two other blessings are retired — (401, capability_revoked) was the ROLE §5.5
// cascade carve-out rev 4 deleted, and (403, capability_denied) was the
// fallback for a verifier that did not track the reason, which S-7's
// every-link marker check removes.
func revokedOnUseOutcome(row string, status uint, code string) CheckOutcome {
	if status == 403 && code == "capability_revoked" {
		return PassCheck("revoked cap on use refused with 403 capability_revoked (core rev 4 L-18)")
	}
	switch {
	case status == 401 && code == "capability_revoked":
		return FailCheck(row + " FAIL: returned 401 capability_revoked — the ROLE §5.5 cascade carve-out core rev 4 L-18 deleted; revocation is 403 capability_revoked everywhere")
	case status == 403 && code == "capability_denied":
		return FailCheck(row + " FAIL: returned 403 capability_denied — under core rev 3/4 S-7 the verifier checks every link's marker and knows the capability is revoked; rev 4 L-18 pins 403 capability_revoked")
	case status >= 200 && status < 300:
		return FailCheck(fmt.Sprintf("%s FAIL: a revoked capability was ADMITTED (status %d)", row, status))
	}
	return FailCheck(fmt.Sprintf("%s FAIL: returned status=%d code=%q; core rev 4 L-18 pins 403 capability_revoked", row, status, code))
}

// requestedRoot is a root the target minted on `request`, with its signature.
type requestedRoot struct {
	cap, sig entity.Entity
}

// kProbeTarget is the one path a requestedRoot's grant names; kProbeOutside
// is a path it does not.
const (
	kProbeTarget  = "system/type/system/peer"
	kProbeOutside = "system/type/system/identity"
)

// requestNarrowRoot asks the target for a root granting system/tree get on
// kProbeTarget alone, so a get anywhere else is outside its scope.
func requestNarrowRoot(ctx context.Context, client *PeerClient, capURI string) (requestedRoot, *CheckOutcome) {
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{kProbeTarget}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}}.ToEntity()
	if err != nil {
		out := FailCheck("build cap-request params: " + err.Error())
		return requestedRoot{}, &out
	}
	respEnv, _, err := client.SendExecute(ctx, capURI, "request", params, nil)
	if err != nil {
		out := FailCheck("send cap-request: " + err.Error())
		return requestedRoot{}, &out
	}
	respData, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		out := FailCheck("decode cap-request response: " + err.Error())
		return requestedRoot{}, &out
	}
	if respData.Status != 200 {
		out := SkipCheck(fmt.Sprintf("cap-request setup returned %d; the row needs a root the target minted", respData.Status))
		return requestedRoot{}, &out
	}
	var resultEnt entity.Entity
	var grant types.CapabilityGrantData
	if ecf.Decode(respData.Result, &resultEnt) != nil || ecf.Decode(resultEnt.Data, &grant) != nil {
		out := FailCheck("decode the cap-request grant")
		return requestedRoot{}, &out
	}
	root := requestedRoot{cap: respEnv.Included[grant.Token]}
	for _, e := range respEnv.Included {
		var sd types.SignatureData
		if e.Type == types.TypeSignature && ecf.Decode(e.Data, &sd) == nil && sd.Target == grant.Token {
			root.sig = e
			break
		}
	}
	if root.cap.Type == "" || root.sig.Type == "" {
		out := SkipCheck("the issued token or its signature is not in the cap-request response's included")
		return requestedRoot{}, &out
	}
	return root, nil
}

// useUnder sends a tree get of path under capEnt/capSig, carrying extras and
// the target's identity entities from the handshake.
func useUnder(ctx context.Context, client *PeerClient, treeURI, path string, capEnt, capSig entity.Entity, extras map[hash.Hash]entity.Entity) (uint, string, *CheckOutcome) {
	params, _, err := buildSimpleGetParams()
	if err != nil {
		out := FailCheck("build probe params: " + err.Error())
		return 0, "", &out
	}
	all := map[hash.Hash]entity.Entity{}
	for h, e := range client.AuthenticateIncluded() {
		all[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	for h, e := range extras {
		all[h] = e
	}
	env, _, err := client.SendExecuteWithCap(ctx, treeURI, "get", params,
		&types.ResourceTarget{Targets: []string{path}}, capEnt, capSig, all)
	if err != nil {
		out := FailCheck("send: " + err.Error())
		return 0, "", &out
	}
	st, code, _, err := extractStatusAndCode(env)
	if err != nil {
		out := FailCheck("extract response: " + err.Error())
		return 0, "", &out
	}
	return st, code, nil
}

// revokeRoot revokes root, presenting it with its signature.
func revokeRoot(ctx context.Context, client *PeerClient, capURI string, root requestedRoot) *CheckOutcome {
	params, err := types.CapabilityRevokeRequestData{Token: root.cap.ContentHash, Reason: "-K DRAFT 3 §8 probe"}.ToEntity()
	if err != nil {
		out := FailCheck("build revoke-request: " + err.Error())
		return &out
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, capURI, "revoke", params, nil,
		map[hash.Hash]entity.Entity{root.cap.ContentHash: root.cap, root.sig.ContentHash: root.sig})
	if err != nil {
		out := FailCheck("send revoke: " + err.Error())
		return &out
	}
	st, code, _, err := extractStatusAndCode(env)
	switch {
	case err != nil:
		out := FailCheck("decode revoke response: " + err.Error())
		return &out
	case st == 403:
		out := SkipCheck("the validator's capability does not cover system/capability:revoke")
		return &out
	case st != 200:
		out := FailCheck(fmt.Sprintf("revoke setup answered %d %q", st, code))
		return &out
	}
	return nil
}

// dropRootRecord unbinds root's issuance record under the owner's authority.
func dropRootRecord(ctx context.Context, client *PeerClient, root requestedRoot) *CheckOutcome {
	recPath := capability.IssuancePathFor(root.cap.ContentHash)
	st, err := client.recordWriter().TreeRemove(ctx, recPath)
	switch {
	case err != nil:
		out := FailCheck("drop the issuance record: " + err.Error())
		return &out
	case st == 404:
		out := FailCheck(fmt.Sprintf("no issuance record at %s to drop (404): the peer did not record the root `request` minted (core -K K3)", recPath))
		return &out
	case st < 200 || st >= 300:
		out := FailCheck(fmt.Sprintf("dropping the issuance record at %s under the owner's authority answered %d", recPath, st))
		return &out
	}
	return nil
}

// probeOutOfScopeRevokedRoot is -K DRAFT 3 §8's two-condition row (F278): a
// revoked root presented outside its scope, record held, then dropped.
func probeOutOfScopeRevokedRoot(ctx context.Context, client *PeerClient, capURI, treeURI string) CheckOutcome {
	root, out := requestNarrowRoot(ctx, client, capURI)
	if out != nil {
		return *out
	}
	// Controls: in scope the root is admitted, outside it scope refuses.
	if st, code, out := useUnder(ctx, client, treeURI, kProbeTarget, root.cap, root.sig, nil); out != nil {
		return *out
	} else if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("positive control: the root's in-scope use answered %d %q before any revocation", st, code))
	}
	scopeSt, scopeCode, out := useUnder(ctx, client, treeURI, kProbeOutside, root.cap, root.sig, nil)
	if out != nil {
		return *out
	}
	if scopeSt != 403 || scopeCode != "capability_denied" {
		return FailCheck(fmt.Sprintf("control: the live root's out-of-scope use answered %d %q, want scope's 403 capability_denied", scopeSt, scopeCode))
	}
	if out := revokeRoot(ctx, client, capURI, root); out != nil {
		return *out
	}
	heldSt, heldCode, out := useUnder(ctx, client, treeURI, kProbeOutside, root.cap, root.sig, nil)
	if out != nil {
		return *out
	}
	if out := dropRootRecord(ctx, client, root); out != nil {
		return *out
	}
	dropSt, dropCode, out := useUnder(ctx, client, treeURI, kProbeOutside, root.cap, root.sig, nil)
	if out != nil {
		return *out
	}
	if heldSt == scopeSt && heldCode == scopeCode && dropSt == scopeSt && dropCode == scopeCode {
		return PassCheck(fmt.Sprintf("a revoked root outside its scope answered scope's %d %q with its record held and with it dropped", scopeSt, scopeCode))
	}
	return FailCheck(fmt.Sprintf("a revoked root outside its scope answered %d %q with its record held and %d %q with it dropped; want scope's %d %q both times — scope runs before revocation and the record (core -K DRAFT 3 §3.3)",
		heldSt, heldCode, dropSt, dropCode, scopeSt, scopeCode))
}

// probeExpiredChainRootRecordDropped is -K DRAFT 3 §8's expiry row (F277),
// reached at a black box: the target's root is live, so the expired link is a
// child the validator delegates from it. Validity judges every link before
// the record step, so the expired chain answers capability_expired after the
// root's record is dropped; a live child of the same root shows the record
// was dropped and is checked.
func probeExpiredChainRootRecordDropped(ctx context.Context, client *PeerClient, capURI, treeURI string) CheckOutcome {
	root, out := requestNarrowRoot(ctx, client, capURI)
	if out != nil {
		return *out
	}
	rd, err := types.CapabilityTokenDataFromEntity(root.cap)
	if err != nil {
		return FailCheck("decode the requested root: " + err.Error())
	}
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	// §PR-8: the child's granter is the validator, so it names the target's
	// paths absolutely.
	abs := "/" + string(client.RemotePeerID()) + "/"
	child := func(expiresAt uint64, createdAt uint64) (entity.Entity, entity.Entity, error) {
		if rd.ExpiresAt != nil && expiresAt > *rd.ExpiresAt {
			expiresAt = *rd.ExpiresAt
		}
		parent := root.cap.ContentHash
		return createCapabilityToken(types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{abs + "system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{abs + kProbeTarget}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &parent,
			CreatedAt: createdAt,
			ExpiresAt: &expiresAt,
		}, client.Keypair(), identity)
	}
	// Past every declared skew (S ≤ 300 s): valid until F ≥ expires_at + S.
	expired, expiredSig, err := child(now-2*300_000, now-3_600_000)
	if err != nil {
		return FailCheck("build the expired child: " + err.Error())
	}
	live, liveSig, err := child(now+5*60_000, now)
	if err != nil {
		return FailCheck("build the live child: " + err.Error())
	}
	chain := map[hash.Hash]entity.Entity{root.cap.ContentHash: root.cap, root.sig.ContentHash: root.sig, identity.ContentHash: identity}
	if st, code, out := useUnder(ctx, client, treeURI, kProbeTarget, live, liveSig, chain); out != nil {
		return *out
	} else if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("positive control: a live child of the requested root answered %d %q before the drop", st, code))
	}
	if st, code, out := useUnder(ctx, client, treeURI, kProbeTarget, expired, expiredSig, chain); out != nil {
		return *out
	} else if st != 403 || code != "capability_expired" {
		return FailCheck(fmt.Sprintf("control: the expired child answered %d %q with the root's record held, want 403 capability_expired", st, code))
	}
	if out := dropRootRecord(ctx, client, root); out != nil {
		return *out
	}
	liveSt, liveCode, out := useUnder(ctx, client, treeURI, kProbeTarget, live, liveSig, chain)
	if out != nil {
		return *out
	}
	if liveSt != 403 || liveCode != "capability_denied" {
		return FailCheck(fmt.Sprintf("control: after the root's record was dropped, its live child answered %d %q, want 403 capability_denied (core -K K2) — the row cannot tell the record step from no step", liveSt, liveCode))
	}
	st, code, out := useUnder(ctx, client, treeURI, kProbeTarget, expired, expiredSig, chain)
	if out != nil {
		return *out
	}
	if st == 403 && code == "capability_expired" {
		return PassCheck("an expired chain whose root's record was dropped answered 403 capability_expired; its live sibling answered 403 capability_denied")
	}
	return FailCheck(fmt.Sprintf("an expired chain whose root's record was dropped answered %d %q; want 403 capability_expired — validity runs before the record step (core -K DRAFT 3 §3.3)", st, code))
}
