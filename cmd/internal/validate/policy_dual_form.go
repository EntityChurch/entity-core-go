package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// catPolicyDualForm validates V7 v7.65 §3.6 cap-pattern peer-reference
// canonicalization (including the rule 3 lazy-canonicalization path for
// Base58 mint without prior pubkey contact). Lineage: v7.64 dual-form
// policy was the original surface (POL-DF-1..POL-DF-6); v7.65 §9.2 directs
// Go-owned restructuring to reframe POL-DF-2 against §3.6 rule 3.
//
// Restructure scope (v7.65 §9.2):
//   - poldf_configure_hex_form_accepted (canonical) — KEEP, reframe to §3.6 rule 1+2
//   - poldf_lazy_canon_mint_accepts_base58_form_for_unknown_peer — RESCOPED from poldf_configure_base58_form_accepted to §3.6 rule 3
//   - poldf_configure_default_accepted — KEEP
//   - poldf_configure_garbage_rejected — KEEP
//   - poldf_configure_wildcard_rejected — KEEP
const catPolicyDualForm = "policy_dual_form"

// runPolicyDualForm asserts the live peer's capability handler accepts hex
// (canonical) and Base58 (lazy-canonicalization pending state) peer_patterns
// at configure, accepts "default", and rejects garbage and wildcards.
//
// Under v7.65 §3.6, the Base58 acceptance path is now the rule 3 lazy-canon
// mint surface — the configure succeeds with the pattern stored in pending
// state; canonicalization happens at first cap-match (lookupPolicy +
// canonicalizePolicyEntry). The configure-side acceptance is what this
// category exercises; the canonicalize-on-match behavior is exercised in
// the PEER-PATTERN-2 conformance vector.
func runPolicyDualForm(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catPolicyDualForm)

	r.Declare("poldf_configure_hex_form_accepted", "V7 §3.6 (canonical hex peer_pattern)")
	r.Declare("poldf_configure_canonical_base58_form_accepted", "V7 §3.6 (0.8.3.21: a CANONICAL Base58 peer-id peer_pattern for an unknown peer is accepted at configure; the v7.65 'lazy-canonicalization / pending-canonicalization' carve-out is withdrawn — §1.5 admits one form, so there is nothing to canonicalize later)")
	r.Declare("poldf_configure_sha256_form_peer_pattern_rejected", "ENTITY-CORE-PROTOCOL §1.5/§6.2 (0.8.3.21 + P-8: a SHA-256-form Ed25519 peer-id is not a peer-id; a peer_pattern that DECODES as a peer-id in that non-canonical form is refused 400 unsupported_key_type)")
	r.Declare("poldf_configure_default_accepted", "V7 §3.6 (default literal fallback)")
	r.Declare("poldf_configure_garbage_rejected", "V7 §3.6 (MUST validation; garbage rejected)")
	r.Declare("poldf_configure_wildcard_rejected", "V7 §3.6 (no globs in peer_pattern)")

	if !client.GrantsAllow("system/capability/policy/*") {
		skip := SkipCheck("connection grants do not allow writes under system/capability/policy/* — run with -identity framework-admin")
		for _, n := range []string{
			"poldf_configure_hex_form_accepted",
			"poldf_configure_canonical_base58_form_accepted",
			"poldf_configure_sha256_form_peer_pattern_rejected",
			"poldf_configure_default_accepted",
			"poldf_configure_garbage_rejected",
			"poldf_configure_wildcard_rejected",
		} {
			r.Run(n, func() CheckOutcome { return skip })
		}
		return r.Results()
	}

	// Synthetic peer for the dual-form pattern; never dialed.
	synthKP, _ := crypto.Generate()
	synthPid := synthKP.PeerID()
	synthHash, _ := types.ComputePeerIdentityHashFromPeerID(synthPid)
	synthHex := hex.EncodeToString(synthHash.Bytes())

	// For the literal "default" peer_pattern, write a policy entry whose
	// grants mirror the validator's own connection-time cap. The "default"
	// segment is the fallback ceiling for ANY peer without an explicit
	// hex/Base58 entry — writing a NARROW grant there would poison every
	// downstream test that hits the default fallback (e.g.
	// capability.request_returns_grant, where the policy ceiling check
	// (handler.go:200) rejects 403 "scope_exceeds_authority" when the
	// request's grant — derived from the validator's connection grants —
	// adds Allowances/Constraints keys the policy entry doesn't list).
	//
	// By writing the validator's OWN connection grants under "default",
	// any request the validator can issue against its own cap is byte-for-
	// byte coverable by the policy ceiling. checkMapAttenuation
	// (core/capability/delegation.go:436) requires byte-identical
	// allowances/constraints values, which mirroring guarantees.
	//
	// The non-default patterns continue to write a narrow synthesis grant —
	// they're keyed to a synthetic Base58/hex peer that doesn't match
	// the validator's identity hash, so their policy entries never gate
	// the validator's own requests.
	mirrorGrants := append([]types.GrantEntry(nil), client.Grants()...)
	configure := func(pattern string) error {
		safeSuffix := pattern
		if len(safeSuffix) > 6 {
			safeSuffix = safeSuffix[:6]
		}
		var grants []types.GrantEntry
		if pattern == "default" {
			grants = mirrorGrants
		} else {
			grants = []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/validate/poldf/" + safeSuffix + "/"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}}
		}
		pe := types.CapabilityPolicyEntryData{
			PeerPattern: pattern,
			Grants:      grants,
		}
		ent, err := pe.ToEntity()
		if err != nil {
			return err
		}
		uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
		respEnv, _, err := client.SendExecute(ctx, uri, "configure", ent, nil)
		if err != nil {
			return err
		}
		// Decode the EXECUTE_RESPONSE envelope's root to get status.
		resp, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
		if err != nil {
			return fmt.Errorf("decode execute response: %w", err)
		}
		if resp.Status >= 400 {
			code, _ := decodeResultErrorCode(resp)
			if code != "" {
				return fmt.Errorf("status %d %s", resp.Status, code)
			}
			return fmt.Errorf("status %d", resp.Status)
		}
		return nil
	}

	r.Run("poldf_configure_hex_form_accepted", func() CheckOutcome {
		// v7.65 §3.6 rule 1: pattern-write with canonical hex content_hash —
		// stored as-is; no canonicalization event needed.
		if err := configure(synthHex); err != nil {
			return FailCheck(fmt.Sprintf("configure with canonical hex peer_pattern %s rejected: %v", synthHex[:12]+"…", err))
		}
		return PassCheck(fmt.Sprintf("canonical hex peer_pattern (%s…) accepted per v7.65 §3.6 rule 1", synthHex[:12]))
	})

	r.Run("poldf_configure_canonical_base58_form_accepted", func() CheckOutcome {
		// 0.8.3.21: a CANONICAL Base58 peer-id peer_pattern for a peer the impl has
		// not contacted is accepted at configure. (This was v7.65 §3.6 rule 3's
		// "lazy-canonicalization / pending-canonicalization" path; §1.5 now admits
		// one form per key_type, so there is no second spelling to canonicalize
		// later — the carve-out is withdrawn and the pattern is simply the canonical
		// peer-id, stored as-is.) synthPid is a freshly minted canonical peer-id.
		if err := configure(string(synthPid)); err != nil {
			return FailCheck(fmt.Sprintf("configure with canonical Base58 peer_pattern %s for an unknown peer rejected: %v — a canonical peer-id peer_pattern MUST be accepted", string(synthPid), err))
		}
		return PassCheck(fmt.Sprintf("0.8.3.21: canonical Base58 peer_pattern (%s) accepted at configure for an unknown peer", string(synthPid)))
	})

	r.Run("poldf_configure_sha256_form_peer_pattern_rejected", func() CheckOutcome {
		// 0.8.3.21: the SHA-256 form of an Ed25519 key is not a peer-id. A policy
		// peer_pattern presented in that form names no peer and MUST be refused at
		// configure (validate_peer_pattern — §1.5 "refuse a non-canonical peer-id
		// wherever a peer-id is presented", reaching the policy surface). Positive
		// control: the canonical form of the SAME key is accepted above.
		sha := makeSHA256FormPeerID(synthKP.PublicKey)
		if crypto.IsCanonicalPeerID(sha) {
			return SkipCheck("precondition: the constructed SHA-256 form is unexpectedly canonical")
		}
		err := configure(string(sha))
		if err == nil {
			return FailCheck("0.8.3.21/P-8: a SHA-256-form peer_pattern was accepted at configure; it MUST be refused 400 unsupported_key_type — the second peer-id spelling is gone (§1.5/§6.2)")
		}
		// P-8: the code is unsupported_key_type (it DECODES as a peer-id in a
		// non-canonical form), never the no-such-spec invalid_peer_pattern.
		if strings.Contains(err.Error(), "invalid_peer_pattern") {
			return FailCheck(fmt.Sprintf("SHA-256-form peer_pattern refused with the no-such-spec invalid_peer_pattern (P-8 wants unsupported_key_type): %v", err))
		}
		if !strings.Contains(err.Error(), "unsupported_key_type") {
			return FailCheck(fmt.Sprintf("SHA-256-form peer_pattern refused but not with 400 unsupported_key_type (P-8 / §6.2): %v", err))
		}
		return PassCheck(fmt.Sprintf("0.8.3.21/P-8: SHA-256-form peer_pattern refused 400 unsupported_key_type (%v)", err))
	})

	r.Run("poldf_configure_default_accepted", func() CheckOutcome {
		if err := configure("default"); err != nil {
			return FailCheck(fmt.Sprintf("configure with peer_pattern=default rejected: %v", err))
		}
		return PassCheck("default literal accepted per v7.65 §3.6")
	})

	r.Run("poldf_configure_garbage_rejected", func() CheckOutcome {
		// Invalid: contains a slash, so not Base58, not hex, not "default" — none
		// of the three §6.2 forms. P-8: 400 invalid_request (does not decode as a
		// peer-id), never the no-such-spec invalid_peer_pattern.
		err := configure("not/a/valid/peer/pattern")
		if err == nil {
			return FailCheck("configure with garbage peer_pattern accepted; §6.2 MUST validation expects 400 invalid_request")
		}
		if strings.Contains(err.Error(), "invalid_peer_pattern") {
			return FailCheck(fmt.Sprintf("garbage peer_pattern refused with the no-such-spec invalid_peer_pattern (P-8 wants invalid_request): %v", err))
		}
		if !strings.Contains(err.Error(), "invalid_request") {
			return FailCheck(fmt.Sprintf("garbage peer_pattern refused but not with 400 invalid_request (P-8 / §6.2): %v", err))
		}
		return PassCheck(fmt.Sprintf("garbage peer_pattern rejected 400 invalid_request (P-8 / §6.2): %v", err))
	})

	r.Run("poldf_configure_wildcard_rejected", func() CheckOutcome {
		// "*" is none of the three §6.2 forms and does not decode as a peer-id →
		// 400 invalid_request (P-8), not invalid_peer_pattern.
		err := configure("*")
		if err == nil {
			return FailCheck("configure with peer_pattern=\"*\" accepted; §6.2 expects rejection (use \"default\" instead)")
		}
		if strings.Contains(err.Error(), "invalid_peer_pattern") {
			return FailCheck(fmt.Sprintf("wildcard peer_pattern refused with the no-such-spec invalid_peer_pattern (P-8 wants invalid_request): %v", err))
		}
		if !strings.Contains(err.Error(), "invalid_request") {
			return FailCheck(fmt.Sprintf("wildcard peer_pattern refused but not with 400 invalid_request (P-8 / §6.2): %v", err))
		}
		return PassCheck(fmt.Sprintf("wildcard peer_pattern rejected 400 invalid_request (P-8 / §6.2): %v", err))
	})

	return r.Results()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
