package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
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
	// C-17 (PROPOSAL-POST-0.8.3.24 §4; X-7 classification order, X-1 floor width).
	r.Declare("poldf_c17_sha384_width_hex_refused", "ENTITY-CORE-PROTOCOL §6.2 — configure classification (PROPOSAL-POST-0.8.3.24 X-7 step 3 / X-1, check-set C-17): a 98-char lowercase-hex peer_pattern (\"ab\"×49, zero-free so it would also Base58-decode) is decided by the hex rule: 400 invalid_request, not unsupported_key_type.")
	r.Declare("poldf_c17_short_digest_base58_unsupported_key_type", "ENTITY-CORE-PROTOCOL §6.2 / §7.4 — configure classification (PROPOSAL-POST-0.8.3.24 X-7 step 4, C-17): Base58(01 00 ‖ 31 B), a 44-char value that decode_peer_id decodes in a form the canonical-form table does not admit: 400 unsupported_key_type (classified by decode_peer_id, never by is_peer_id's 46-char path floor).")
	r.Declare("poldf_c17_floor_hex_accepted", "ENTITY-CORE-PROTOCOL §6.2 / §4.5a — \"00\" + 64 lowercase hex is the one hex form an identity hash takes on EVERY home (item 1a) (PROPOSAL-POST-0.8.3.24 X-1, C-17); it is accepted at configure whatever the peer's active content_hash_format (the gate's SHA-384 run is the non-floor home).")
	r.Declare("poldf_configure_grant_peers_wrong_length_unsupported_key_type", "ENTITY-CORE-PROTOCOL §3.6 / §1.5 (0.8.3.24; keystone V1a, configure arm): a policy grant whose peers value is Base58(01 00 ‖ 33 B) decodes in a form §1.5 does not admit: 400 unsupported_key_type. Control: the same entry with peers naming a canonical id is written.")
	r.Declare("poldf_default_restored", "ENTITY-CORE-PROTOCOL §6.2 (*Mints at a caller's request* rules 2 and 3 stamp a configured entry with its caller's link; check-set hygiene, rust ROUTING-2026-11-07-a §4.2): the `default` entry poldf_configure_default_accepted rewrote is restored by raw tree:put, or removed, and read back, so no later pass inherits it")
	r.Declare("poldf_c17_hex66_without_floor_prefix_refused", "ENTITY-CORE-PROTOCOL §6.2 — configure classification (PROPOSAL-POST-0.8.3.24 X-1 / X-7 step 3, C-17): a 66-char lowercase-hex peer_pattern not starting \"00\" can never match a floor identity hash: 400 invalid_request.")

	if !client.GrantsAllow("system/capability/policy/*") {
		skip := SkipCheck("connection grants do not allow writes under system/capability/policy/* — run with -identity framework-admin")
		for _, n := range []string{
			"poldf_configure_hex_form_accepted",
			"poldf_configure_canonical_base58_form_accepted",
			"poldf_configure_sha256_form_peer_pattern_rejected",
			"poldf_configure_default_accepted",
			"poldf_configure_garbage_rejected",
			"poldf_configure_wildcard_rejected",
			"poldf_c17_sha384_width_hex_refused",
			"poldf_c17_short_digest_base58_unsupported_key_type",
			"poldf_c17_floor_hex_accepted",
			"poldf_c17_hex66_without_floor_prefix_refused",
			"poldf_default_restored",
			"poldf_configure_grant_peers_wrong_length_unsupported_key_type",
		} {
			r.Run(n, func() CheckOutcome { return skip })
		}
		return r.Results()
	}

	// The "default" row below rewrites the fallback entry, and a configure at
	// a caller's request stamps it with the caller's link (core §6.2 rules 2
	// and 3, S-15) — so it is left carrying THIS connection's expires_at and
	// minted_under. A later pass against the same peer then meets a ceiling
	// no earlier pass was supposed to leave (rust ROUTING-2026-11-07-a §4.2:
	// request_ttl_zero_and_overflow fails on a second full pass). Restore the
	// entry as it was, by raw tree:put so nothing is stamped, or remove it.
	const defaultPolicyPath = "system/capability/policy/default"
	priorDefault, priorDefaultErr := treeGetEntityIfBound(ctx, client, defaultPolicyPath)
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
	var configureWith func(pattern string, grants []types.GrantEntry) error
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
		return configureWith(pattern, grants)
	}
	configureWith = func(pattern string, grants []types.GrantEntry) error {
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
		if priorDefaultErr != nil {
			return FailCheck("could not read " + defaultPolicyPath + " before rewriting it, so it could not be restored: " + priorDefaultErr.Error())
		}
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

	// C-17. expectRefused compares the WHOLE "status <n> <code>" verdict, so an
	// answer with the right code at the wrong status, or a different code, FAILs.
	expectRefused := func(label, pattern, wantCode string) CheckOutcome {
		err := configure(pattern)
		want := "status 400 " + wantCode
		if err == nil {
			return FailCheck(fmt.Sprintf("%s: configure ACCEPTED peer_pattern %q; want 400 %s — an entry no caller can match is a policy the operator believes is in force when it is not", label, pattern, wantCode))
		}
		if err.Error() != want {
			return FailCheck(fmt.Sprintf("%s: peer_pattern %q refused with %q; want %q (§6.2 classification order, X-7)", label, pattern, err.Error(), want))
		}
		return PassCheck(fmt.Sprintf("%s: peer_pattern (len %d) refused 400 %s", label, len(pattern), wantCode))
	}

	r.Run("poldf_c17_sha384_width_hex_refused", func() CheckOutcome {
		return expectRefused("X-7 step 3", strings.Repeat("ab", 49), "invalid_request")
	})

	r.Run("poldf_c17_short_digest_base58_unsupported_key_type", func() CheckOutcome {
		p := rawPeerID([]byte{crypto.KeyTypeEd25519, crypto.HashTypeIdentity}, 31, 0x5a)
		if crypto.IsCanonicalPeerID(crypto.PeerID(p)) || len(p) >= 46 {
			return SkipCheck(fmt.Sprintf("precondition: the 31-byte Ed25519 fixture must be non-canonical and shorter than the 46-char path floor (len %d)", len(p)))
		}
		return expectRefused("X-7 step 4", p, "unsupported_key_type")
	})

	r.Run("poldf_c17_floor_hex_accepted", func() CheckOutcome {
		// A floor identity hash's hex, independent of how this validator computes
		// its own identity hash: "00" + 64 lowercase hex.
		p := "00" + strings.Repeat("c1", 32)
		if err := configure(p); err != nil {
			return FailCheck(fmt.Sprintf("X-1: configure refused the floor-width hex peer_pattern %q…: %v — \"00\" + 64 hex is the one hex form on every home (§4.5a item 1a); a SHA-384-home peer that refuses it cannot key a policy at all", p[:12], err))
		}
		return PassCheck("X-1: \"00\" + 64 lowercase hex accepted at configure")
	})

	r.Run("poldf_c17_hex66_without_floor_prefix_refused", func() CheckOutcome {
		return expectRefused("X-1", "01"+strings.Repeat("ab", 32), "invalid_request")
	})

	r.Run("poldf_configure_grant_peers_wrong_length_unsupported_key_type", func() CheckOutcome {
		bad := rawPeerID([]byte{crypto.KeyTypeEd25519, crypto.HashTypeIdentity}, 33, 0x5c)
		if dec, err := crypto.PeerID(bad).Decode(); err != nil || len(dec.Digest) != 33 || len(bad) < 46 {
			return FailCheck(fmt.Sprintf("fixture: %s must decode with a 33-byte digest and be >= 46 chars", bad))
		}
		// Keyed to the synthetic peer's hex, which never gates the validator.
		pattern := synthHex
		grant := func(peer string) []types.GrantEntry {
			return []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/validate/poldf/v1a/"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
				Peers:      &types.CapabilityScope{Include: []string{peer}},
			}}
		}
		if err := configureWith(pattern, grant(string(synthPid))); err != nil {
			return FailCheck(fmt.Sprintf("control: the same entry with peers naming a canonical id was refused (%v), so the probe cannot attribute a refusal to the peers value", err))
		}
		err := configureWith(pattern, grant(bad))
		if err == nil {
			return FailCheck("V1a: configure ACCEPTED a grant whose peers value is Base58(01 00 ‖ 33 B); want 400 unsupported_key_type — the entry satisfies nothing while reading as policy in force")
		}
		if err.Error() != "status 400 unsupported_key_type" {
			return FailCheck(fmt.Sprintf("V1a: configure refused the wrong-length peers value with %q; want \"status 400 unsupported_key_type\" (§3.6)", err.Error()))
		}
		return PassCheck("V1a: configure refused a wrong-length Ed25519 identity-form peers value, 400 unsupported_key_type (control written)")
	})

	r.Run("poldf_default_restored", func() CheckOutcome {
		if priorDefaultErr != nil {
			return FailCheck("the prior default entry could not be read, so it was not rewritten and there is nothing to restore — see poldf_configure_default_accepted")
		}
		if priorDefault != nil {
			if _, err := client.TreePut(ctx, defaultPolicyPath, *priorDefault); err != nil {
				return FailCheck("re-bind the prior default entry: " + err.Error())
			}
		} else {
			params, res, err := createRemoveRequest(defaultPolicyPath)
			if err != nil {
				return FailCheck("build the removal: " + err.Error())
			}
			env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID()), "put", params, res)
			if err != nil {
				return FailCheck("remove the default entry: " + err.Error())
			}
			if st := rdStatus(env); st != 200 {
				return FailCheck(fmt.Sprintf("remove the default entry answered %d", st))
			}
		}
		now, err := treeGetEntityIfBound(ctx, client, defaultPolicyPath)
		switch {
		case err != nil:
			return FailCheck("read back " + defaultPolicyPath + ": " + err.Error())
		case priorDefault == nil && now != nil:
			return FailCheck("the default entry is still bound after its removal")
		case priorDefault != nil && (now == nil || now.ContentHash != priorDefault.ContentHash):
			return FailCheck("the default entry is not the one bound before the row")
		}
		if priorDefault == nil {
			return PassCheck("default was absent before the row; removed and read back absent")
		}
		return PassCheck("default re-bound to the entry it held before the row, by raw tree:put (nothing stamped)")
	})

	return r.Results()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// treeGetEntityIfBound reads path: the entity when bound, nil when the read
// answers 404, an error for any other failure (absence is never inferred from
// a read that did not happen).
func treeGetEntityIfBound(ctx context.Context, c *PeerClient, path string) (*entity.Entity, error) {
	ent, _, err := c.TreeGet(ctx, path)
	if err == nil {
		return &ent, nil
	}
	if strings.Contains(err.Error(), "tree get status 404") {
		return nil, nil
	}
	return nil, err
}
