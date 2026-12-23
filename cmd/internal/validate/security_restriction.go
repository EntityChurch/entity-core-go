package validate

import (
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-29 — core post-0.8.3.25 rev 3 S-13: a restriction a verifier does not
// understand DENIES. MUST-ignore is the rule for extensibility and the wrong
// one for restriction: a verifier that skips a narrowing it does not implement
// has accepted a link wider than its delegator wrote, and no test at the
// issuer can see it. Each arm sends a positive control built the identical way
// minus the unknown restriction, so a deny-everything peer cannot pass.
const k29Ref = "V7 §2.10/§5.6/§5.7 as amended by core post-0.8.3.25 rev 3 S-13 (K-29)"

// probeUndeclaredConstraintDenied: a tree:get grant carrying a `constraints`
// key the tree handler does not declare MUST be denied.
func probeUndeclaredConstraintDenied(client *PeerClient) CheckOutcome {
	const name = "restriction_undeclared_constraint_denied"
	ctl, err := mintSelfChain(client, validChainCaps(nil, 1))
	if err != nil {
		return FailCheck("mint control: " + err.Error())
	}
	ctlEnv, err := executeWithSelfChain(client, ctl, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build control: " + err.Error())
	}
	if c := admitOutcome(client, ctlEnv, "K-29 positive control: the same grant with no constraints"); c.Severity != Pass {
		return FailCheck("positive control failed, so the arm cannot discriminate: " + c.Message)
	}
	raw, err := ecf.Encode(map[string]any{"k29_unknown_restriction": uint64(1)})
	if err != nil {
		return FailCheck("encode constraints: " + err.Error())
	}
	caps := validChainCaps(nil, 1)
	caps[0].grant.Constraints = cbor.RawMessage(raw)
	bad, err := mintSelfChain(client, caps)
	if err != nil {
		return FailCheck("mint: " + err.Error())
	}
	env, err := executeWithSelfChain(client, bad, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	return toOutcome(withCheck(denyOutcome(client, env,
		"a tree:get grant whose constraints carry a key the tree handler does not declare (skipping it widens the grant)", false), name, k29Ref))
}

// probeUndeclaredConstraintEntrySkipped (core rev 4 S-13): the same unreadable
// entry, now BESIDE a readable one, MUST NOT deny the request — the entry is
// skipped and the readable sibling authorizes. Paired with the arm above, it
// discriminates both wrong readings: a peer that ignores the unknown key
// admits the lone entry (FAILs above); a peer that denies the whole request on
// an undeclared key refuses here (FAILs this).
func probeUndeclaredConstraintEntrySkipped(client *PeerClient) CheckOutcome {
	const name = "restriction_undeclared_constraint_entry_skipped"
	raw, err := ecf.Encode(map[string]any{"k29_unknown_restriction": uint64(1)})
	if err != nil {
		return FailCheck("encode constraints: " + err.Error())
	}
	caps := validChainCaps(nil, 1)
	readable := caps[0].grant
	caps[0].grant.Constraints = cbor.RawMessage(raw)
	caps[0].extra = []types.GrantEntry{readable}
	chain, err := mintSelfChain(client, caps)
	if err != nil {
		return FailCheck("mint: " + err.Error())
	}
	env, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	c := admitOutcome(client, env, "a grant whose first entry carries an undeclared constraint key and whose second entry is the same scope with none (the entry is skipped, the sibling authorizes)")
	return toOutcome(withCheck(c, name, strings.Replace(k29Ref, "rev 3", "rev 4", 1)))
}

// probeUnknownCaveatDenied: a link carrying a `delegation_caveats` field the
// verifier does not implement, with a child delegated from it, is denied.
//
// The carrier is driven WITH A CHILD (arch -08-r §1). Core -K K1 (draft) admits
// the carrier itself and refuses a link delegated from it; the reading before
// -K refuses the carrier. Presenting the child is refused under both, so the row
// measures what the text decides today and still holds when -K folds. Driving
// the carrier alone asserted the pre-K reading.
func probeUnknownCaveatDenied(client *PeerClient) CheckOutcome {
	send := func(cav map[string]any) (uint, string, error) {
		ch, err := mintEditedChain(client, 2, func(i int, m map[string]any) {
			if i == 0 {
				m["delegation_caveats"] = cav
			}
		})
		if err != nil {
			return 0, "", fmt.Errorf("mint: %w", err)
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return 0, "", fmt.Errorf("build: %w", err)
		}
		st, code, _, err := statusCode(client, env)
		return st, code, err
	}
	st, code, err := send(map[string]any{"max_delegation_depth": uint64(4)})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("positive control (carrier with known caveats only, child presented) answered %d/%q, want admitted, so the arm cannot discriminate (%s)", st, code, k29Ref))
	}
	st, code, err = send(map[string]any{"max_delegation_depth": uint64(4), "k29_unknown_caveat": uint64(1)})
	if err != nil {
		return FailCheck("arm: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("a child delegated from a link whose delegation_caveats carry a field the verifier does not implement: answered %d/%q, want 403/\"capability_denied\" (%s)", st, code, k29Ref))
	}
	return PassCheck("a child under a carrier of an unknown caveat → 403/\"capability_denied\"; control (known caveats only) admitted")
}

// kCarrierRef is core -K K1 and its §6 rows CAV-CARRIER-1 and -2.
const kCarrierRef = "ENTITY-CORE-PROTOCOL §5.7 (§2.10) as corrected by core PROPOSAL-POST-0.8.4-K DRAFT 1 K1, §6 CAV-CARRIER-1 and CAV-CARRIER-2"

// probeCaveatCarrierAdmitted is core -K K1's admitted arm, the one
// restriction_unknown_caveat_denied cannot see: a caveat the verifier cannot
// read (an unknown key, a value that is not a map, a known key mistyped)
// restricts delegation from its carrier, never the carrier's own use. Each
// shape is driven twice: the carrier presented alone (admitted) and the same
// carrier with a child delegated beneath it (403 capability_denied, the
// control). A peer that refuses the carrier for its own caveats FAILs the
// first; one that ignores the caveat FAILs the second.
func probeCaveatCarrierAdmitted(client *PeerClient) CheckOutcome {
	send := func(n int, cav any) (uint, string, error) {
		ch, err := mintEditedChain(client, n, func(i int, m map[string]any) {
			if i == 0 {
				m["delegation_caveats"] = cav
			}
		})
		if err != nil {
			return 0, "", fmt.Errorf("mint: %w", err)
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return 0, "", fmt.Errorf("build: %w", err)
		}
		st, code, _, err := statusCode(client, env)
		return st, code, err
	}
	// Control: the two-link mechanics admit under a carrier of known caveats.
	st, code, err := send(2, map[string]any{"max_delegation_depth": uint64(4)})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control (carrier with known caveats only, child presented) answered %d/%q, want admitted, so the arms cannot discriminate (%s)", st, code, kCarrierRef))
	}
	for _, arm := range []struct {
		name string
		cav  any
	}{
		{"an unknown key (CAV-CARRIER-1)", map[string]any{"max_delegation_depth": uint64(4), "k1_unknown_caveat": uint64(1)}},
		{"a value that is not a map (CAV-CARRIER-2)", uint64(5)},
		{"no_delegation: 1 (CAV-CARRIER-2)", map[string]any{"no_delegation": uint64(1)}},
	} {
		st, code, err := send(1, arm.cav)
		if err != nil {
			return FailCheck(arm.name + ", carrier alone: " + err.Error())
		}
		if st < 200 || st >= 300 {
			return FailCheck(fmt.Sprintf("the carrier of %s, presented alone with grants covering the request: answered %d/%q, want admitted: a delegation caveat restricts delegation from its carrier, not the carrier's use (%s)", arm.name, st, code, kCarrierRef))
		}
		st, code, err = send(2, arm.cav)
		if err != nil {
			return FailCheck(arm.name + ", with a child: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("a child delegated from the carrier of %s: answered %d/%q, want 403/\"capability_denied\" (%s)", arm.name, st, code, kCarrierRef))
		}
	}
	return PassCheck("an unknown key, a non-map and no_delegation: 1 each admit their carrier presented alone and deny a child delegated from it, 403/\"capability_denied\"; control (known caveats, child) admitted")
}

// mintCaveatLink mints one self-delegated tree:get link from the connection
// cap with the given caveats, plus — when extra is non-empty — one more
// caveat field no specification defines, written into the raw map (typed
// encoding cannot carry it). Signed by us like every self-chain link.
func mintCaveatLink(client *PeerClient, caveats *types.DelegationCaveats, extra string) (selfChain, error) {
	return mintSelfLink(client, caveats, extra, nil)
}

// mintSelfLink is mintCaveatLink plus top-level fields written into the raw
// token map, for a field the typed encoding does not carry.
func mintSelfLink(client *PeerClient, caveats *types.DelegationCaveats, extra string, top map[string]any) (selfChain, error) {
	kp := client.Keypair()
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	parent := client.CapEntity().ContentHash
	td := types.CapabilityTokenData{
		Grants:            []types.GrantEntry{validChainCaps(nil, 1)[0].grant},
		Granter:           types.SingleSigGranter(identity.ContentHash),
		Grantee:           identity.ContentHash,
		Parent:            &parent,
		CreatedAt:         now - 2000,
		ExpiresAt:         &exp,
		DelegationCaveats: caveats,
	}
	raw, err := ecf.Encode(td)
	if err != nil {
		return selfChain{}, err
	}
	if extra != "" || len(top) > 0 {
		var m map[string]any
		if err := cbor.Unmarshal(raw, &m); err != nil {
			return selfChain{}, err
		}
		if extra != "" {
			cav, _ := m["delegation_caveats"].(map[any]any)
			if cav == nil {
				cav = map[any]any{}
			}
			cav[extra] = uint64(1)
			m["delegation_caveats"] = cav
		}
		for k, v := range top {
			m[k] = v
		}
		if raw, err = ecf.Encode(m); err != nil {
			return selfChain{}, err
		}
	}
	link, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
	if err != nil {
		return selfChain{}, err
	}
	sig, err := signEntity(link.ContentHash, kp, identity)
	if err != nil {
		return selfChain{}, fmt.Errorf("sign: %w", err)
	}
	return selfChain{
		links:    []hash.Hash{link.ContentHash},
		included: map[hash.Hash]entity.Entity{link.ContentHash: link, sig.ContentHash: sig},
	}, nil
}

// c10Ref cites C-10 as ruled.
const c10Ref = "V7 §5.2 step 3 / §5.2a as amended by core post-0.8.3.25 B C-10 (DRAFT 3, ruled): a presented capability that carries minted_under → 403 capability_denied"

// probeMintedUnderPresentedDenied is C-10's refusal row. S-15's link from a
// grant minted at a caller's request to the token that authorized it is
// `minted_under`, never §5.5's `parent`; such a grant is the handler's own
// dispatch authority and is never presented. A presented capability that
// carries the field is refused 403 capability_denied, so a stored grant
// cannot verify as a root token once the walker no longer reads its link as
// a chain link. The field is written into the raw map, so the row needs no
// typed support for it. Control: the same link without the field is admitted.
func probeMintedUnderPresentedDenied(client *PeerClient) CheckOutcome {
	const name = "presented_capability_minted_under_403"
	ctl, err := mintSelfLink(client, nil, "", nil)
	if err != nil {
		return FailCheck("mint control: " + err.Error())
	}
	ctlEnv, err := executeWithSelfChain(client, ctl, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build control: " + err.Error())
	}
	if c := admitOutcome(client, ctlEnv, "C-10 positive control: the same link with no minted_under"); c.Severity != Pass {
		return FailCheck("positive control failed, so the arm cannot discriminate: " + c.Message)
	}
	bad, err := mintSelfLink(client, nil, "", map[string]any{"minted_under": client.CapEntity().ContentHash})
	if err != nil {
		return FailCheck("mint: " + err.Error())
	}
	env, err := executeWithSelfChain(client, bad, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("no answer: " + err.Error())
	}
	st, code, _, err := extractStatusAndCode(respEnv)
	if err != nil {
		return FailCheck("decode the answer: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("a presented capability carrying minted_under answered %d/%q, want 403/\"capability_denied\" (%s)", st, code, c10Ref))
	}
	return PassCheck(fmt.Sprintf("%s: 403/\"capability_denied\"; the same link without it admitted", name))
}

// probeChainStructuralPassFirst is core -K K2 and its §6 row CHAIN-PASS-1:
// the chain step runs §5.5's passes in order. A leaf whose single-sig granter
// is under a format this peer does not run (0x02), beneath a multi-granter
// root with threshold 1 (M3), is 403 capability_denied: the structural pass
// over every link precedes the address-format pass. The control, the same
// chain with the root made valid (threshold 2), is 400
// unsupported_content_hash_format: the format pass precedes the root's trust
// and every signature, so neither link need be signed.
func probeChainStructuralPassFirst(client *PeerClient) CheckOutcome {
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	grant := validChainCaps(nil, 1)[0].grant
	build := func(threshold uint64) (selfChain, error) {
		raw, err := ecf.Encode(types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.MultiSigGranter(types.MultiGranter{Signers: []hash.Hash{client.RemotePeerIdentityHash(), identity.ContentHash}, Threshold: 2}),
			Grantee:   identity.ContentHash,
			CreatedAt: nextSelfChainCreatedAt(now),
			ExpiresAt: &exp,
		})
		if err != nil {
			return selfChain{}, err
		}
		var m map[string]any
		if err := cbor.Unmarshal(raw, &m); err != nil {
			return selfChain{}, err
		}
		m["granter"].(map[any]any)["threshold"] = threshold
		if raw, err = ecf.Encode(m); err != nil {
			return selfChain{}, err
		}
		root, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, err
		}
		parent := root.ContentHash
		if raw, err = ecf.Encode(types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &parent,
			CreatedAt: nextSelfChainCreatedAt(now),
			ExpiresAt: &exp,
		}); err != nil {
			return selfChain{}, err
		}
		m = nil
		if err := cbor.Unmarshal(raw, &m); err != nil {
			return selfChain{}, err
		}
		m["granter"] = reservedAddress().Bytes()
		if raw, err = ecf.Encode(m); err != nil {
			return selfChain{}, err
		}
		leaf, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, err
		}
		return selfChain{links: []hash.Hash{root.ContentHash, leaf.ContentHash}, included: map[hash.Hash]entity.Entity{root.ContentHash: root, leaf.ContentHash: leaf}}, nil
	}
	for _, arm := range []struct {
		name      string
		threshold uint64
		status    uint
		code      string
	}{
		{"control: the root valid (threshold 2), the leaf's granter under 0x02", 2, 400, "unsupported_content_hash_format"},
		{"the root's threshold 1 (M3), the leaf's granter under 0x02", 1, 403, "capability_denied"},
	} {
		ch, err := build(arm.threshold)
		if err != nil {
			return FailCheck(arm.name + ": mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		if o := scoreNamed(client, env, arm.status, arm.code, false, kChainPassRef); o.Severity() != Pass {
			return FailCheck(arm.name + ": " + o.message)
		}
	}
	return PassCheck("a structural fault at the root and a format fault at the leaf → 403/\"capability_denied\" (the structural pass); control (root valid) → 400/\"unsupported_content_hash_format\"")
}

const kChainPassRef = "ENTITY-CORE-PROTOCOL §5.2, §5.5 as corrected by core PROPOSAL-POST-0.8.4-K DRAFT 1 K2, §6 CHAIN-PASS-1"
