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
