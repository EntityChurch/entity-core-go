package validate

// Core PROPOSAL-POST-0.8.4-H DRAFT 1 §6: a capability is a
// system/capability/token at every link, or the type separates nothing (H1:
// verify_capability_chain refuses a collected entity of another type, 403
// capability_denied, with M3's structural checks and before any signature).
//
//	H-1  a presented entity of another type
//	H-2  a parent link of another type
//
// H-3 (stored authority) is in process (core/protocol).
//
// Every link is the check identity's self-delegation under its connection
// token (the root R the harness holds, whose grantee signs each link), with
// the same fields in the row and in its control; only the entity's type
// differs. The control (every link a system/capability/token) must be served
// first, so a refusal is the type's and nothing else's.

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowH1Presented = "chain_presented_entity_of_another_type_403_capability_denied"
	rowH2Parent    = "chain_parent_link_of_another_type_403_capability_denied"
	hRef           = "ENTITY-CORE-PROTOCOL §5.5 verify_capability_chain as core PROPOSAL-POST-0.8.4-H DRAFT 1 H1 amends it"
	// hOtherType is the type -H §6 names: open, so it keeps a token's fields.
	hOtherType = "primitive/any"
)

func runHRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowH1Presented, hRef+" §6 H-1 — under the check identity's connection token R, a child C carrying a token's fields with grants within R's, of type primitive/any, signed by R's grantee; a tree get R covers under C → 403 capability_denied. Control: C as a system/capability/token, the same fields → served")
	r.Declare(rowH2Parent, hRef+" §6 H-2 — as H-1, with the primitive/any entity the middle link of a three-link chain (R, it, a leaf system/capability/token) → 403 capability_denied. Control: every link a system/capability/token → served")
	r.Run(rowH1Presented, func() CheckOutcome {
		return probeHLinkType(ctx, client, []string{types.TypeCapToken}, []string{hOtherType}, "the presented capability")
	})
	r.Run(rowH2Parent, func() CheckOutcome {
		return probeHLinkType(ctx, client, []string{types.TypeCapToken, types.TypeCapToken}, []string{hOtherType, types.TypeCapToken}, "the middle link")
	})
}

// mintTypedChain mints len(typs) self-delegated tree:get links under the
// connection token, link i an entity of type typs[i] carrying a token's
// fields (i = 0 is nearest the root; the last is presented), each signed by
// the check identity. Every link has the fields mintSelfChain gives one, so a
// chain and its control differ in type alone.
func mintTypedChain(client *PeerClient, typs []string) (selfChain, error) {
	kp := client.Keypair()
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	createdAt := nextSelfChainCreatedAt(now)
	exp := now + 5*60*1000
	parent := client.CapEntity().ContentHash
	grant := validChainCaps(nil, 1)[0].grant
	chain := selfChain{included: map[hash.Hash]entity.Entity{}}
	for i, typ := range typs {
		ph := parent
		raw, err := ecf.Encode(types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &ph,
			CreatedAt: createdAt,
			ExpiresAt: &exp,
		})
		if err != nil {
			return selfChain{}, err
		}
		link, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, fmt.Errorf("link %d as %s: %w", i, typ, err)
		}
		sig, err := signEntity(link.ContentHash, kp, identity)
		if err != nil {
			return selfChain{}, fmt.Errorf("sign link %d: %w", i, err)
		}
		chain.included[link.ContentHash] = link
		chain.included[sig.ContentHash] = sig
		chain.links = append(chain.links, link.ContentHash)
		parent = link.ContentHash
	}
	return chain, nil
}

// hSend presents a chain of the given link types on a tree get of
// securityAdmitPath and returns the answer.
func hSend(client *PeerClient, typs []string) (uint, string, error) {
	chain, err := mintTypedChain(client, typs)
	if err != nil {
		return 0, "", fmt.Errorf("mint: %w", err)
	}
	env, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return 0, "", fmt.Errorf("build: %w", err)
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", fmt.Errorf("no answer (every EXECUTE receives a response): %w", err)
	}
	st, code, _, err := extractStatusAndCode(respEnv)
	if err != nil {
		return 0, "", fmt.Errorf("decode the answer: %w", err)
	}
	return st, code, nil
}

func probeHLinkType(_ context.Context, client *PeerClient, control, row []string, where string) CheckOutcome {
	if why := securityAdmitArmed(client); why != "" {
		return SkipCheck("control unmeasurable: " + why)
	}
	st, code, err := hSend(client, control)
	if err != nil {
		return FailCheck("control (every link a system/capability/token): " + err.Error())
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control (every link a system/capability/token, the same fields): answered %d/%q, want served; the row's refusal would not be attributable to the type", st, code))
	}
	st, code, err = hSend(client, row)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st >= 200 && st < 300 {
		return FailCheck(fmt.Sprintf("%s is a %s carrying a token's fields, signed by its granter, and the request was served (%d): a signature over another type was read as a delegation (-H H1)", where, hOtherType, st))
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("%s is a %s: answered %d/%q, want 403 capability_denied at the chain step (-H H1)", where, hOtherType, st, code))
	}
	return PassCheck(fmt.Sprintf("%s as a %s is 403 capability_denied; as a system/capability/token, the same fields, served", where, hOtherType))
}
