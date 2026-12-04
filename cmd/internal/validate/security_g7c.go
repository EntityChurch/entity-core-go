package validate

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The rows of PROPOSAL-POST-0.8.3.41-B G7 (DRAFT 6) on check_creator_authority
// (G7-c) and of PROPOSAL-AN-EMBEDDED-CAPABILITY-IS-WHAT-THE-REQUEST-CARRIES-AND-
// CREATOR-AUTHORITY-READS-NO-STORE (E1-a). A writer that embeds a capability
// names any hash it likes; whether the peer holds an entity under that hash
// must not move the answer.

const (
	g7cRef = "PROPOSAL-POST-0.8.3.41-B G7 (DRAFT 6), §5.5 check_creator_authority — the embedded capability's chain and a multi-sig writer's identity are what the request carries; a link it does not carry is unreachable whatever the store holds"
	e1aRef = "PROPOSAL-AN-EMBEDDED-CAPABILITY-IS-WHAT-THE-REQUEST-CARRIES-AND-CREATOR-AUTHORITY-READS-NO-STORE E1, EXTENSION-CONTINUATION §3.2 step 4 — dispatch_capability is resolved from the request's included; a miss is 404 dispatch_capability_not_found"
)

// foreignHeldChain mints, under a fresh identity F, a root R (F to F) and a
// leaf L (F to F) whose parent is R when held, or a hash nobody was given when
// not. Every granter is F, never the check identity. When held, R is put at
// at, so the responder holds it; it is never carried. Returns L, F's signature
// over L, and F's identity: what the writer carries.
func foreignHeldChain(ctx context.Context, client *PeerClient, at string, held bool, g types.GrantEntry) (leaf, leafSig, fID entity.Entity, err error) {
	fKP, err := crypto.Generate()
	if err != nil {
		return
	}
	if fID, err = fKP.IdentityEntity(); err != nil {
		return
	}
	now := uint64(time.Now().UnixMilli())
	exp := now + uint64(time.Hour.Milliseconds())
	root, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{g}, Granter: types.SingleSigGranter(fID.ContentHash),
		Grantee: fID.ContentHash, CreatedAt: now, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return
	}
	parent := root.ContentHash
	if held {
		st, code, perr := putEntityAt(ctx, client, at, root, nil)
		if perr != nil || st != 200 {
			err = fmt.Errorf("put the held root at %s: %d/%q %v (G7-c needs the responder to hold it)", at, st, code, perr)
			return
		}
	} else {
		parent, _ = hash.Compute("app/g7c-not-held", cbor.RawMessage{0xa0})
	}
	if leaf, err = (types.CapabilityTokenData{
		Grants: []types.GrantEntry{g}, Granter: types.SingleSigGranter(fID.ContentHash),
		Grantee: fID.ContentHash, Parent: &parent, CreatedAt: now + 1, ExpiresAt: &exp,
	}).ToEntity(); err != nil {
		return
	}
	leafSig, err = signEntity(leaf.ContentHash, fKP, fID)
	return
}

// sameRefusalHeldOrNot runs drive with the parent held and not held and
// requires (want, code) both times.
func sameRefusalHeldOrNot(drive func(held bool) (uint, string, error), want uint, code, ref string) CheckOutcome {
	var seen []string
	for _, held := range []bool{true, false} {
		st, c, err := drive(held)
		arm := map[bool]string{true: "held", false: "not held"}[held]
		if err != nil {
			return FailCheck(arm + ": " + err.Error())
		}
		if st != want || c != code {
			return FailCheck(fmt.Sprintf("%s: got %d/%q, want %d/%q both, held or not: the answer must not say what the peer holds (%s)", arm, st, c, want, code, ref))
		}
		seen = append(seen, fmt.Sprintf("%s → %d/%q", arm, st, c))
	}
	return PassCheck(fmt.Sprint(seen))
}

// runContinuationG7cE1aRows declares and runs G7-c's continuation arm and E1-a.
func runContinuationG7cE1aRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Declare("continuation_install_uncarried_parent_404_whatever_the_store_holds", "ENTITY-CORE-PROTOCOL §5.5, EXTENSION-CONTINUATION §3.2 step 4 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G7 — G7-c: install with a carried dispatch_capability granted by another identity whose parent P the request does not carry is 404 chain_unreachable whether or not the responder holds a chain under P, never 403 embedded_cap_unauthorized")
	r.Declare("continuation_install_uncarried_dispatch_capability_404_whether_held", "EXTENSION-CONTINUATION §3.2 step 4 as amended by PROPOSAL-AN-EMBEDDED-CAPABILITY-IS-WHAT-THE-REQUEST-CARRIES-AND-CREATOR-AUTHORITY-READS-NO-STORE E1 — E1-a: install naming a dispatch_capability the request does not carry is 404 dispatch_capability_not_found, once naming an entity the responder holds and once one it does not")

	peerID := string(client.RemotePeerID())
	target := "system/inbox/validate-g7c-target"
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Resources:  types.CapabilityScope{Include: []string{target}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
	}
	install := func(path string, dispatchCap hash.Hash, extras map[hash.Hash]entity.Entity) (uint, string, error) {
		defer cleanupPath(path, ctx, client)
		cont, err := types.ContinuationData{
			Target:             fmt.Sprintf("entity://%s/system/inbox", peerID),
			Operation:          "receive",
			Resource:           &types.ResourceTarget{Targets: []string{target}},
			DispatchCapability: dispatchCap,
		}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		env, _, err := client.SendInstall(ctx, path, cont, extras)
		if err != nil {
			return 0, "", err
		}
		rd, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return 0, "", err
		}
		return rd.Status, errorCodeOf(rd), nil
	}

	r.Run("continuation_install_uncarried_parent_404_whatever_the_store_holds", func() CheckOutcome {
		return sameRefusalHeldOrNot(func(held bool) (uint, string, error) {
			leaf, sig, fID, err := foreignHeldChain(ctx, client, fmt.Sprintf("test/g7c/continuation/%d", time.Now().UnixNano()), held, g)
			if err != nil {
				return 0, "", err
			}
			return install("system/continuation/validate-g7c", leaf.ContentHash,
				map[hash.Hash]entity.Entity{leaf.ContentHash: leaf, sig.ContentHash: sig, fID.ContentHash: fID})
		}, 404, "chain_unreachable", g7cRef)
	})

	r.Run("continuation_install_uncarried_dispatch_capability_404_whether_held", func() CheckOutcome {
		return sameRefusalHeldOrNot(func(held bool) (uint, string, error) {
			// The named capability is the check identity's own, so a peer that
			// read it from the store would find the writer in its chain and
			// install it.
			now := uint64(time.Now().UnixMilli())
			exp := now + uint64(time.Hour.Milliseconds())
			parent := client.CapEntity().ContentHash
			id := client.IdentityEntity().ContentHash
			named, err := types.CapabilityTokenData{
				Grants: []types.GrantEntry{g}, Granter: types.SingleSigGranter(id),
				Grantee: id, Parent: &parent, CreatedAt: nextSelfChainCreatedAt(now), ExpiresAt: &exp,
			}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			if held {
				at := fmt.Sprintf("test/e1a/%d", time.Now().UnixNano())
				if st, code, perr := putEntityAt(ctx, client, at, named, nil); perr != nil || st != 200 {
					return 0, "", fmt.Errorf("put the held capability at %s: %d/%q %v", at, st, code, perr)
				}
			}
			return install("system/continuation/validate-e1a", named.ContentHash, nil)
		}, 404, "dispatch_capability_not_found", e1aRef)
	})
}

// runComputeG7cRow is G7-c's compute arm: install of an expression whose
// static literal capability is carried, granted by another identity, and
// whose parent the request does not carry.
func runComputeG7cRow(ctx context.Context, client *PeerClient, r *CheckRunner, tp string) {
	r.Declare("compute_install_uncarried_parent_404_whatever_the_store_holds", "ENTITY-CORE-PROTOCOL §5.5, EXTENSION-COMPUTE §3.3 install audit as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G7 — G7-c: install of a compute/apply whose static literal capability is carried, granted by another identity, with a parent P the request does not carry is 404 chain_unreachable whether or not the responder holds a chain under P, never 403 embedded_cap_unauthorized")
	r.Run("compute_install_uncarried_parent_404_whatever_the_store_holds", func() CheckOutcome {
		if out, ok := r.Require("handler_op_install"); !ok {
			return out
		}
		peerID := string(client.RemotePeerID())
		g := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		}
		return sameRefusalHeldOrNot(func(held bool) (uint, string, error) {
			sp := fmt.Sprintf("%s/g7c-%d", tp, time.Now().UnixNano())
			leaf, sig, fID, err := foreignHeldChain(ctx, client, sp+"/held-root", held, g)
			if err != nil {
				return 0, "", err
			}
			capLit, _ := types.ComputeLiteralData{Value: leaf.ContentHash.Bytes()}.ToEntity()
			resLit, _ := types.ComputeLiteralData{
				Value: types.ResourceTarget{Targets: []string{"/" + peerID + "/system/data"}},
			}.ToEntity()
			apply, _ := types.ComputeApplyData{
				Path: "system/tree", Operation: "put",
				Resource:   putCE(ctx, client, sp+"/res-lit", resLit),
				Capability: putCE(ctx, client, sp+"/cap-lit", capLit),
			}.ToEntity()
			if _, err := client.TreePut(ctx, sp+"/expr", apply); err != nil {
				return 0, "", fmt.Errorf("put expr: %w", err)
			}
			req, err := types.ComputeInstallRequestData{}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/compute", peerID), "install", req,
				&types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s/expr", peerID, sp)}},
				map[hash.Hash]entity.Entity{leaf.ContentHash: leaf, sig.ContentHash: sig, fID.ContentHash: fID})
			if err != nil {
				return 0, "", err
			}
			rd, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil {
				return 0, "", err
			}
			return rd.Status, errorCodeOf(rd), nil
		}, 404, "chain_unreachable", g7cRef)
	})
}
