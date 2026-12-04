package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Landed §5.5 M4/M6 rows on multi-granter roots: a root whose verified
// signatures never reached threshold is 403 capability_denied, and a signature
// that names this peer but was made with another key is never counted.
func runMultiSigRev67(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catMultiSig)
	r.Declare("root_never_at_threshold_denied", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23) — a 2-of-3 root signed by the peer under test alone never reached threshold: 403 capability_denied (it fails M4), not capability_revoked")
	r.Declare("multisig_root_forged_local_signature_binds_nothing", "V7 §5.5 M6 and §6.5 as amended by core post-0.8.3.25 rev 7 S-7/R-1 (K-34) — a fresh identity's own multi-granter root listing the peer under test, carrying a system/signature that NAMES the peer as signer but was made with another key: not admitted (M6 verifies the local signature, it does not locate one), and nothing the request carried is bound; control: the same root with the peer's genuine signature is admitted")
	r.Run("root_never_at_threshold_denied", func() CheckOutcome { return probeRootNeverAtThreshold(client) })
	r.Run("multisig_root_forged_local_signature_binds_nothing", func() CheckOutcome { return probeForgedLocalSignatureRoot(ctx, client) })
	return r.Results()
}

// baseWithoutRequestSig is env's included minus the EXECUTE's own signature.
func baseWithoutRequestSig(env entity.Envelope) map[hash.Hash]entity.Entity {
	base := map[hash.Hash]entity.Entity{}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == env.Root.ContentHash {
				continue
			}
		}
		base[h] = e
	}
	return base
}

func probeRootNeverAtThreshold(client *PeerClient) CheckOutcome {
	peer, sk := peerSignerOrSkip(client, "root_never_at_threshold_denied")
	if sk != nil {
		return toOutcome(*sk)
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return FailCheck("setup: " + err.Error())
	}
	env, _, err := buildMultiSigExecuteFull(client, []multiSigSigner{peer, aux[0], aux[1]}, 2, []multiSigSigner{peer}, nil, "get", "system/type/system/peer")
	if err != nil {
		return FailCheck(err.Error())
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("answered %d/%q; rev 7 G-4: a root whose verified signatures never reached threshold fails M4 — 403 capability_denied", st, code))
	}
	return PassCheck("403 capability_denied")
}

// forgedLocalSignature is a system/signature over target that NAMES the peer
// under test as signer and carries bytes made with another key. Well-formed and
// keyed by its own content hash: only verifying it against the peer's key
// tells it from a genuine one.
func forgedLocalSignature(peer multiSigSigner, by crypto.Keypair, target hash.Hash) (entity.Entity, error) {
	return types.SignatureData{
		Target:    target,
		Signer:    peer.identity.ContentHash,
		Algorithm: "ed25519",
		Signature: by.Sign(target.Bytes()),
	}.ToEntity()
}

// probeForgedLocalSignatureRoot: rust's GO-2. The withdrawal row passes whether
// "this peer signed the root" verifies or merely locates, because the harness
// carries a genuine signature; this row carries a forged one. A seat that
// locates admits the root (M6) and, reading its grantee as operator-chosen,
// binds what the request carried — every durable write the bound denies, for
// any fresh identity.
func probeForgedLocalSignatureRoot(ctx context.Context, client *PeerClient) CheckOutcome {
	const name = "multisig_root_forged_local_signature_binds_nothing"
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return toOutcome(*sk)
	}
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	xs := multiSigSigner{kp: x.Keypair(), identity: x.IdentityEntity()}
	aux, err := makeNAuxSigners(1)
	if err != nil {
		return FailCheck("setup: " + err.Error())
	}
	// 2-of-3, signed by x and "the peer": threshold is met only if the peer's
	// signature counts, so the forgery is the only thing between the request
	// and admission (M3 refuses K=1, which would refuse it for another reason).
	build := func(peerSig func(root hash.Hash) (entity.Entity, error)) (entity.Envelope, []hash.Hash, error) {
		env, root, err := buildMultiSigExecuteFull(x, []multiSigSigner{peer, xs, aux[0]}, 2, []multiSigSigner{xs}, nil, "get", "system/type/system/peer")
		if err != nil {
			return env, nil, err
		}
		ps, err := peerSig(root.ContentHash)
		if err != nil {
			return env, nil, err
		}
		env.Included[ps.ContentHash] = ps
		targets, inc, err := signedTargets(xs.kp, 2)
		if err != nil {
			return env, nil, err
		}
		for h, e := range inc {
			env.Included[h] = e
		}
		return env, append(targets, root.ContentHash), nil
	}

	env, targets, err := build(func(root hash.Hash) (entity.Entity, error) { return forgedLocalSignature(peer, xs.kp, root) })
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, _, err := x.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st == 200 {
		return FailCheck("a multi-granter root whose only 'local' signature was made with another key was ADMITTED: M6 must verify this peer's signature against its own key, not find one that names it")
	}
	root := targets[len(targets)-1]
	for _, t := range targets[:len(targets)-1] {
		if ok, err := bound(ctx, client, slotPath(xs.kp, t)); err != nil || ok {
			return FailCheck(fmt.Sprintf("a signature the forged request carried is bound at %s (bound=%v, %v): a fresh identity bought a durable write with a signature naming the peer", slotPath(xs.kp, t), ok, err))
		}
	}
	if ok, err := bound(ctx, client, slotPath(peer.kp, root)); err != nil || ok {
		return FailCheck(fmt.Sprintf("the forged signature is bound at the peer's own slot %s (bound=%v, %v)", slotPath(peer.kp, root), ok, err))
	}

	// Control: the same shape with the peer's genuine signature satisfies M6.
	ctl, _, err := build(func(root hash.Hash) (entity.Entity, error) { return signEntity(root, peer.kp, peer.identity) })
	if err != nil {
		return FailCheck("build control: " + err.Error())
	}
	if c := sendExpectAccept(x, ctl, name, k23r67); c.Severity != Pass {
		return FailCheck(fmt.Sprintf("the forged root was refused (%d/%q), but so was the control with the peer's genuine signature, so the refusal is not attributable to the forgery: %s", st, code, c.Message))
	}
	return PassCheck(fmt.Sprintf("forged: %d/%q and nothing bound; genuine: admitted", st, code))
}

// bindRootWithPeerSignature tree:puts root, carrying this peer's signature on
// it from inc, so the operation binds both (rev 9 S-10).
func bindRootWithPeerSignature(ctx context.Context, client *PeerClient, root entity.Entity, inc map[hash.Hash]entity.Entity, peerID hash.Hash) error {
	carry := map[hash.Hash]entity.Entity{}
	for h, e := range inc {
		if e.Type == types.TypePeer {
			carry[h] = e
		}
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == root.ContentHash && sd.Signer == peerID {
				carry[h] = e
			}
		}
	}
	path := fmt.Sprintf("test/rev9-signed-root/%d", time.Now().UnixNano())
	params, resource, err := tree.CreatePutRequest(path, &root)
	if err != nil {
		return err
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, serverTreeURI(client), "put", params, resource, carry)
	if err != nil {
		return err
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return fmt.Errorf("tree:put of the root answered %d/%q", st, code)
	}
	return nil
}
