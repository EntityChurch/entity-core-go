package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.25 rev 6/7 S-7 (K-23): a withdrawal does not wait for
// `threshold`; on every withdrawal the local peer must HOLD the root's group
// (a system/capability/multi-granter {signers sorted, threshold} bound at
// system/capability/multi-granters/{hex}, re-checked on lookup) or have
// SIGNED the root itself; it is charged to the withdrawing constituent,
// always; a root whose verified signatures never reached threshold is 403
// capability_denied.
func runMultiSigRev67(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catMultiSig)
	r.Declare("withdrawal_group_held_before_threshold", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23) — a 2-of-3 root signed by one constituent only, the peer under test not among the signers that signed: its withdrawal is 403 with no group held, still 403 with a DIFFERENT group bound at the group's path (a bound entity whose hash is not its path's is no group), and 200 once the operator binds the group, naming the constituent; a repeat answers the same record")
	r.Declare("withdrawal_by_constituent_without_cosignatures", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 7/9 S-7/S-10 (K-23) — a root this peer signed (its signature bound by a tree:put of the root that carried it): a constituent's withdrawal carrying only its own signature is accepted, naming that constituent")
	r.Declare("root_never_at_threshold_denied", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23) — a 2-of-3 root signed by the peer under test alone never reached threshold: 403 capability_denied (it fails M4), not capability_revoked")
	r.Declare("multisig_root_forged_local_signature_binds_nothing", "V7 §5.5 M6 and §6.5 as amended by core post-0.8.3.25 rev 7 S-7/R-1 (K-34) — a fresh identity's own multi-granter root listing the peer under test, carrying a system/signature that NAMES the peer as signer but was made with another key: not admitted (M6 verifies the local signature, it does not locate one), and nothing the request carried is bound; control: the same root with the peer's genuine signature is admitted")
	r.Declare("withdrawal_forged_local_signature_refused", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23) — a constituent's withdrawal from a root no group held here, carrying a system/signature that NAMES the peer as signer of the root but was made with the constituent's key: 403 (\"this peer has signed the root\" is a verified signature, never a located one); control: the same withdrawal is accepted once the operator binds the group")
	r.Run("withdrawal_group_held_before_threshold", func() CheckOutcome { return probeWithdrawalGroupHeld(ctx, client) })
	r.Run("withdrawal_by_constituent_without_cosignatures", func() CheckOutcome { return probeWithdrawalWithoutCosignatures(ctx, client) })
	r.Run("root_never_at_threshold_denied", func() CheckOutcome { return probeRootNeverAtThreshold(client) })
	r.Run("multisig_root_forged_local_signature_binds_nothing", func() CheckOutcome { return probeForgedLocalSignatureRoot(ctx, client) })
	r.Run("withdrawal_forged_local_signature_refused", func() CheckOutcome { return probeForgedLocalSignatureWithdrawal(ctx, client) })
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

// withdraw sends w's case-(b) revoke of root carrying base, and returns the
// status, the code, and — on 200 — the record and its hash.
func withdraw(client *PeerClient, base map[hash.Hash]entity.Entity, root hash.Hash, w multiSigSigner) (uint, string, types.CapabilityWithdrawalData, hash.Hash, error) {
	params, err := (types.CapabilityRevokeRequestData{Token: root, Reason: "validate-peer rev 7"}).ToEntity()
	if err != nil {
		return 0, "", types.CapabilityWithdrawalData{}, hash.Hash{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return 0, "", types.CapabilityWithdrawalData{}, hash.Hash{}, err
	}
	env, err := executeUnderRoot(client, base, root, w.kp, w.identity, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()), "revoke", raw, nil)
	if err != nil {
		return 0, "", types.CapabilityWithdrawalData{}, hash.Hash{}, err
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", types.CapabilityWithdrawalData{}, hash.Hash{}, err
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st != 200 {
		return st, code, types.CapabilityWithdrawalData{}, hash.Hash{}, nil
	}
	res, rec, err := decodeRevokeResult(resp)
	if err != nil {
		return st, code, types.CapabilityWithdrawalData{}, hash.Hash{}, err
	}
	var wd types.CapabilityWithdrawalData
	if rec.Type != types.TypeCapWithdrawal || ecf.Decode(rec.Data, &wd) != nil {
		return st, code, wd, hash.Hash{}, fmt.Errorf("revoke-result's record is a %q, not a withdrawal (path %q)", rec.Type, res.Path)
	}
	return st, code, wd, rec.ContentHash, nil
}

func probeWithdrawalGroupHeld(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen (it binds the group as the operator), so the row cannot run: " + err.Error())
	}
	peer, sk := peerSignerOrSkip(client, "withdrawal_group_held_before_threshold")
	if sk != nil {
		return toOutcome(*sk)
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return FailCheck("setup: " + err.Error())
	}
	signers := []multiSigSigner{peer, aux[0], aux[1]}
	env, root, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{aux[0]}, nil, "get", "system/type/system/peer", nil)
	if err != nil {
		return FailCheck(err.Error())
	}
	base := baseWithoutRequestSig(env)
	if st, code, _, _, err := withdraw(client, base, root.ContentHash, aux[0]); err != nil || st != 403 {
		return FailCheck(fmt.Sprintf("with no group held and the root not signed here, the withdrawal answered %d/%q (%v); rev 6/7: a root with neither confers nothing here and gets no durable write — 403", st, code, err))
	}
	mg := types.MultiGranter{Signers: []hash.Hash{peer.identity.ContentHash, aux[0].identity.ContentHash, aux[1].identity.ContentHash}, Threshold: 2}
	group, err := mg.GroupEntity()
	if err != nil {
		return FailCheck("build group: " + err.Error())
	}
	path := types.GroupPath(group.ContentHash)
	wrong, _ := types.MultiGranter{Signers: mg.GroupForm().Signers[:2], Threshold: 2}.GroupEntity()
	if _, err := client.TreePut(ctx, path, wrong); err != nil {
		return FailCheck("bind a different group at the group's path: " + err.Error())
	}
	if st, code, _, _, err := withdraw(client, base, root.ContentHash, aux[0]); err != nil || st != 403 {
		return FailCheck(fmt.Sprintf("with a DIFFERENT group bound at the group's path, the withdrawal answered %d/%q (%v); rev 7: the lookup re-checks the bound entity's hash against its path — anything else is no group", st, code, err))
	}
	if _, err := client.TreePut(ctx, path, group); err != nil {
		return FailCheck("bind the group: " + err.Error())
	}
	st, code, wd, rec, err := withdraw(client, base, root.ContentHash, aux[0])
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("with the group held, the pre-threshold withdrawal answered %d/%q (%v); rev 6: accepted. Where to look: threshold is not a condition of a withdrawal, including at the chain step that admits the revoke (S-7) — a §5.5 M4 count ahead of the withdrawal arm refuses every pre-threshold row", st, code, err))
	}
	if wd.Signer != aux[0].identity.ContentHash {
		return FailCheck(fmt.Sprintf("the withdrawal names signer %s; it must be the withdrawing constituent", wd.Signer))
	}
	if st, _, _, rec2, err := withdraw(client, base, root.ContentHash, aux[0]); err != nil || st != 200 || rec2 != rec {
		return FailCheck(fmt.Sprintf("a repeat withdrawal answered %d with record %s, want the same record %s (rev 7 G-3: a repeat answers the bound record) (%v)", st, rec2, rec, err))
	}
	return PassCheck("403 with no group, 403 with a different group at the path, 200 with the group held, naming the constituent; the repeat answered the same record")
}

func probeWithdrawalWithoutCosignatures(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen, so the row cannot run: " + err.Error())
	}
	peer, sk := peerSignerOrSkip(client, "withdrawal_by_constituent_without_cosignatures")
	if sk != nil {
		return toOutcome(*sk)
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return FailCheck("setup: " + err.Error())
	}
	signers := []multiSigSigner{peer, aux[0], aux[1]}
	env, root, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{peer, aux[0]}, nil, "get", "system/type/system/peer", nil)
	if err != nil {
		return FailCheck(err.Error())
	}
	if c := sendExpectAccept(client, env, "withdrawal_by_constituent_without_cosignatures", k23r67); c.Severity != Pass {
		return FailCheck("positive control: the root's first use was not admitted: " + c.Message)
	}
	// Rev 9 S-10: carrying the peer's signature on the first use bound
	// nothing. A peer that signed the root during approval did so by its own
	// act, which binds its signature here; the harness models that act with a
	// tree:put of the root carrying that signature, which binds both.
	if err := bindRootWithPeerSignature(ctx, client, root, env.Included, peer.identity.ContentHash); err != nil {
		return FailCheck("could not bind the root with this peer's signature, so the row cannot run: " + err.Error())
	}
	// Only the withdrawer's own signature on the root, and the identities.
	base := map[hash.Hash]entity.Entity{root.ContentHash: root}
	for h, e := range env.Included {
		switch e.Type {
		case types.TypePeer:
			base[h] = e
		case types.TypeSignature:
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == root.ContentHash && sd.Signer == aux[0].identity.ContentHash {
				base[h] = e
			}
		}
	}
	st, code, wd, _, err := withdraw(client, base, root.ContentHash, aux[0])
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("a constituent's withdrawal of a root this peer signed, carrying only its own signature, answered %d/%q (%v); rev 7: group held OR root signed here — the peer signed it. Where to look: the peer's signature on the root was bound by a tree:put of the root that carried it (rev 9 S-10: the operation that binds an entity binds the signatures carried over it), so \"signed here\" must read it — and threshold is not a condition of a withdrawal at the chain step either (S-7)", st, code, err))
	}
	if wd.Signer != aux[0].identity.ContentHash {
		return FailCheck(fmt.Sprintf("the withdrawal names signer %s, not the withdrawing constituent", wd.Signer))
	}
	return PassCheck("accepted without the co-signatures, naming the constituent")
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
	env, _, err := buildMultiSigExecuteFull(client, []multiSigSigner{peer, aux[0], aux[1]}, 2, []multiSigSigner{peer}, nil, "get", "system/type/system/peer", nil)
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
		env, root, err := buildMultiSigExecuteFull(x, []multiSigSigner{peer, xs, aux[0]}, 2, []multiSigSigner{xs}, nil, "get", "system/type/system/peer", audienceDefault)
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

// probeForgedLocalSignatureWithdrawal is the withdrawal arm of GO-2: S-7
// accepts a pre-threshold withdrawal when the group is held here OR this peer
// signed the root. No group is held, and the only "peer" signature is forged.
func probeForgedLocalSignatureWithdrawal(ctx context.Context, client *PeerClient) CheckOutcome {
	const name = "withdrawal_forged_local_signature_refused"
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen, so the control cannot run: " + err.Error())
	}
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return toOutcome(*sk)
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return FailCheck("setup: " + err.Error())
	}
	mg := types.MultiGranter{Signers: []hash.Hash{peer.identity.ContentHash, aux[0].identity.ContentHash, aux[1].identity.ContentHash}, Threshold: 2}
	env, root, err := buildMultiSigExecuteFull(client, []multiSigSigner{peer, aux[0], aux[1]}, 2, []multiSigSigner{aux[0]}, nil, "get", "system/type/system/peer", audienceDefault)
	if err != nil {
		return FailCheck(err.Error())
	}
	base := baseWithoutRequestSig(env)
	forged, err := forgedLocalSignature(peer, aux[0].kp, root.ContentHash)
	if err != nil {
		return FailCheck("forge: " + err.Error())
	}
	withForged := map[hash.Hash]entity.Entity{forged.ContentHash: forged}
	for h, e := range base {
		withForged[h] = e
	}
	st, code, _, _, err := withdraw(client, withForged, root.ContentHash, aux[0])
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st == 200 {
		return FailCheck("a withdrawal from a root no group held here was ACCEPTED on a signature that names the peer as signer but was made with the constituent's key: \"this peer has signed the root\" must verify the signature against this peer's key, never locate one (rust GO-2)")
	}
	group, err := mg.GroupEntity()
	if err != nil {
		return FailCheck("build group: " + err.Error())
	}
	if _, err := client.TreePut(ctx, types.GroupPath(group.ContentHash), group); err != nil {
		return FailCheck("control: bind the group: " + err.Error())
	}
	cst, ccode, _, _, err := withdraw(client, base, root.ContentHash, aux[0])
	if err != nil || cst != 200 {
		return FailCheck(fmt.Sprintf("the forged withdrawal was refused (%d/%q), but the control — the same withdrawal with the group held — answered %d/%q (%v), so the refusal is not attributable to the forgery", st, code, cst, ccode, err))
	}
	return PassCheck(fmt.Sprintf("forged: %d/%q; with the group held: accepted", st, code))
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
