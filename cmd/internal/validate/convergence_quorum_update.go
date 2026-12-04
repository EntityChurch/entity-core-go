package validate

import (
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Two rows over QUORUM §4.2's walk of the quorum-update chain, found while
// building companion DRAFT 10 at go (go's -11-01 packet to arch). Each turns
// on a statement nobody signed, so each has one answer under any reading:
//
//   - an unsigned quorum-update changes nothing: quorum:update over a 1-of-1
//     quorum Q = [F], no signature carried and none written → a statement
//     signed by the update's new signer N alone is not Q's, and one signed by
//     F is. go answered the reverse until 2026-11-01: its walk counted any
//     indexed update, and :update cleared the cache itself. Control: the same
//     update over a second quorum with F's signature carried → N's statement
//     is Q2's.
//   - the walk terminates on a statement about its own update: over Q2 (the
//     signed update in effect), an unsigned attestation whose attesting is
//     Q2 and which names supersedes: the update → quorum:verify still answers
//     200 and N's statement is Q2's. Item 26 judged that successor by Q2's
//     current signer set, which is the set being computed; go recursed until
//     its stack overflowed and the peer process died. A peer that crashes
//     here answers nothing to every row after it. Proposal POST-0.8.3.31-A
//     E8 puts it there again: the statement's kind is validate-junk, not
//     quorum-update or revocation, so §4.4 judges it by case 5 (Q2's current
//     set), not by the update's set (case 3). What keeps that from
//     re-entering the walk is E9: the walk reads only quorum-update
//     statements and filters by kind before any verifier runs. The answer
//     the row expects is unchanged. Its statement attests N, not Q2: §4.2's
//     walk does not filter on attested, so E9's kind filter is what excludes
//     it there, but go's chainWalk.links also requires attested == Q2, so at
//     go this row does not isolate the kind filter (ext/quorum's
//     TestT1b_TheWalkNeverVerifiesANonUpdateNamingAnOwnEvent does).

const (
	rowQuorumUnsignedUpdate     = "quorum_unsigned_update_changes_nothing"
	rowQuorumWalkTerminatesSelf = "quorum_walk_terminates_on_a_statement_about_its_own_update"
)

type qupdObservation struct {
	unsignedN, unsignedF bool
	signedN, signedF     bool
	builtOther           string

	termStatus uint
	termCode   string
	termN      bool
	termErr    string
}

func addQuorumUpdateRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQuorumUnsignedUpdate, "EXTENSION-QUORUM §3.2, §4.2 with the post-0.8.3.30 C extension companion DRAFT 3 item 15 (a statement counts only if verified) — quorum:update over a 1-of-1 quorum Q = [F] to new_signers [N], nothing signed: quorum:verify of a statement signed by N alone → not valid, by F → valid; control: the same update over Q2 with F's signature carried in included → N's statement valid")
	r.Declare(rowQuorumWalkTerminatesSelf, "EXTENSION-QUORUM §4.2, §5.2 with the post-0.8.3.30 C extension companion DRAFT 10 item 26, and proposal POST-0.8.3.31-A E8/E9 — Q2's signed update in effect; an unsigned validate-junk attestation attesting Q2 that names supersedes: the update, created through attestation:create (E8: not a quorum-update, so judged by Q2's current set, case 5; E9: the walk never verifies it) → quorum:verify on Q2 answers 200 and a statement signed by N is valid (the walk terminates; the junk statement counts for nothing)")

	var (
		built bool
		obs   *qupdObservation
		err   error
	)
	fixture := func() (*qupdObservation, error) {
		if !built {
			built = true
			obs, err = runQuorumUpdateFixture(ctx, a, suffix)
		}
		return obs, err
	}

	r.Run(rowQuorumUnsignedUpdate, func() CheckOutcome {
		o, err := fixture()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if o.unsignedN || !o.unsignedF {
			return FailCheck(fmt.Sprintf("after an UNSIGNED quorum:update of Q to [N], N's statement valid=%v (want false), F's valid=%v (want true): the walk counted an update no one signed, so any party that can bind one quorum-update owns the quorum's signer set", o.unsignedN, o.unsignedF))
		}
		if o.builtOther != "" {
			return FailCheck("control unattributable: " + o.builtOther)
		}
		if !o.signedN || o.signedF {
			return FailCheck(fmt.Sprintf("control: after quorum:update of Q2 to [N] with F's signature carried, N's statement valid=%v (want true), F's valid=%v (want false): a signed update does not take effect, so the refusal above proves nothing", o.signedN, o.signedF))
		}
		return PassCheck("an unsigned quorum:update changed nothing (N invalid, F valid); control: signed by F, the update is in effect (N valid, F invalid)")
	})

	r.Run(rowQuorumWalkTerminatesSelf, func() CheckOutcome {
		o, err := fixture()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if o.termErr != "" {
			return FailCheck(o.termErr)
		}
		if o.termStatus != 200 {
			return FailCheck(fmt.Sprintf("with an unsigned attestation naming supersedes: Q2's update, quorum:verify on Q2 answered %d %q; want 200", o.termStatus, o.termCode))
		}
		if !o.termN {
			return FailCheck("with an unsigned attestation naming supersedes: Q2's update, N's statement is no longer Q2's: an unsigned successor superseded a signed update")
		}
		return PassCheck("quorum:verify answered, and the unsigned successor of Q2's update counted for nothing")
	})
}

func runQuorumUpdateFixture(ctx context.Context, a *PeerClient, suffix string) (*qupdObservation, error) {
	o := &qupdObservation{}
	base := "validate/qupd/" + suffix
	keys, err := makeNAuxSigners(2)
	if err != nil {
		return nil, err
	}
	f, n := keys[0], keys[1]
	for i, k := range keys {
		if _, err := a.TreePut(ctx, fmt.Sprintf("%s/key-%d-identity", base, i), k.identity); err != nil {
			return nil, fmt.Errorf("stage key %d: %w", i, err)
		}
	}
	idClient := identitysdk.NewClient(a)
	st, q1, err := idClient.CreateQuorum(ctx, []hash.Hash{f.identity.ContentHash}, 1, "qupd-unsigned-"+suffix)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("create_quorum Q: status=%d err=%v", st, err)
	}
	st, q2, err := idClient.CreateQuorum(ctx, []hash.Hash{f.identity.ContentHash}, 1, "qupd-signed-"+suffix)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("create_quorum Q2: status=%d err=%v", st, err)
	}

	// Q: the update, nothing signed.
	if _, _, err := qupdUpdate(ctx, a, q1.QuorumID, n.identity.ContentHash, nil); err != nil {
		return nil, err
	}
	if o.unsignedN, err = qupdVerify(ctx, a, base, "u-n", n, q1.QuorumID); err != nil {
		return nil, err
	}
	if o.unsignedF, err = qupdVerify(ctx, a, base, "u-f", f, q1.QuorumID); err != nil {
		return nil, err
	}

	// Q2: the same update, F's signature carried.
	updHash, built, err := qupdUpdate(ctx, a, q2.QuorumID, n.identity.ContentHash, &f)
	if err != nil {
		return nil, err
	}
	if updHash != built {
		o.builtOther = fmt.Sprintf("quorum:update built %s, not %s, the §3.2 shape {attesting, attested: Q2, properties {kind, new_signers, new_threshold}} the carried signature is over", updHash, built)
		return o, nil
	}
	if o.signedN, err = qupdVerify(ctx, a, base, "s-n", n, q2.QuorumID); err != nil {
		return nil, err
	}
	if o.signedF, err = qupdVerify(ctx, a, base, "s-f", f, q2.QuorumID); err != nil {
		return nil, err
	}

	// The junk successor of Q2's update.
	junkProps, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: "validate-junk"})
	if err != nil {
		return nil, err
	}
	junk := types.AttestationData{Attesting: q2.QuorumID, Attested: n.identity.ContentHash, Properties: junkProps, Supersedes: &updHash}
	params, err := types.AttestationCreateRequestData{AttestationData: junk}.ToEntity()
	if err != nil {
		return nil, err
	}
	junkPath := "/" + string(a.RemotePeerID()) + "/" + base + "/junk"
	resp, env, _, err := a.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/system/attestation", a.RemotePeerID()), "create", params,
		&types.ResourceTarget{Targets: []string{junkPath}})
	if err != nil {
		o.termErr = "attestation:create of the unsigned successor: " + err.Error()
		return o, nil
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		o.termErr = fmt.Sprintf("attestation:create of the unsigned successor answered %d %q; want 200 (§6.1: create writes, a reader verifies)", resp.Status, code)
		return o, nil
	}
	o.termStatus, o.termCode, o.termN, err = qupdVerifyStatus(ctx, a, base, "t-n", n, q2.QuorumID)
	if err != nil {
		o.termErr = "quorum:verify after the unsigned successor: " + err.Error() + " — a peer whose walk does not terminate stops answering"
	}
	return o, nil
}

// qupdUpdate sends quorum:update of quorumID to [newSigner], threshold 1,
// with signer's signature over the expected update entity carried when
// signer is set. It returns the peer's update_hash and the hash of the §3.2
// shape the signature is over.
func qupdUpdate(ctx context.Context, a *PeerClient, quorumID, newSigner hash.Hash, signer *multiSigSigner) (hash.Hash, hash.Hash, error) {
	props, err := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
		NewSigners: []hash.Hash{newSigner}, NewThreshold: 1})
	if err != nil {
		return hash.Hash{}, hash.Hash{}, err
	}
	expected, err := types.AttestationData{Attesting: quorumID, Attested: quorumID, Properties: props}.ToEntity()
	if err != nil {
		return hash.Hash{}, hash.Hash{}, err
	}
	params, err := types.QuorumUpdateRequestData{QuorumID: quorumID, NewSigners: []hash.Hash{newSigner}, NewThreshold: 1}.ToEntity()
	if err != nil {
		return hash.Hash{}, hash.Hash{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	if signer != nil {
		sig, err := types.SignatureData{Target: expected.ContentHash, Signer: signer.identity.ContentHash,
			Signature: signer.kp.Sign(expected.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			return hash.Hash{}, hash.Hash{}, err
		}
		inc[sig.ContentHash] = sig
		inc[signer.identity.ContentHash] = signer.identity
	}
	// The resource names the quorum, the subject the update acts on; the
	// event path is the handler's to derive (companion DRAFT 14 item 44:
	// any other target is 400 invalid_request). This row named the event
	// path until 2026-11-03.
	qPath := "/" + string(a.RemotePeerID()) + "/system/quorum/" + hex.EncodeToString(quorumID.Bytes())
	env, _, err := a.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID()), "update", params,
		&types.ResourceTarget{Targets: []string{qPath}}, inc)
	if err != nil {
		return hash.Hash{}, hash.Hash{}, fmt.Errorf("quorum:update: %w", err)
	}
	st, code, rd, err := extractStatusAndCode(env)
	if err != nil {
		return hash.Hash{}, hash.Hash{}, fmt.Errorf("quorum:update: %w", err)
	}
	if st != 200 {
		return hash.Hash{}, hash.Hash{}, fmt.Errorf("quorum:update answered %d %q", st, code)
	}
	var res types.QuorumUpdateResultData
	if _, err := decodeResultData(rd, &res); err != nil {
		return hash.Hash{}, hash.Hash{}, fmt.Errorf("decode quorum:update: %w", err)
	}
	return res.UpdateHash, expected.ContentHash, nil
}

func qupdVerify(ctx context.Context, a *PeerClient, base, tag string, signer multiSigSigner, quorumID hash.Hash) (bool, error) {
	st, code, valid, err := qupdVerifyStatus(ctx, a, base, tag, signer, quorumID)
	if err != nil {
		return false, err
	}
	if st != 200 {
		return false, fmt.Errorf("quorum:verify %s answered %d %q; want 200 {valid}", tag, st, code)
	}
	return valid, nil
}

func qupdVerifyStatus(ctx context.Context, a *PeerClient, base, tag string, signer multiSigSigner, quorumID hash.Hash) (uint, string, bool, error) {
	gPath := "system/quorum/" + hex.EncodeToString(quorumID.Bytes())
	return qrevVerifyOn(ctx, a, base, tag, signer, quorumID, gPath)
}
