package validate

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The attestation half of post-0.8.3.30 C §6 and the extension companion's
// §4 (PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-
// VERIFIER-IS-THE-SIGNER-S-KEY-TYPE DRAFT 3): every reader of a signed
// statement applies §3.5's read recipe on every candidate, and the operation
// that creates a statement keeps its entitled signers' signatures and nothing
// else. The core has no operation of its own that reads a signature from a
// pointer for a caller, so C's "not found is not unsigned" row is driven here.
const companionRef = "ATTESTATION §4.0, §9.1 as amended by the post-0.8.3.30 C extension companion DRAFT 3"

const (
	rowCNotFoundIsNotUnsigned = "signature_not_found_is_not_unsigned"
	rowAttF178                = "attestation_signature_over_another_target_is_not_found"
	rowAttAlgorithmIgnored    = "attestation_algorithm_is_ignored"
	rowAttCreateKeepsEntitled = "attestation_create_keeps_entitled_signers_only"
	rowAttRelabelIsSigners    = "attestation_relabel_is_the_signers_signature"
	rowAttCarriedRelabel      = "attestation_carried_relabel_is_not_found"
	rowAttStrictExactSet      = "signature_strict_verification_refuses_the_exact_set"
	rowAttUnsignedSupersede   = "attestation_unsigned_supersession_does_not_kill"
)

func declareAttestationCRows(r *CheckRunner) {
	r.Declare(rowCNotFoundIsNotUnsigned, "V7 §3.5 as amended by post-0.8.3.30 C DRAFT 3 item 2 — with junk at the attester's pointer, attestation:verify with the genuine signature carried in included is valid; control: junk alone is not valid")
	r.Declare(rowAttRelabelIsSigners, "V7 §3.5 as amended by post-0.8.3.30 C DRAFT 3 item 2 (F173) — the attester's own signature bytes with signer rewritten (a same-key system/peer with a further member), and separately with target rewritten, at the attester's pointer: attestation:verify with nothing carried is valid")
	r.Declare(rowAttCarriedRelabel, "V7 §3.5 as amended by post-0.8.3.30 C DRAFT 7 item 2 (F188) — the attester's own signature bytes with signer rewritten (a same-key system/peer with a further member), and separately with target rewritten, carried only in included with the attester's pointer empty: attestation:verify is not valid; control: the same signature with its fields intact, carried → valid")
	r.Declare(rowAttUnsignedSupersede, "ATTESTATION §4.3 as amended by the post-0.8.3.30 C extension companion DRAFT 3 item 15 — A created with its attester's signature is valid; B naming supersedes: A, created with no signature anywhere, leaves A valid; control: the attester's signature over B at its pointer → A not valid")
	r.Declare(rowAttStrictExactSet, "V7 §7.3 as amended by post-0.8.3.30 C DRAFT 3 item 7 (F175 §5, F181) — an attestation by an Ed25519 identity whose key is the identity point, with A = R = identity and S = 0, carried (F181); the same with A encoded non-canonically (y = p + 1); and with A of order 2: each not valid; control: the client's genuine signature carried is valid")
	r.Declare(rowAttF178, "ATTESTATION §4.0 as amended by the post-0.8.3.30 C extension companion DRAFT 3 item 1 (F178) — the attester's genuine signature over another entity X, at its pointer for the attestation T, does not make T verify; control: its signature over T there does")
	r.Declare(rowAttAlgorithmIgnored, "ATTESTATION §4.0 as amended by the post-0.8.3.30 C extension companion DRAFT 3 item 1 — the attester's stored signature with algorithm rewritten, and separately absent, verifies")
	r.Declare(rowAttSupersedePreviousNotHeld, attSupersedeAdmitRef)
	r.Declare(rowAttCreateKeepsEntitled, "ATTESTATION §9.1 as amended by the post-0.8.3.30 C extension companion DRAFT 3 item 23 — attestation:create carrying the attester's signature and a fresh key's signature over the attestation: afterwards the attester's is at its pointer and the fresh key's is not")
}

func runAttestationCRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	gate := func(op string, f func() CheckOutcome) func() CheckOutcome {
		return func() CheckOutcome {
			if out, ok := r.Require("handler_op_" + op); !ok {
				return out
			}
			return f()
		}
	}
	r.Run(rowCNotFoundIsNotUnsigned, gate("verify", func() CheckOutcome { return probeCNotFoundIsNotUnsigned(ctx, client) }))
	r.Run(rowAttF178, gate("verify", func() CheckOutcome { return probeAttF178(ctx, client) }))
	r.Run(rowAttAlgorithmIgnored, gate("verify", func() CheckOutcome { return probeAttAlgorithmIgnored(ctx, client) }))
	r.Run(rowAttCreateKeepsEntitled, gate("create", func() CheckOutcome { return probeAttCreateKeepsEntitled(ctx, client) }))
	r.Run(rowAttRelabelIsSigners, gate("verify", func() CheckOutcome { return probeAttRelabelIsSigners(ctx, client) }))
	r.Run(rowAttCarriedRelabel, gate("verify", func() CheckOutcome { return probeAttCarriedRelabel(ctx, client) }))
	r.Run(rowAttStrictExactSet, gate("verify", func() CheckOutcome { return probeAttStrictExactSet(ctx, client) }))
	r.Run(rowAttUnsignedSupersede, gate("create", func() CheckOutcome { return probeAttUnsignedSupersedeDoesNotKill(ctx, client) }))
	r.Run(rowAttSupersedePreviousNotHeld, gate("supersede", func() CheckOutcome { return probeAttSupersedePreviousNotHeld(ctx, client) }))
}

// cAttestation is a fresh attestation by the client's identity about a fresh
// subject. Never about the client's own identity: identity's chain walk
// (DefaultFindAuthorizing) counts every live attestation targeting a peer and
// breaks ties by lowest hash, so an attestation about the harness identity
// competes with the controller cert another category issues for it.
func cAttestation(client *PeerClient, tag string) (types.AttestationData, entity.Entity, error) {
	id := client.IdentityEntity()
	subject, err := cFreshTarget("subject-" + tag)
	if err != nil {
		return types.AttestationData{}, entity.Entity{}, err
	}
	a := types.AttestationData{Attesting: id.ContentHash, Attested: subject.ContentHash,
		Properties: map[string]cbor.RawMessage{"c": mustCBOR(fmt.Sprintf("%s-%d", tag, time.Now().UnixNano()))}}
	raw, err := ecf.Encode(a)
	if err != nil {
		return a, entity.Entity{}, err
	}
	e, err := entity.NewEntity(types.TypeAttestation, cbor.RawMessage(raw))
	return a, e, err
}

// cVerify sends attestation:verify for att with att, the client's identity
// and extras in `included`, and returns whether it is valid.
func cVerify(ctx context.Context, client *PeerClient, att entity.Entity, extras map[hash.Hash]entity.Entity) (bool, string, error) {
	id := client.IdentityEntity()
	inc := map[hash.Hash]entity.Entity{id.ContentHash: id, att.ContentHash: att}
	for h, e := range extras {
		inc[h] = e
	}
	params, err := types.AttestationVerifyRequestData{AttestationHash: att.ContentHash}.ToEntity()
	if err != nil {
		return false, "", err
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/attestation", client.RemotePeerID()), "verify", params, nil, inc)
	if err != nil {
		return false, "", err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return false, "", err
	}
	if rd.Status != 200 {
		return false, "", fmt.Errorf("attestation:verify answered %d", rd.Status)
	}
	var vr types.AttestationVerifyResultData
	if _, err := decodeResultData(rd, &vr); err != nil {
		return false, "", err
	}
	return vr.Valid, vr.Reason, nil
}

// cPutAtOwnPointer writes e at the client's pointer for target. ok is false
// (with a skip outcome) when the connection cap does not cover the write.
func cPutAtOwnPointer(ctx context.Context, client *PeerClient, target hash.Hash, e entity.Entity, extras map[hash.Hash]entity.Entity) (*CheckOutcome, error) {
	p := signerSlot(client.LocalPeerID(), target)
	st, code, err := putEntityAt(ctx, client, p, e, extras)
	if err != nil {
		return nil, err
	}
	if uncovered(st, code) {
		o := SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", p, st, code))
		return &o, nil
	}
	if st != 200 {
		return nil, fmt.Errorf("tree:put at %s answered %d/%q, want 200 (no write rule, post-0.8.3.30 C)", p, st, code)
	}
	return nil, nil
}

func probeCNotFoundIsNotUnsigned(ctx context.Context, client *PeerClient) CheckOutcome {
	_, att, err := cAttestation(client, "not-found")
	if err != nil {
		return FailCheck(err.Error())
	}
	kp, id := client.Keypair(), client.IdentityEntity()
	junk, err := types.SignatureData{Target: att.ContentHash, Signer: id.ContentHash, Signature: make([]byte, 64)}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	genuine, err := types.SignatureData{Target: att.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(att.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if o, err := cPutAtOwnPointer(ctx, client, att.ContentHash, junk, nil); err != nil {
		return FailCheck(err.Error())
	} else if o != nil {
		return *o
	}
	valid, reason, err := cVerify(ctx, client, att, nil)
	if err != nil {
		return FailCheck("verify with junk at the pointer: " + err.Error())
	}
	if valid {
		return FailCheck(fmt.Sprintf("%s: control: with only junk at the attester's pointer, attestation:verify answered valid — bytes that do not verify are not the attester's signature (%s item 2)", rowCNotFoundIsNotUnsigned, cRef))
	}
	valid, reason2, err := cVerify(ctx, client, att, map[hash.Hash]entity.Entity{genuine.ContentHash: genuine})
	if err != nil {
		return FailCheck("verify with the genuine signature carried: " + err.Error())
	}
	if !valid {
		return FailCheck(fmt.Sprintf("%s: with junk at the pointer and the genuine signature carried in included, attestation:verify answered not valid (%q) — what fails at the pointer is not found there, never a finding that the attester did not sign (%s item 2)", rowCNotFoundIsNotUnsigned, reason2, cRef))
	}
	return PassCheck(fmt.Sprintf("junk at the pointer alone: not valid (%q); with the genuine signature carried: valid", reason))
}

// probeAttRelabelIsSigners: the attester's own signature bytes with `signer`
// rewritten to a same-key system/peer with a further member (F173), at the
// attester's pointer, nothing carried → valid. The fields locate; the math
// judges (core C DRAFT 3 item 2): no field is compared at a pointer.
func probeAttRelabelIsSigners(ctx context.Context, client *PeerClient) CheckOutcome {
	_, att, err := cAttestation(client, "relabel")
	if err != nil {
		return FailCheck(err.Error())
	}
	kp := client.Keypair()
	raw, err := ecf.Encode(map[string]any{"public_key": []byte(kp.PublicKey), "key_type": crypto.KeyTypeString(kp.KeyType), "x": uint64(1)})
	if err != nil {
		return FailCheck(err.Error())
	}
	second, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, raw) // a system/peer is pinned to the floor (§4.5a item 1a), whatever the run's format
	if err != nil {
		return FailCheck(err.Error())
	}
	other, err := cFreshTarget("relabel-other")
	if err != nil {
		return FailCheck(err.Error())
	}
	bytes := kp.Sign(att.ContentHash.Bytes())
	for _, rl := range []struct {
		what string
		sd   types.SignatureData
	}{
		{"signer rewritten", types.SignatureData{Target: att.ContentHash, Signer: second.ContentHash, Signature: bytes}},
		{"target rewritten", types.SignatureData{Target: other.ContentHash, Signer: client.IdentityEntity().ContentHash, Signature: bytes}},
	} {
		e, err := rl.sd.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		if o, err := cPutAtOwnPointer(ctx, client, att.ContentHash, e, map[hash.Hash]entity.Entity{second.ContentHash: second}); err != nil {
			return FailCheck(err.Error())
		} else if o != nil {
			return *o
		}
		valid, reason, err := cVerify(ctx, client, att, nil)
		if err != nil {
			return FailCheck(fmt.Sprintf("verify with the relabel (%s) at the pointer: %v", rl.what, err))
		}
		if !valid {
			return FailCheck(fmt.Sprintf("%s: the attester's own signature bytes with %s, at its pointer, answered not valid (%q) — its bytes verify over the attestation under the attester's key, so it is the attester's signature; a comparison against a field a third party controls only refuses genuine signatures (%s item 2)", rowAttRelabelIsSigners, rl.what, reason, cRef))
		}
	}
	return PassCheck("the attester's bytes at its pointer with signer rewritten, and with target rewritten: each valid")
}

// probeAttCarriedRelabel: in included a candidate is a system/signature whose
// target and signer name what is asked, and nothing else carried is one
// (companion DRAFT 7 §0, core C DRAFT 7 item 2, F188). The same relabels that
// are the attester's signature at its pointer are not found when carried.
func probeAttCarriedRelabel(ctx context.Context, client *PeerClient) CheckOutcome {
	_, att, err := cAttestation(client, "carried-relabel")
	if err != nil {
		return FailCheck(err.Error())
	}
	kp := client.Keypair()
	raw, err := ecf.Encode(map[string]any{"public_key": []byte(kp.PublicKey), "key_type": crypto.KeyTypeString(kp.KeyType), "x": uint64(1)})
	if err != nil {
		return FailCheck(err.Error())
	}
	second, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, raw) // a system/peer is pinned to the floor (§4.5a item 1a), whatever the run's format
	if err != nil {
		return FailCheck(err.Error())
	}
	other, err := cFreshTarget("carried-relabel-other")
	if err != nil {
		return FailCheck(err.Error())
	}
	bytes := kp.Sign(att.ContentHash.Bytes())
	id := client.IdentityEntity()
	for _, rl := range []struct {
		what string
		sd   types.SignatureData
	}{
		{"signer rewritten", types.SignatureData{Target: att.ContentHash, Signer: second.ContentHash, Signature: bytes}},
		{"target rewritten", types.SignatureData{Target: other.ContentHash, Signer: id.ContentHash, Signature: bytes}},
	} {
		e, err := rl.sd.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		valid, _, err := cVerify(ctx, client, att, map[hash.Hash]entity.Entity{e.ContentHash: e, second.ContentHash: second})
		if err != nil {
			return FailCheck(fmt.Sprintf("verify with the relabel (%s) carried: %v", rl.what, err))
		}
		if valid {
			return FailCheck(fmt.Sprintf("%s: the attester's bytes with %s, carried only in included and the pointer empty, answered valid — in included the fields locate, so a relabel is not a candidate (V7 §3.5, post-0.8.3.30 C DRAFT 7 item 2, F188)", rowAttCarriedRelabel, rl.what))
		}
	}
	intact, err := types.SignatureData{Target: att.ContentHash, Signer: id.ContentHash, Signature: bytes}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	valid, reason, err := cVerify(ctx, client, att, map[hash.Hash]entity.Entity{intact.ContentHash: intact})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if !valid {
		return FailCheck(fmt.Sprintf("%s: control: the attester's signature with its fields intact, carried, answered not valid (%q)", rowAttCarriedRelabel, reason))
	}
	return PassCheck("carried with signer rewritten, and with target rewritten: each not valid; carried intact: valid")
}

func probeAttF178(ctx context.Context, client *PeerClient) CheckOutcome {
	_, att, err := cAttestation(client, "f178")
	if err != nil {
		return FailCheck(err.Error())
	}
	x, err := cFreshTarget("f178-x")
	if err != nil {
		return FailCheck(err.Error())
	}
	overX, id, err := signFor(client.Keypair(), x.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if o, err := cPutAtOwnPointer(ctx, client, att.ContentHash, overX, map[hash.Hash]entity.Entity{id.ContentHash: id}); err != nil {
		return FailCheck(err.Error())
	} else if o != nil {
		return *o
	}
	if valid, _, err := cVerify(ctx, client, att, nil); err != nil {
		return FailCheck("verify: " + err.Error())
	} else if valid {
		return FailCheck(fmt.Sprintf("%s: the attester's genuine signature over another entity, at its pointer for the attestation, made the attestation verify — the lookup must check target and verify over the asked hash (%s item 1, F178)", rowAttF178, companionRef))
	}
	overT, _, err := signFor(client.Keypair(), att.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if o, err := cPutAtOwnPointer(ctx, client, att.ContentHash, overT, nil); err != nil {
		return FailCheck(err.Error())
	} else if o != nil {
		return *o
	}
	if valid, reason, err := cVerify(ctx, client, att, nil); err != nil || !valid {
		return FailCheck(fmt.Sprintf("%s: control: the attester's signature over the attestation at its pointer did not verify (%q, %v)", rowAttF178, reason, err))
	}
	if valid, _, err := cVerify(ctx, client, mustAtt(client, "f178-none"), nil); err != nil || valid {
		return FailCheck(fmt.Sprintf("%s: control: an attestation with no signature anywhere answered valid=%v (%v)", rowAttF178, valid, err))
	}
	return PassCheck("a signature over another entity at the pointer: not valid; over the attestation: valid; none: not valid")
}

func mustAtt(client *PeerClient, tag string) entity.Entity {
	_, e, _ := cAttestation(client, tag)
	return e
}

func probeAttAlgorithmIgnored(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, id := client.Keypair(), client.IdentityEntity()
	for _, alg := range []any{"ed448", "x-not-a-key-type", uint64(7)} {
		_, att, err := cAttestation(client, "alg")
		if err != nil {
			return FailCheck(err.Error())
		}
		// A leftover `algorithm` member (core C DRAFT 3 item 7a): removed
		// from the type, MUST-ignored on receipt.
		sig, err := entity.NewEntity(types.TypeSignature, mustEncode(map[string]any{
			"target": att.ContentHash, "signer": id.ContentHash, "signature": kp.Sign(att.ContentHash.Bytes()), "algorithm": alg,
		}))
		if err != nil {
			return FailCheck(err.Error())
		}
		if o, err := cPutAtOwnPointer(ctx, client, att.ContentHash, sig, nil); err != nil {
			return FailCheck(err.Error())
		} else if o != nil {
			return *o
		}
		if valid, reason, err := cVerify(ctx, client, att, nil); err != nil || !valid {
			return FailCheck(fmt.Sprintf("%s: the stored signature with a leftover algorithm member %v did not verify (%q, %v) — the verifier is dispatched from key_type and the member is MUST-ignored (%s item 1)", rowAttAlgorithmIgnored, alg, reason, err, companionRef))
		}
	}
	return PassCheck("the stored signature with a leftover algorithm member (three values): each verifies")
}

func probeAttCreateKeepsEntitled(ctx context.Context, client *PeerClient) CheckOutcome {
	a, att, err := cAttestation(client, "create")
	if err != nil {
		return FailCheck(err.Error())
	}
	own, id, err := signFor(client.Keypair(), att.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	fresh, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	other, otherID, err := signFor(fresh, att.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	params, err := types.AttestationCreateRequestData{AttestationData: a}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	path := fmt.Sprintf("test/c-attestation/%d", time.Now().UnixNano())
	inc := map[hash.Hash]entity.Entity{id.ContentHash: id, own.ContentHash: own, other.ContentHash: other, otherID.ContentHash: otherID}
	env, _, err := client.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/attestation", client.RemotePeerID()), "create", params,
		&types.ResourceTarget{Targets: []string{path}}, inc)
	if err != nil {
		return FailCheck("create: " + err.Error())
	}
	st, code, rd, err := extractStatusAndCode(env)
	if err != nil {
		return FailCheck("create: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover attestation:create at %s (%d/%q) — unmeasured", path, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s: attestation:create answered %d/%q, want 200", rowAttCreateKeepsEntitled, st, code))
	}
	var cr types.AttestationCreateResultData
	if _, err := decodeResultData(rd, &cr); err != nil || cr.AttestationHash != att.ContentHash {
		return FailCheck(fmt.Sprintf("%s: create returned %v (%v), want the attestation the caller signed, %s", rowAttCreateKeepsEntitled, cr.AttestationHash, err, att.ContentHash))
	}
	ownPtr := signerSlot(client.LocalPeerID(), att.ContentHash)
	if h, ok, err := treeGetHashClient(ctx, client, ownPtr); err != nil || !ok || h != own.ContentHash {
		return FailCheck(fmt.Sprintf("%s: after create, the attester's signature is not at its pointer %s (bound %v, err %v) — the creating operation keeps its entitled signers' signatures as its own effect (%s item 2)", rowAttCreateKeepsEntitled, ownPtr, ok, err, companionRef))
	}
	freshPtr := signerSlot(fresh.PeerID(), att.ContentHash)
	if ok, err := treeGetExistsClient(ctx, client, freshPtr); err != nil || ok {
		return FailCheck(fmt.Sprintf("%s: after create, a fresh key's signature over the attestation is at %s (err %v) — the caller cannot add signers, which is what bounds what create keeps (%s §1)", rowAttCreateKeepsEntitled, freshPtr, err, companionRef))
	}
	return PassCheck("create kept the attester's carried signature at its pointer, and not the fresh key's")
}

// cCreate sends attestation:create for a, carrying inc, at a fresh path.
func cCreate(ctx context.Context, client *PeerClient, a types.AttestationData, inc map[hash.Hash]entity.Entity) (uint, string, error) {
	params, err := types.AttestationCreateRequestData{AttestationData: a}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	path := fmt.Sprintf("test/c-attestation/%d", time.Now().UnixNano())
	env, _, err := client.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/attestation", client.RemotePeerID()), "create", params,
		&types.ResourceTarget{Targets: []string{path}}, inc)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

// probeAttUnsignedSupersedeDoesNotKill — companion DRAFT 3 item 15 on the
// wire, and keystone's G-K39-1: A, created with its attester's signature, is
// valid; B naming supersedes: A, created with no signature anywhere (create
// validates nothing), leaves A valid. Control: the attester's signature over
// B written at its pointer → A not valid (superseded).
func probeAttUnsignedSupersedeDoesNotKill(ctx context.Context, client *PeerClient) CheckOutcome {
	a, att, err := cAttestation(client, "supersede-a")
	if err != nil {
		return FailCheck(err.Error())
	}
	own, id, err := signFor(client.Keypair(), att.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	st, code, err := cCreate(ctx, client, a, map[hash.Hash]entity.Entity{id.ContentHash: id, own.ContentHash: own})
	if err != nil {
		return FailCheck("create A: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover attestation:create (%d/%q) — unmeasured", st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s: create A answered %d/%q, want 200", rowAttUnsignedSupersede, st, code))
	}
	if valid, reason, err := cVerify(ctx, client, att, nil); err != nil || !valid {
		return FailCheck(fmt.Sprintf("%s: control: A, created with its attester's signature, is not valid (%q, %v)", rowAttUnsignedSupersede, reason, err))
	}
	b := a
	b.Supersedes = &att.ContentHash
	raw, err := ecf.Encode(b)
	if err != nil {
		return FailCheck(err.Error())
	}
	bEnt, err := entity.NewEntity(types.TypeAttestation, cbor.RawMessage(raw))
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, err := cCreate(ctx, client, b, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: create of the unsigned B answered %d/%q (%v), want 200 — create validates nothing (ATTESTATION §6.1)", rowAttUnsignedSupersede, st, code, err))
	}
	if valid, reason, err := cVerify(ctx, client, att, nil); err != nil || !valid {
		return FailCheck(fmt.Sprintf("%s: an unsigned B naming supersedes: A made A not valid (%q, %v) — a successor counts toward liveness only if it is verified as the statement of the party entitled to supersede (%s item 15)", rowAttUnsignedSupersede, reason, err, companionRef))
	}
	bSig, _, err := signFor(client.Keypair(), bEnt.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if o, err := cPutAtOwnPointer(ctx, client, bEnt.ContentHash, bSig, nil); err != nil {
		return FailCheck(err.Error())
	} else if o != nil {
		return *o
	}
	valid, reason, err := cVerify(ctx, client, att, nil)
	if err != nil {
		return FailCheck("verify A after B is signed: " + err.Error())
	}
	if valid {
		return FailCheck(fmt.Sprintf("%s: control: with B signed by A's attester at its pointer, A is still valid — the row cannot tell a peer that ignores supersession from one that verifies it", rowAttUnsignedSupersede))
	}
	return PassCheck(fmt.Sprintf("unsigned B naming supersedes: A → A valid; B signed by A's attester → A not valid (%q)", reason))
}
