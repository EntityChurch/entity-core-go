package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.30-C DRAFT 5–7 §6, the keep rows those drafts added:
// keep is decided by the request (identity required, judged as carried, a
// target only the keep request carries is not held), its refusals are
// ordered, an unverifiable key type answers §1.5's code, held is a binding or
// a declared retention, the two keep types are published, and the exact
// strict set is driven on the wire (keystone G-K40-4).
//
// Since post-0.8.3.31-A DRAFT 1 §2.4 (X-2) every keep here is a remote
// caller's: it names the path P where the target is bound, and signs as the
// validator. A signer that is not the author is refused 400 invalid_params
// before the identity, key type and bytes are read, so the cases that need a
// key other than the validator's — an unverifiable key type, §7.3's crafted
// points — are no longer reachable at a remote keep; those rows now assert
// that refusal, and the checks behind it stay pinned in process
// (core/handler TestKeepStoresWhatVerifiesAndNothingElse).
//
// The Declare citations are literals: pass 0b resolves them statically, and a
// concatenated one reads as DYNAMIC and unresolved.
const keepRefD7 = "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7"

const (
	rowKeepDecidedByRequest = "signature_keep_is_decided_by_the_request"
	rowKeepOrder            = "signature_keep_refusals_are_ordered"
	rowKeepKeyType          = "signature_keep_unverifiable_key_type"
	rowKeepHeldIsVisible    = "signature_keep_held_is_visible_retention"
	rowKeepTypes            = "signature_keep_types_are_published"
	rowKeepExactSet         = "signature_keep_strict_verification_exact_set"
	rowKeepSelfChained      = "signature_keep_self_chained_refused_after_the_first"
)

func declareSignatureKeepD7Rows(r *CheckRunner) {
	r.Declare(rowKeepDecidedByRequest, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 and post-0.8.3.31-A DRAFT 1 §2.4 — keep with no identity → 400 invalid_params; an identity whose content_hash is not signer, or one with a member beyond {public_key, key_type} → 400 signature_unverified, pointer unchanged; the caller's genuine signature over a target carried only in the keep request's own included, naming a path where nothing is bound → 404 target_not_held, and neither is stored after; control: the same target bound at that path first → 200. Each case is run before and after the peer has stored the signer's identity, and answers the same")
	r.Declare(rowKeepOrder, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 and post-0.8.3.31-A DRAFT 1 §2.4 — a relabel whose rewritten target is not bound at P → 400 signature_unverified, not 404; an identity with no key_type → 400 invalid_params; an identity that does not hash to signer and has an unsupported key_type → 400 signature_unverified; signer the hash of a three-member identity, which is not the author → 400 invalid_params; no resource → 400 path_required, two → 400 ambiguous_resource, a pattern → 400 malformed_resource; P under system/signature/ → 400 invalid_params; a fresh signer → 400 invalid_params; nothing stored by any")
	r.Declare(rowKeepKeyType, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 and post-0.8.3.31-A DRAFT 1 §2.4 — a keep whose identity hashes to signer with key_type ml-dsa-65 or slh-dsa-sha2-128s names a signer that is not the author → 400 invalid_params, before the key type is read: unsupported_key_type is unreachable at a remote caller's keep")
	r.Declare(rowKeepHeldIsVisible, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 and post-0.8.3.31-A DRAFT 1 §2.4 — T bound at a path, the binding deleted, then keep of the caller's genuine signature over T at that path → 404 target_not_held, collected or not; T bound at two paths, one deleted: keep at the deleted one → 404 (held means bound at P), at the other → 200")
	r.Declare(rowKeepTypes, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — a peer that registers the handler at system/signature publishes system/type/system/signature/keep-request and keep-result")
	r.Declare(rowKeepReleasedAtItsEnd, keepReleaseRef)
	r.Declare(rowKeepReleasedWhenUnbound, keepReleaseUnboundRef)
	r.Declare(rowKeepReleasedWhenReplaced, keepReleaseReplacedRef)
	r.Declare(rowKeepHeldWhenRebound, keepHeldReboundRef)
	r.Declare(rowKeepCoreRegisterEnds, keepCoreRegisterRef)
	r.Declare(rowKeepCoreConfigureEnds, keepCoreConfigureRef)
	r.Declare(rowKeepExactSet, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 and post-0.8.3.31-A DRAFT 1 §2.4 — keep at P of each case of §7.3's exact set, built over the target bound at P, each under a key that is not the caller's → 400 invalid_params (the signer is not the author), nothing stored; control: the caller's own signature valid under every rule → 200")
	r.Declare(rowKeepSelfChained, "V7 §6.2 as amended by post-0.8.3.31-A DRAFT 1 §2.3 rule 5, §2.4 — the caller keeps its signature over T bound at P → 200; then fifty times, its signature over the previous signature, naming that signature's pointer as P → 400 invalid_params each time, and no further pointer is bound")
}

func signatureKeepD7Probes(ctx context.Context, client *PeerClient) []struct {
	name  string
	probe func() CheckOutcome
} {
	return []struct {
		name  string
		probe func() CheckOutcome
	}{
		{rowKeepDecidedByRequest, func() CheckOutcome { return probeKeepDecidedByRequest(ctx, client) }},
		{rowKeepOrder, func() CheckOutcome { return probeKeepOrder(ctx, client) }},
		{rowKeepKeyType, func() CheckOutcome { return probeKeepKeyType(ctx, client) }},
		{rowKeepHeldIsVisible, func() CheckOutcome { return probeKeepHeldIsVisible(ctx, client) }},
		{rowKeepTypes, func() CheckOutcome { return probeKeepTypes(ctx, client) }},
		{rowKeepExactSet, func() CheckOutcome { return probeKeepExactSet(ctx, client) }},
		{rowKeepReleasedAtItsEnd, func() CheckOutcome { return probeKeepReleasedAtItsEnd(ctx, client) }},
		{rowKeepReleasedWhenUnbound, func() CheckOutcome { return probeKeepReleasedWhenUnbound(ctx, client) }},
		{rowKeepReleasedWhenReplaced, func() CheckOutcome { return probeKeepReleasedWhenReplaced(ctx, client) }},
		{rowKeepHeldWhenRebound, func() CheckOutcome { return probeKeepHeldWhenRebound(ctx, client) }},
		{rowKeepCoreRegisterEnds, func() CheckOutcome { return probeKeepCoreRegisterEnds(ctx, client) }},
		{rowKeepCoreConfigureEnds, func() CheckOutcome { return probeKeepCoreConfigureEnds(ctx, client) }},
		{rowKeepSelfChained, func() CheckOutcome { return probeKeepSelfChained(ctx, client) }},
	}
}

// keepRaw sends keep with params built from members as given — an identity
// with a third member, or none — with res as its resource and extras in
// included.
func keepRaw(ctx context.Context, client *PeerClient, members map[string]any, extras map[hash.Hash]entity.Entity, res *types.ResourceTarget) (keepResult, error) {
	raw, err := ecf.Encode(members)
	if err != nil {
		return keepResult{}, err
	}
	params, err := entity.NewEntity(types.TypeSignatureKeepRequest, raw)
	if err != nil {
		return keepResult{}, err
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, signatureHandlerURI(client), "keep", params, res, extras)
	if err != nil {
		return keepResult{}, err
	}
	return decodeKeep(env)
}

// peerMap is a system/peer data map, with any further members.
func peerMap(pub []byte, keyType string, extra map[string]any) map[string]any {
	m := map[string]any{"public_key": pub, "key_type": keyType}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// peerMapHash is the content_hash of the system/peer entity whose data is m.
func peerMapHash(m map[string]any) (hash.Hash, error) {
	raw, err := ecf.Encode(m)
	if err != nil {
		return hash.Hash{}, err
	}
	e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, raw)
	return e.ContentHash, err
}

func keepSigData(sig entity.Entity) types.SignatureData {
	sd, _ := types.SignatureDataFromEntity(sig)
	return sd
}

type keepCase struct {
	what    string
	members map[string]any
	extras  map[hash.Hash]entity.Entity
	status  uint
	code    string
	unbound []string // paths that must not be bound afterwards
	res     *types.ResourceTarget
}

func runKeepCases(ctx context.Context, client *PeerClient, row string, cases []keepCase) (string, *CheckOutcome) {
	for _, c := range cases {
		kr, err := keepRaw(ctx, client, c.members, c.extras, c.res)
		if err != nil {
			o := FailCheck(fmt.Sprintf("%s: %s: %v", row, c.what, err))
			return "", &o
		}
		if kr.status != c.status || kr.code != c.code {
			o := FailCheck(fmt.Sprintf("%s: %s answered %d/%q, want %d %s (%s)", row, c.what, kr.status, kr.code, c.status, c.code, keepRefD7))
			return "", &o
		}
		for _, p := range c.unbound {
			if exists, err := treeGetExistsClient(ctx, client, p); err != nil || exists {
				o := FailCheck(fmt.Sprintf("%s: after %s, %s is bound (err %v) — a refusal stores nothing (%s)", row, c.what, p, err, keepRefD7))
				return "", &o
			}
		}
	}
	return fmt.Sprintf("%d cases as ruled", len(cases)), nil
}

func probeKeepDecidedByRequest(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-decided")
	if err != nil {
		return FailCheck(err.Error())
	}
	carried, err := cFreshTarget("keep-carried-only")
	if err != nil {
		return FailCheck(err.Error())
	}
	carriedAt := keepPathFor(carried)
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	carriedSig, _, err := signFor(client.Keypair(), carried.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	pd, _ := types.PeerDataFromEntity(id)
	floor := peerMap(pd.PublicKey, pd.KeyType, nil)
	third := peerMap(pd.PublicKey, pd.KeyType, map[string]any{"x": uint64(1)})
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	opd, _ := types.PeerDataFromEntity(otherID)
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)
	carriedPointer := signerSlot(client.LocalPeerID(), carried.ContentHash)
	cases := []keepCase{
		{"keep with no identity", map[string]any{"signature": keepSigData(sig)}, nil, 400, "invalid_params", []string{pointer}, keepResource(at)},
		{"an identity whose content_hash is not signer", map[string]any{"signature": keepSigData(sig), "identity": peerMap(opd.PublicKey, opd.KeyType, nil)}, nil, 400, "signature_unverified", []string{pointer}, keepResource(at)},
		{"an identity with a member beyond {public_key, key_type}", map[string]any{"signature": keepSigData(sig), "identity": third}, nil, 400, "signature_unverified", []string{pointer}, keepResource(at)},
		{"a genuine signature over a target carried only in the keep request's included, at a path where nothing is bound", map[string]any{"signature": keepSigData(carriedSig), "identity": floor},
			map[hash.Hash]entity.Entity{carried.ContentHash: carried}, 404, "target_not_held", []string{carriedPointer}, keepResource(carriedAt)},
	}
	before, o := runKeepCases(ctx, client, rowKeepDecidedByRequest+" (signer's identity not stored)", cases)
	if o != nil {
		return *o
	}
	if st, code, err := putEntityAt(ctx, client, "test/c-keep/met/"+id.ContentHash.String(), id, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: store the signer's identity: %d/%q (%v)", rowKeepDecidedByRequest, st, code, err))
	}
	after, o := runKeepCases(ctx, client, rowKeepDecidedByRequest+" (signer's identity stored)", cases)
	if o != nil {
		return *o
	}
	if st, code, err := putEntityAt(ctx, client, carriedAt, carried, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: store the target: %d/%q (%v)", rowKeepDecidedByRequest, st, code, err))
	}
	if kr, err := keepRaw(ctx, client, map[string]any{"signature": keepSigData(carriedSig), "identity": floor}, nil, keepResource(carriedAt)); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the same target bound at P first, then the same keep answered %d/%q (%v), want 200 (%s)", rowKeepDecidedByRequest, kr.status, kr.code, err, keepRefD7))
	}
	return PassCheck(fmt.Sprintf("identity not stored: %s; stored: %s, the same; control (target bound at P first): 200", before, after))
}

func probeKeepOrder(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-order")
	if err != nil {
		return FailCheck(err.Error())
	}
	unheld, err := cFreshTarget("keep-order-unheld")
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	pd, _ := types.PeerDataFromEntity(id)
	floor := peerMap(pd.PublicKey, pd.KeyType, nil)
	relabel := keepSigData(sig)
	relabel.Target = unheld.ContentHash

	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	opd, _ := types.PeerDataFromEntity(otherID)
	offAndUnsupported := peerMap(opd.PublicKey, "ml-dsa-65", nil)

	three := peerMap(pd.PublicKey, pd.KeyType, map[string]any{"x": uint64(1)})
	threeSig := keepSigData(sig)
	threeSig.Signer, err = peerMapHash(three)
	if err != nil {
		return FailCheck(err.Error())
	}
	freshSig, freshID, err := signFor(other, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	fpd, _ := types.PeerDataFromEntity(freshID)
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)
	p := keepResource(at)
	good := map[string]any{"signature": keepSigData(sig), "identity": floor}
	sigPath := "system/signature/" + hashHexBytes(target.ContentHash)
	cases := []keepCase{
		{"a relabel whose rewritten target is not bound at P", map[string]any{"signature": relabel, "identity": floor}, nil, 400, "signature_unverified", []string{signerSlot(client.LocalPeerID(), unheld.ContentHash)}, p},
		{"an identity with no key_type", map[string]any{"signature": keepSigData(sig), "identity": map[string]any{"public_key": pd.PublicKey}}, nil, 400, "invalid_params", []string{pointer}, p},
		{"an identity that does not hash to signer, with an unsupported key_type", map[string]any{"signature": keepSigData(sig), "identity": offAndUnsupported}, nil, 400, "signature_unverified", []string{pointer}, p},
		{"signer the hash of a three-member identity, which is not the author", map[string]any{"signature": threeSig, "identity": three}, nil, 400, "invalid_params", []string{pointer}, p},
		{"no resource", good, nil, 400, "path_required", []string{pointer}, nil},
		{"two resource targets", good, nil, 400, "ambiguous_resource", []string{pointer}, &types.ResourceTarget{Targets: []string{at, at + "-b"}}},
		{"a pattern resource", good, nil, 400, "malformed_resource", []string{pointer}, keepResource("test/c-keep/*")},
		{"P under system/signature/", good, nil, 400, "invalid_params", []string{pointer}, keepResource(sigPath)},
		{"a fresh signer's genuine signature", map[string]any{"signature": keepSigData(freshSig), "identity": peerMap(fpd.PublicKey, fpd.KeyType, nil)}, nil, 400, "invalid_params", []string{signerSlot(other.PeerID(), target.ContentHash)}, p},
	}
	got, o := runKeepCases(ctx, client, rowKeepOrder, cases)
	if o != nil {
		return *o
	}
	return PassCheck(got)
}

func probeKeepKeyType(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-key-type")
	if err != nil {
		return FailCheck(err.Error())
	}
	signer, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, _, err := signFor(signer, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	var cases []keepCase
	for _, kt := range []string{"ml-dsa-65", "slh-dsa-sha2-128s"} {
		m := peerMap(signer.PublicKey, kt, nil)
		sd := keepSigData(sig)
		if sd.Signer, err = peerMapHash(m); err != nil {
			return FailCheck(err.Error())
		}
		cases = append(cases, keepCase{"an identity hashing to signer with key_type " + kt + ", which is not the author", map[string]any{"signature": sd, "identity": m}, nil, 400, "invalid_params", nil, keepResource(at)})
	}
	got, o := runKeepCases(ctx, client, rowKeepKeyType, cases)
	if o != nil {
		return *o
	}
	return PassCheck(got)
}

func probeKeepHeldIsVisible(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := cFreshTarget("keep-held")
	if err != nil {
		return FailCheck(err.Error())
	}
	first := "test/c-keep/held-a/" + target.ContentHash.String()
	second := "test/c-keep/held-b/" + target.ContentHash.String()
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, err := putEntityAt(ctx, client, first, target, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: bind T: %d/%q (%v)", rowKeepHeldIsVisible, st, code, err))
	}
	if st, err := client.TreeRemove(ctx, first); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: delete T's binding: %d (%v)", rowKeepHeldIsVisible, st, err))
	}
	if kr, err := keep(ctx, client, sig, id, first); err != nil || kr.status != 404 || kr.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("%s: keep over T at the path whose binding was deleted answered %d/%q (%v), want 404 target_not_held — held is a binding, never content-store presence (%s)", rowKeepHeldIsVisible, kr.status, kr.code, err, keepRefD7))
	}
	for _, p := range []string{first, second} {
		if st, code, err := putEntityAt(ctx, client, p, target, nil); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("%s: bind T at %s: %d/%q (%v)", rowKeepHeldIsVisible, p, st, code, err))
		}
	}
	if st, err := client.TreeRemove(ctx, first); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: delete one binding: %d (%v)", rowKeepHeldIsVisible, st, err))
	}
	if kr, err := keep(ctx, client, sig, id, first); err != nil || kr.status != 404 || kr.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("%s: T bound at a second path, keep naming the deleted one answered %d/%q (%v), want 404 target_not_held — a remote caller's keep is answered at P alone (post-0.8.3.31-A DRAFT 1 §2.4)", rowKeepHeldIsVisible, kr.status, kr.code, err))
	}
	if kr, err := keep(ctx, client, sig, id, second); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("%s: control: T still bound at the second path, keep naming it answered %d/%q (%v), want 200 (%s)", rowKeepHeldIsVisible, kr.status, kr.code, err, keepRefD7))
	}
	return PassCheck("T's only binding deleted: 404 target_not_held at that path; T still bound at a second path: 404 at the deleted one, 200 at the bound one")
}

func probeKeepTypes(ctx context.Context, client *PeerClient) CheckOutcome {
	for _, ty := range []string{types.TypeSignatureKeepRequest, types.TypeSignatureKeepResult} {
		p := "system/type/" + ty
		if exists, err := treeGetExistsClient(ctx, client, p); err != nil || !exists {
			return FailCheck(fmt.Sprintf("%s: a peer that registers the handler at system/signature has no %s (err %v) — it registers both keep types under §3's handler-op type convention (%s)", rowKeepTypes, p, err, keepRefD7))
		}
	}
	return PassCheck("system/type/system/signature/keep-request and keep-result are published")
}

func probeKeepExactSet(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-exact-set")
	if err != nil {
		return FailCheck(err.Error())
	}
	kp, err := crypto.GenerateForKeyType(crypto.KeyTypeEd25519)
	if err != nil {
		return FailCheck(err.Error())
	}
	cases, err := exactSetCases(kp, target.ContentHash.Bytes())
	if err != nil {
		return fixtureOutcome(rowKeepExactSet, err)
	}
	refused := 0
	for _, c := range cases {
		m := peerMap(c.pub, crypto.KeyTypeStringEd25519, nil)
		signerHash, err := peerMapHash(m)
		if err != nil {
			return FailCheck(err.Error())
		}
		pid, err := crypto.PeerIDFromPublicKey(c.pub, crypto.KeyTypeEd25519)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: %s: peer_id: %v", rowKeepExactSet, c.name, err))
		}
		pointer := signerSlot(pid, target.ContentHash)
		sd := types.SignatureData{Target: target.ContentHash, Signer: signerHash, Signature: c.sig}
		before, wasBound, err := treeGetHashClient(ctx, client, pointer)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: %s: read %s: %v", rowKeepExactSet, c.name, pointer, err))
		}
		kr, err := keepRaw(ctx, client, map[string]any{"signature": sd, "identity": m}, nil, keepResource(at))
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: %s: %v", rowKeepExactSet, c.name, err))
		}
		if kr.status != 400 || kr.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("%s: %s, under a key that is not the caller's, answered %d/%q, want 400 invalid_params — at a remote caller's request the signer is the author (post-0.8.3.31-A DRAFT 1 §2.4)", rowKeepExactSet, c.name, kr.status, kr.code))
		}
		if after, bound, err := treeGetHashClient(ctx, client, pointer); err != nil || bound != wasBound || after != before {
			return FailCheck(fmt.Sprintf("%s: the refused keep of %s changed %s (bound %v→%v, err %v) — a refusal stores nothing (%s)", rowKeepExactSet, c.name, pointer, wasBound, bound, err, keepRefD7))
		}
		refused++
	}
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr, err := keep(ctx, client, sig, id, at); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the caller's own signature over T at P answered %d/%q (%v), want 200 (%s)", rowKeepExactSet, kr.status, kr.code, err, keepRefD7))
	}
	return PassCheck(fmt.Sprintf("the exact set under keys that are not the caller's: %d keeps → 400 invalid_params, nothing stored; control (the caller's own signature): 200", refused))
}

// probeKeepSelfChained is §5's X-2 requirement "fifty self-chained keeps →
// each refused after the first": a kept signature is bound at a pointer, and
// a pointer is never a held location for a remote caller.
func probeKeepSelfChained(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-self-chained")
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	kr, err := keep(ctx, client, sig, id, at)
	if err != nil || kr.status != 200 || !kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: the first keep, over T bound at P, answered %d/%q %+v (%v), want 200 stored:true", rowKeepSelfChained, kr.status, kr.code, kr.out, err))
	}
	prev, prevAt := sig, kr.out.Path
	for i := 1; i <= 50; i++ {
		next, _, err := signFor(client.Keypair(), prev.ContentHash)
		if err != nil {
			return FailCheck(err.Error())
		}
		kr, err := keep(ctx, client, next, id, prevAt)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: keep %d: %v", rowKeepSelfChained, i, err))
		}
		if kr.status != 400 || kr.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("%s: keep %d, over the previous signature at its pointer %s, answered %d/%q %+v, want 400 invalid_params — a signature pointer is not a held location (post-0.8.3.31-A DRAFT 1 §2.3 rule 5)", rowKeepSelfChained, i, prevAt, kr.status, kr.code, kr.out))
		}
		ptr := signerSlot(client.LocalPeerID(), prev.ContentHash)
		if exists, err := treeGetExistsClient(ctx, client, ptr); err != nil || exists {
			return FailCheck(fmt.Sprintf("%s: after refused keep %d, %s is bound (err %v)", rowKeepSelfChained, i, ptr, err))
		}
		prev, prevAt = next, ptr
	}
	return PassCheck("the first keep over T at P: 200; fifty keeps each over the previous signature at its pointer: 400 invalid_params, no further pointer bound")
}
