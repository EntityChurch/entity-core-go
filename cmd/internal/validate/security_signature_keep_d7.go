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
)

func declareSignatureKeepD7Rows(r *CheckRunner) {
	r.Declare(rowKeepDecidedByRequest, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — keep with no identity → 400 invalid_params; an identity whose content_hash is not signer, or one with a member beyond {public_key, key_type} → 400 signature_unverified, pointer unchanged; a genuine signature over a target carried only in the keep request's own included → 404 target_not_held, and neither is stored after; control: the same target stored first → 200. Each case is run before and after the peer has met the signer, and answers the same")
	r.Declare(rowKeepOrder, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — a relabel whose rewritten target the peer does not hold → 400 signature_unverified, not 404; an identity with no key_type → 400 invalid_params; an identity that does not hash to signer and has an unsupported key_type → 400 signature_unverified; signer the hash of the two-member identity, identity arriving with a third member → 400 signature_unverified, nothing stored")
	r.Declare(rowKeepKeyType, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — a keep whose identity hashes to signer with key_type ml-dsa-65 (allocated, verification not stated) or slh-dsa-sha2-128s (Reserved) → 400 unsupported_key_type")
	r.Declare(rowKeepHeldIsVisible, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — T bound at a path, the binding deleted, then keep of a genuine signature over T → 404 target_not_held, collected or not; control: T bound at a second path as well → 200")
	r.Declare(rowKeepTypes, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — a peer that registers the handler at system/signature publishes system/type/system/signature/keep-request and keep-result")
	r.Declare(rowKeepReleasedAtItsEnd, keepReleaseRef)
	r.Declare(rowKeepReleasedWhenUnbound, keepReleaseUnboundRef)
	r.Declare(rowKeepReleasedWhenReplaced, keepReleaseReplacedRef)
	r.Declare(rowKeepHeldWhenRebound, keepHeldReboundRef)
	r.Declare(rowKeepCoreRegisterEnds, keepCoreRegisterRef)
	r.Declare(rowKeepCoreConfigureEnds, keepCoreConfigureRef)
	r.Declare(rowKeepExactSet, "V7 §6.2, §7.3 as amended by post-0.8.3.30 C DRAFT 7 items 3c, 7 — keep over a held target of each case of §7.3's exact set, built over that target: S + L; the identity point as A and R with S = 0; a non-canonical A; a non-canonical R; a small-order A; a small-order R; an A and an R that decode to no point; a mixed-order R and a mixed-order A that verify only cofactored → 400 signature_unverified, nothing stored; a mixed-order A for which the cofactorless equation holds → 200; control: a signature valid under every rule → 200")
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
	}
}

// keepRaw sends keep with params built from members as given — an identity
// with a third member, or none — and extras in included.
func keepRaw(ctx context.Context, client *PeerClient, members map[string]any, extras map[hash.Hash]entity.Entity) (keepResult, error) {
	raw, err := ecf.Encode(members)
	if err != nil {
		return keepResult{}, err
	}
	params, err := entity.NewEntity(types.TypeSignatureKeepRequest, raw)
	if err != nil {
		return keepResult{}, err
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, signatureHandlerURI(client), "keep", params, nil, extras)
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
}

func runKeepCases(ctx context.Context, client *PeerClient, row string, cases []keepCase) (string, *CheckOutcome) {
	for _, c := range cases {
		kr, err := keepRaw(ctx, client, c.members, c.extras)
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
	target, err := keepHeldTarget(ctx, client, "keep-decided")
	if err != nil {
		return FailCheck(err.Error())
	}
	carried, err := cFreshTarget("keep-carried-only")
	if err != nil {
		return FailCheck(err.Error())
	}
	signer, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(signer, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	carriedSig, _, err := signFor(signer, carried.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	pd, _ := types.PeerDataFromEntity(id)
	floor := peerMap(pd.PublicKey, pd.KeyType, nil)
	third := peerMap(pd.PublicKey, pd.KeyType, map[string]any{"x": uint64(1)})
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	opd, _ := types.PeerDataFromEntity(otherID)
	pointer := signerSlot(signer.PeerID(), target.ContentHash)
	carriedPointer := signerSlot(signer.PeerID(), carried.ContentHash)
	cases := []keepCase{
		{"keep with no identity", map[string]any{"signature": keepSigData(sig)}, nil, 400, "invalid_params", []string{pointer}},
		{"an identity whose content_hash is not signer", map[string]any{"signature": keepSigData(sig), "identity": peerMap(opd.PublicKey, opd.KeyType, nil)}, nil, 400, "signature_unverified", []string{pointer}},
		{"an identity with a member beyond {public_key, key_type}", map[string]any{"signature": keepSigData(sig), "identity": third}, nil, 400, "signature_unverified", []string{pointer}},
		{"a genuine signature over a target carried only in the keep request's included", map[string]any{"signature": keepSigData(carriedSig), "identity": floor},
			map[hash.Hash]entity.Entity{carried.ContentHash: carried}, 404, "target_not_held", []string{carriedPointer}},
	}
	before, o := runKeepCases(ctx, client, rowKeepDecidedByRequest+" (signer never met)", cases)
	if o != nil {
		return *o
	}
	// Meet the signer: its identity is now in the peer's tree.
	if st, code, err := putEntityAt(ctx, client, "test/c-keep/met/"+id.ContentHash.String(), id, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: store the signer's identity: %d/%q (%v)", rowKeepDecidedByRequest, st, code, err))
	}
	after, o := runKeepCases(ctx, client, rowKeepDecidedByRequest+" (signer met)", cases)
	if o != nil {
		return *o
	}
	if st, code, err := putEntityAt(ctx, client, "test/c-keep/carried/"+carried.ContentHash.String(), carried, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: store the target: %d/%q (%v)", rowKeepDecidedByRequest, st, code, err))
	}
	if kr, err := keepRaw(ctx, client, map[string]any{"signature": keepSigData(carriedSig), "identity": floor}, nil); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the same target stored first, then the same keep answered %d/%q (%v), want 200 (%s)", rowKeepDecidedByRequest, kr.status, kr.code, err, keepRefD7))
	}
	return PassCheck(fmt.Sprintf("never met: %s; met: %s, the same; control (target stored first): 200", before, after))
}

func probeKeepOrder(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := keepHeldTarget(ctx, client, "keep-order")
	if err != nil {
		return FailCheck(err.Error())
	}
	unheld, err := cFreshTarget("keep-order-unheld")
	if err != nil {
		return FailCheck(err.Error())
	}
	signer, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(signer, target.ContentHash)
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
	pointer := signerSlot(signer.PeerID(), target.ContentHash)
	cases := []keepCase{
		{"a relabel whose rewritten target the peer does not hold", map[string]any{"signature": relabel, "identity": floor}, nil, 400, "signature_unverified", []string{signerSlot(signer.PeerID(), unheld.ContentHash)}},
		{"an identity with no key_type", map[string]any{"signature": keepSigData(sig), "identity": map[string]any{"public_key": pd.PublicKey}}, nil, 400, "invalid_params", []string{pointer}},
		{"an identity that does not hash to signer, with an unsupported key_type", map[string]any{"signature": keepSigData(sig), "identity": offAndUnsupported}, nil, 400, "signature_unverified", []string{pointer}},
		{"signer the hash of the three-member identity, which arrives as signed", map[string]any{"signature": threeSig, "identity": three}, nil, 400, "signature_unverified", []string{pointer}},
	}
	got, o := runKeepCases(ctx, client, rowKeepOrder, cases)
	if o != nil {
		return *o
	}
	return PassCheck(got)
}

func probeKeepKeyType(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := keepHeldTarget(ctx, client, "keep-key-type")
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
		cases = append(cases, keepCase{"an identity hashing to signer with key_type " + kt, map[string]any{"signature": sd, "identity": m}, nil, 400, "unsupported_key_type", nil})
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
	signer, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(signer, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, err := putEntityAt(ctx, client, first, target, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: bind T: %d/%q (%v)", rowKeepHeldIsVisible, st, code, err))
	}
	if st, err := client.TreeRemove(ctx, first); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: delete T's binding: %d (%v)", rowKeepHeldIsVisible, st, err))
	}
	if kr, err := keep(ctx, client, sig, id); err != nil || kr.status != 404 || kr.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("%s: keep over T after its only binding was deleted answered %d/%q (%v), want 404 target_not_held — held is a binding or a declared retention, never content-store presence (%s)", rowKeepHeldIsVisible, kr.status, kr.code, err, keepRefD7))
	}
	for _, p := range []string{first, second} {
		if st, code, err := putEntityAt(ctx, client, p, target, nil); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("%s: control: bind T at %s: %d/%q (%v)", rowKeepHeldIsVisible, p, st, code, err))
		}
	}
	if st, err := client.TreeRemove(ctx, first); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: delete one binding: %d (%v)", rowKeepHeldIsVisible, st, err))
	}
	if kr, err := keep(ctx, client, sig, id); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("%s: control: T still bound at a second path, keep answered %d/%q (%v), want 200 (%s)", rowKeepHeldIsVisible, kr.status, kr.code, err, keepRefD7))
	}
	return PassCheck("T's only binding deleted: 404 target_not_held; T still bound at a second path: 200")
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
	target, err := keepHeldTarget(ctx, client, "keep-exact-set")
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
	refused, admitted := 0, 0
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
		// Several cases share the genuine key's pointer, and the control binds
		// it: "nothing stored" is "the pointer is as it was".
		before, wasBound, err := treeGetHashClient(ctx, client, pointer)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: %s: read %s: %v", rowKeepExactSet, c.name, pointer, err))
		}
		kr, err := keepRaw(ctx, client, map[string]any{"signature": sd, "identity": m}, nil)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: %s: %v", rowKeepExactSet, c.name, err))
		}
		if c.accept {
			if kr.status != 200 {
				return FailCheck(fmt.Sprintf("%s: %s answered %d/%q, want 200 — §7.3's set is exact, and a verifier that refuses more is non-conformant (%s)", rowKeepExactSet, c.name, kr.status, kr.code, keepRefD7))
			}
			admitted++
			continue
		}
		if kr.status != 400 || kr.code != "signature_unverified" {
			return FailCheck(fmt.Sprintf("%s: %s answered %d/%q, want 400 signature_unverified — §7.3 refuses it, and a verifier that refuses fewer is non-conformant (%s)", rowKeepExactSet, c.name, kr.status, kr.code, keepRefD7))
		}
		if after, bound, err := treeGetHashClient(ctx, client, pointer); err != nil || bound != wasBound || after != before {
			return FailCheck(fmt.Sprintf("%s: the refused keep of %s changed %s (bound %v→%v, err %v) — a refusal stores nothing (%s)", rowKeepExactSet, c.name, pointer, wasBound, bound, err, keepRefD7))
		}
		refused++
	}
	return PassCheck(fmt.Sprintf("the exact set over a held target: %d refusals → 400 signature_unverified, nothing stored; %d accepts (the mixed-order A whose cofactorless equation holds, and the control) → 200", refused, admitted))
}
