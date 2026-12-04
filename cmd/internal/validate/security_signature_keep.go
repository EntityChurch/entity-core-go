package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.30-C DRAFT 4 §6, the system/signature:keep rows. Each
// supplies `identity` and stores the target before the keep. The rows DRAFT 5
// to 7 added, including the two this file held while KP-1 and KP-3 were open,
// are in security_signature_keep_d7.go. A peer that registers no handler at
// system/signature passes every keep row as not declared (item 3c, Floor).
const keepRef = "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c"

const (
	rowKeepStores     = "signature_keep_stores_what_verifies"
	rowKeepRepairs    = "signature_keep_repairs_junk_and_leaves_a_genuine_signature"
	rowKeepAuthorized = "signature_keep_is_authorized_by_the_operation"
)

func declareSignatureKeepRows(r *CheckRunner) {
	r.Declare(rowKeepStores, "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c — keep of a fresh signer's verifying signature over an entity the peer holds is 200 stored:true and the pointer holds it; controls: S + L and a relabelled target are 400 signature_unverified with the pointer unchanged; a genuine signature over an entity the peer does not hold is 404 target_not_held")
	r.Declare(rowKeepRepairs, "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c — junk at the pointer, then keep of the genuine signature is stored:true and the pointer holds it; a second keep is stored:false; control: a relabelled signer is 400 signature_unverified")
	r.Declare(rowKeepAuthorized, "V7 §6.2, §5.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c — keep under a child capability naming only system/signature and keep, with no grant over any system/signature/ path, is 200; control: the same capability naming another operation is 403")
	declareSignatureKeepD7Rows(r)
}

func runSignatureKeepRows(r *CheckRunner, client *PeerClient) {
	ctx := context.Background()
	declared, why := keepHandlerDeclared(ctx, client)
	for _, row := range append([]struct {
		name  string
		probe func() CheckOutcome
	}{
		{rowKeepStores, func() CheckOutcome { return probeKeepStores(ctx, client) }},
		{rowKeepRepairs, func() CheckOutcome { return probeKeepRepairs(ctx, client) }},
		{rowKeepAuthorized, func() CheckOutcome { return probeKeepAuthorized(ctx, client) }},
	}, signatureKeepD7Probes(ctx, client)...) {
		if !declared {
			r.Run(row.name, func() CheckOutcome {
				return PassCheck(fmt.Sprintf("the target registers no handler at system/signature (%s); keep is required only of a peer that hosts a handler that keeps a signature (%s)", why, keepRef))
			})
			continue
		}
		r.Run(row.name, row.probe)
	}
}

// keepHandlerDeclared reports whether the target registers system/signature,
// read from its handler manifest. An unreadable listing is not "not
// declared": it is reported, and the rows run (and FAIL) rather than pass.
func keepHandlerDeclared(ctx context.Context, client *PeerClient) (bool, string) {
	exists, err := treeGetExistsClient(ctx, client, "system/handler/system/signature")
	if err != nil {
		return true, "manifest unreadable: " + err.Error()
	}
	if !exists {
		return false, "no system/handler/system/signature"
	}
	return true, ""
}

func signatureHandlerURI(client *PeerClient) string {
	return fmt.Sprintf("entity://%s/system/signature", client.RemotePeerID())
}

func keepParams(sig, identity entity.Entity) (entity.Entity, error) {
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
		return entity.Entity{}, err
	}
	pd, err := types.PeerDataFromEntity(identity)
	if err != nil {
		return entity.Entity{}, err
	}
	raw, err := ecf.Encode(types.SignatureKeepRequestData{Signature: sd, Identity: &pd})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(types.TypeSignatureKeepRequest, raw)
}

// keepResult is one keep's answer.
type keepResult struct {
	status uint
	code   string
	out    types.SignatureKeepResultData
}

func decodeKeep(env entity.Envelope) (keepResult, error) {
	st, code, resp, err := extractStatusAndCode(env)
	if err != nil {
		return keepResult{}, err
	}
	kr := keepResult{status: st, code: code}
	if st == 200 {
		var res entity.Entity
		if err := ecf.Decode(resp.Result, &res); err != nil {
			return kr, fmt.Errorf("decode keep result entity: %w", err)
		}
		if err := ecf.Decode(res.Data, &kr.out); err != nil {
			return kr, fmt.Errorf("decode keep-result: %w", err)
		}
	}
	return kr, nil
}

// keep sends system/signature:keep of sig, with identity, under the
// connection's capability.
func keep(ctx context.Context, client *PeerClient, sig, identity entity.Entity) (keepResult, error) {
	params, err := keepParams(sig, identity)
	if err != nil {
		return keepResult{}, err
	}
	env, _, err := client.SendExecute(ctx, signatureHandlerURI(client), "keep", params, nil)
	if err != nil {
		return keepResult{}, err
	}
	return decodeKeep(env)
}

// keepHeldTarget stores a fresh entity on the target so a keep over it has a
// held target.
func keepHeldTarget(ctx context.Context, client *PeerClient, tag string) (entity.Entity, error) {
	target, err := cFreshTarget(tag)
	if err != nil {
		return entity.Entity{}, err
	}
	path := "test/c-keep/" + target.ContentHash.String()
	st, code, err := putEntityAt(ctx, client, path, target, nil)
	if err != nil {
		return entity.Entity{}, err
	}
	if st != 200 {
		return entity.Entity{}, fmt.Errorf("store the target at %s: %d/%q", path, st, code)
	}
	return target, nil
}

func keepSigWith(sig entity.Entity, mutate func(*types.SignatureData)) (entity.Entity, error) {
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
		return entity.Entity{}, err
	}
	sd.Signature = append([]byte(nil), sd.Signature...)
	mutate(&sd)
	return sd.ToEntity()
}

func probeKeepStores(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := keepHeldTarget(ctx, client, "keep-stores")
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
	pointer := signerSlot(signer.PeerID(), target.ContentHash)

	// Controls first, so "the pointer is unchanged" means absent.
	plusL, err := keepSigWith(sig, func(sd *types.SignatureData) { sd.Signature = ed25519AddL(sd.Signature) })
	if err != nil {
		return FailCheck(err.Error())
	}
	other, err := keepHeldTarget(ctx, client, "keep-stores-other")
	if err != nil {
		return FailCheck(err.Error())
	}
	relabelled, err := keepSigWith(sig, func(sd *types.SignatureData) { sd.Target = other.ContentHash })
	if err != nil {
		return FailCheck(err.Error())
	}
	for _, c := range []struct {
		what string
		sig  entity.Entity
		slot string
	}{
		{"S + L", plusL, pointer},
		{"a relabelled target", relabelled, signerSlot(signer.PeerID(), other.ContentHash)},
	} {
		kr, err := keep(ctx, client, c.sig, id)
		if err != nil {
			return FailCheck(c.what + ": " + err.Error())
		}
		if kr.status != 400 || kr.code != "signature_unverified" {
			return FailCheck(fmt.Sprintf("%s: keep of %s answered %d/%q, want 400 signature_unverified — keep stores nothing that does not verify (%s)", rowKeepStores, c.what, kr.status, kr.code, keepRef))
		}
		if exists, err := treeGetExistsClient(ctx, client, c.slot); err != nil || exists {
			return FailCheck(fmt.Sprintf("%s: after the refused keep of %s, %s is bound (err %v) — a refusal stores nothing (%s)", rowKeepStores, c.what, c.slot, err, keepRef))
		}
	}
	unheld, err := cFreshTarget("keep-unheld")
	if err != nil {
		return FailCheck(err.Error())
	}
	unheldSig, _, err := signFor(signer, unheld.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr, err := keep(ctx, client, unheldSig, id); err != nil || kr.status != 404 || kr.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("%s: keep of a genuine signature over an entity the peer does not hold answered %d/%q (%v), want 404 target_not_held (%s)", rowKeepStores, kr.status, kr.code, err, keepRef))
	}

	kr, err := keep(ctx, client, sig, id)
	if err != nil {
		return FailCheck("keep: " + err.Error())
	}
	if kr.status != 200 || !kr.out.Stored || kr.out.Path != pointer {
		return FailCheck(fmt.Sprintf("%s: keep of a verifying signature over a held entity answered %d/%q %+v, want 200 stored:true path %s (%s)", rowKeepStores, kr.status, kr.code, kr.out, pointer, keepRef))
	}
	if h, ok, err := treeGetHashClient(ctx, client, pointer); err != nil || !ok || h != sig.ContentHash {
		return FailCheck(fmt.Sprintf("%s: keep answered stored:true, but %s holds %v (bound %v, err %v) (%s)", rowKeepStores, pointer, h, ok, err, keepRef))
	}
	return PassCheck("a verifying signature over a held entity: stored at its pointer; S + L and a relabelled target: 400 signature_unverified, nothing stored; an unheld target: 404 target_not_held")
}

func probeKeepRepairs(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := keepHeldTarget(ctx, client, "keep-repairs")
	if err != nil {
		return FailCheck(err.Error())
	}
	// The caller's own pointer: the connection's capability covers a write
	// there (signature_pointer_has_no_write_rule), so the junk can be placed.
	id := client.IdentityEntity()
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)
	junk, err := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash, Signature: make([]byte, 64)}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	st, code, err := putEntityAt(ctx, client, pointer, junk, nil)
	if err != nil {
		return FailCheck("place the junk: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", pointer, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s: place the junk at the caller's own pointer: %d/%q", rowKeepRepairs, st, code))
	}
	sig, _, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}

	other, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	otherID, err := other.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	relabelled, err := keepSigWith(sig, func(sd *types.SignatureData) { sd.Signer = otherID.ContentHash })
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr, err := keep(ctx, client, relabelled, otherID); err != nil || kr.status != 400 || kr.code != "signature_unverified" {
		return FailCheck(fmt.Sprintf("%s: control: keep of the caller's signature relabelled to another signer answered %d/%q (%v), want 400 signature_unverified — keep verifies against the signer the field names (%s)", rowKeepRepairs, kr.status, kr.code, err, keepRef))
	}

	kr, err := keep(ctx, client, sig, id)
	if err != nil {
		return FailCheck("keep: " + err.Error())
	}
	if kr.status != 200 || !kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: keep of the genuine signature over junk at its pointer answered %d/%q %+v, want 200 stored:true — junk at the pointer is replaced (%s)", rowKeepRepairs, kr.status, kr.code, kr.out, keepRef))
	}
	if h, ok, err := treeGetHashClient(ctx, client, pointer); err != nil || !ok || h != sig.ContentHash {
		return FailCheck(fmt.Sprintf("%s: after the repair %s holds %v (bound %v, err %v), want the genuine signature (%s)", rowKeepRepairs, pointer, h, ok, err, keepRef))
	}
	kr, err = keep(ctx, client, sig, id)
	if err != nil || kr.status != 200 || kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: a second keep of the same signature answered %d/%q %+v (%v), want 200 stored:false (%s)", rowKeepRepairs, kr.status, kr.code, kr.out, err, keepRef))
	}
	return PassCheck("junk at the pointer: replaced by the genuine signature (stored:true); a second keep: stored:false; a relabelled signer: 400 signature_unverified")
}

func probeKeepAuthorized(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := keepHeldTarget(ctx, client, "keep-authorized")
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
	params, err := keepParams(sig, id)
	if err != nil {
		return FailCheck(err.Error())
	}
	send := func(op string) (keepResult, error) {
		chain, err := mintSelfChain(client, []chainCap{{grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/signature"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{op}},
		}}})
		if err != nil {
			return keepResult{}, fmt.Errorf("mint: %w", err)
		}
		env, err := executeWithSelfChainParams(client, chain, signatureHandlerURI(client), "keep", params, nil)
		if err != nil {
			return keepResult{}, fmt.Errorf("build: %w", err)
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return keepResult{}, fmt.Errorf("send: %w", err)
		}
		return decodeKeep(resp)
	}
	ctl, err := send("not-keep")
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if ctl.status != 403 {
		return FailCheck(fmt.Sprintf("%s: control: keep under a capability naming system/signature and another operation answered %d/%q, want 403 (%s)", rowKeepAuthorized, ctl.status, ctl.code, keepRef))
	}
	kr, err := send("keep")
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr.status != 200 || !kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: keep under a capability naming only system/signature and keep answered %d/%q %+v, want 200 stored:true — authority is on the operation, not on paths (%s)", rowKeepAuthorized, kr.status, kr.code, kr.out, keepRef))
	}
	return PassCheck("keep under a capability naming only system/signature:keep, no path grant: 200; naming another operation: 403")
}
