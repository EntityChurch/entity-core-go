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
// supplies `identity` and stores the target before the keep.
//
// Since post-0.8.3.31-A DRAFT 1 §2.4 (X-2) a keep the validator sends is a
// remote caller's: it names the path P where the target is bound as its
// resource, signs as the validator (signer = author), and its capability must
// authorize system/tree:get on P. A fresh signer is refused 400 invalid_params
// before any signature check, so these rows sign with the validator's key. The rows DRAFT 5
// to 7 added, including the two this file held while KP-1 and KP-3 were open,
// are in security_signature_keep_d7.go. At a peer that registers no handler at
// system/signature every keep row is not-applicable, never a pass (core
// PROPOSAL-POST-0.8.3.38-B Amendment 1 B2; keepHandlerHosted).
const keepRef = "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c"

// keepNotApplicableMarker is the phrase a keep row stamps where the target
// registers no handler at system/signature. isConditionalHandlerSkip keys on
// it, so the gate does not fail the run for it, and it is never a PASS.
const keepNotApplicableMarker = "not-applicable: no handler at system/signature (core -38-B Am. 1 B2)"

const (
	rowKeepStores     = "signature_keep_stores_what_verifies"
	rowKeepRepairs    = "signature_keep_repairs_junk_and_leaves_a_genuine_signature"
	rowKeepAuthorized = "signature_keep_is_authorized_by_the_operation"
)

func declareSignatureKeepRows(r *CheckRunner) {
	r.Declare(rowKeepStores, "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c and post-0.8.3.31-A DRAFT 1 §2.4 — keep of the caller's own verifying signature over T, naming the path P where T is bound, is 200 stored:true at the caller's pointer and the pointer holds it; controls: S + L and a relabelled target are 400 signature_unverified with the pointer unchanged; a fresh signer's genuine signature (signer is not the author) is 400 invalid_params, nothing stored; the caller's genuine signature over an entity not bound at P is 404 target_not_held")
	r.Declare(rowKeepRepairs, "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c and post-0.8.3.31-A DRAFT 1 §2.4 — junk at the pointer, then keep of the genuine signature is stored:true and the pointer holds it; a second keep is stored:false; control: the signature relabelled to another signer, which is not the author, is 400 invalid_params")
	r.Declare(rowKeepAuthorized, "V7 §6.2, §5.2 as amended by post-0.8.3.30 C DRAFT 4 item 3c and post-0.8.3.31-A DRAFT 1 §2.4 — keep under a child capability naming system/signature:keep and system/tree:get on P, with no grant over any system/signature/ path, is 200; the same capability without the get grant is 403 capability_denied and nothing is stored; one naming another operation in place of keep is 403")
	declareSignatureKeepD7Rows(r)
}

func runSignatureKeepRows(r *CheckRunner, client *PeerClient) {
	ctx := context.Background()
	declared, why := keepHandlerHosted(ctx, client)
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
				return keepNotApplicable(why)
			})
			continue
		}
		r.Run(row.name, row.probe)
	}
	// -41-B DRAFT 5 G7-a (needs system/signature) and G7-b.
	runG7Rows(r, client, declared, why)
}

// keepHandlerHosted is core PROPOSAL-POST-0.8.3.38-B Amendment 1 B2: at a
// peer that registers no handler at system/signature every row that drives
// keep is not-applicable, and the check establishes that by the probe's
// answer, 404 handler_not_found. Any other answer means a handler answered,
// so the rows run. The manifest is not read: a catch-all answers keep without
// a system/handler/system/signature binding, and an unreadable listing must
// never turn into a row that measured nothing. A probe that gets no answer
// runs the rows, which then FAIL on their own.
//
// The probe is a keep of the caller's genuine signature over an entity bound
// nowhere: a hosting peer answers 404 target_not_held and stores nothing.
func keepHandlerHosted(ctx context.Context, client *PeerClient) (bool, string) {
	unheld, err := cFreshTarget("keep-hosted-probe")
	if err != nil {
		return true, "the B2 probe could not be built: " + err.Error()
	}
	sig, id, err := signFor(client.Keypair(), unheld.ContentHash)
	if err != nil {
		return true, "the B2 probe could not be signed: " + err.Error()
	}
	kr, err := keep(ctx, client, sig, id, keepPathFor(unheld))
	if err != nil {
		return true, "the B2 probe got no answer: " + err.Error()
	}
	return !keepProbeNotHosted(kr.status, kr.code), fmt.Sprintf("system/signature:keep answered %d/%q", kr.status, kr.code)
}

// keepProbeNotHosted is B2's condition: only 404 handler_not_found says no
// handler is registered at system/signature. 404 target_not_held is a
// handler's answer.
func keepProbeNotHosted(status uint, code string) bool {
	return status == 404 && code == "handler_not_found"
}

// keepNotApplicable is a keep row's outcome where keepHandlerHosted found no
// handler: a declared SKIP carrying keepNotApplicableMarker, never a PASS.
func keepNotApplicable(why string) CheckOutcome {
	return SkipCheck(fmt.Sprintf("%s: %s; system/signature is required only of a peer that hosts a handler whose operations keep a signature for a caller (core -C Am. 4 row 55), so this row has no input here (%s)", keepNotApplicableMarker, why, keepRef))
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
// connection's capability, naming at as the path where the target is held
// (DRAFT 1 §2.4).
func keep(ctx context.Context, client *PeerClient, sig, identity entity.Entity, at string) (keepResult, error) {
	params, err := keepParams(sig, identity)
	if err != nil {
		return keepResult{}, err
	}
	env, _, err := client.SendExecute(ctx, signatureHandlerURI(client), "keep", params, keepResource(at))
	if err != nil {
		return keepResult{}, err
	}
	return decodeKeep(env)
}

// keepResource is a keep's resource: the one path at which the target is
// held. An empty at sends none.
func keepResource(at string) *types.ResourceTarget {
	if at == "" {
		return nil
	}
	return &types.ResourceTarget{Targets: []string{at}}
}

// keepHeldTarget stores a fresh entity on the target so a keep over it has a
// held target, and returns the path it is bound at.
func keepHeldTarget(ctx context.Context, client *PeerClient, tag string) (entity.Entity, string, error) {
	target, err := cFreshTarget(tag)
	if err != nil {
		return entity.Entity{}, "", err
	}
	path := keepPathFor(target)
	st, code, err := putEntityAt(ctx, client, path, target, nil)
	if err != nil {
		return entity.Entity{}, "", err
	}
	if st != 200 {
		return entity.Entity{}, "", fmt.Errorf("store the target at %s: %d/%q", path, st, code)
	}
	return target, path, nil
}

// keepPathFor is the path keepHeldTarget binds e at; before it does, a keep
// naming it is a keep at a path where nothing is bound.
func keepPathFor(e entity.Entity) string {
	return "test/c-keep/" + e.ContentHash.String()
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
	target, at, err := keepHeldTarget(ctx, client, "keep-stores")
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)

	// Controls first, so "the pointer is unchanged" means absent.
	plusL, err := keepSigWith(sig, func(sd *types.SignatureData) { sd.Signature = ed25519AddL(sd.Signature) })
	if err != nil {
		return FailCheck(err.Error())
	}
	other, otherAt, err := keepHeldTarget(ctx, client, "keep-stores-other")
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
		at   string
		slot string
	}{
		{"S + L", plusL, at, pointer},
		{"a relabelled target", relabelled, otherAt, signerSlot(client.LocalPeerID(), other.ContentHash)},
	} {
		kr, err := keep(ctx, client, c.sig, id, c.at)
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
	fresh, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	freshSig, freshID, err := signFor(fresh, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr, err := keep(ctx, client, freshSig, freshID, at); err != nil || kr.status != 400 || kr.code != "invalid_params" {
		return FailCheck(fmt.Sprintf("%s: keep of a fresh signer's genuine signature over T at P answered %d/%q (%v), want 400 invalid_params — at a remote caller's request the signer is the author (post-0.8.3.31-A DRAFT 1 §2.4)", rowKeepStores, kr.status, kr.code, err))
	}
	if exists, err := treeGetExistsClient(ctx, client, signerSlot(fresh.PeerID(), target.ContentHash)); err != nil || exists {
		return FailCheck(fmt.Sprintf("%s: the refused fresh-signer keep bound its pointer (err %v)", rowKeepStores, err))
	}
	unheld, err := cFreshTarget("keep-unheld")
	if err != nil {
		return FailCheck(err.Error())
	}
	unheldSig, _, err := signFor(client.Keypair(), unheld.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr, err := keep(ctx, client, unheldSig, id, at); err != nil || kr.status != 404 || kr.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("%s: keep of a genuine signature over an entity not bound at P answered %d/%q (%v), want 404 target_not_held (%s)", rowKeepStores, kr.status, kr.code, err, keepRef))
	}

	kr, err := keep(ctx, client, sig, id, at)
	if err != nil {
		return FailCheck("keep: " + err.Error())
	}
	if kr.status != 200 || !kr.out.Stored || kr.out.Path != pointer {
		return FailCheck(fmt.Sprintf("%s: keep of a verifying signature over the entity bound at P answered %d/%q %+v, want 200 stored:true path %s (%s)", rowKeepStores, kr.status, kr.code, kr.out, pointer, keepRef))
	}
	if h, ok, err := treeGetHashClient(ctx, client, pointer); err != nil || !ok || h != sig.ContentHash {
		return FailCheck(fmt.Sprintf("%s: keep answered stored:true, but %s holds %v (bound %v, err %v) (%s)", rowKeepStores, pointer, h, ok, err, keepRef))
	}
	return PassCheck("the caller's verifying signature over T bound at P: stored at its pointer; S + L and a relabelled target: 400 signature_unverified, nothing stored; a fresh signer: 400 invalid_params, nothing stored; a target not bound at P: 404 target_not_held")
}

func probeKeepRepairs(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-repairs")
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
	if kr, err := keep(ctx, client, relabelled, otherID, at); err != nil || kr.status != 400 || kr.code != "invalid_params" {
		return FailCheck(fmt.Sprintf("%s: control: keep of the caller's signature relabelled to another signer answered %d/%q (%v), want 400 invalid_params — at a remote caller's request the signer is the author (post-0.8.3.31-A DRAFT 1 §2.4)", rowKeepRepairs, kr.status, kr.code, err))
	}

	kr, err := keep(ctx, client, sig, id, at)
	if err != nil {
		return FailCheck("keep: " + err.Error())
	}
	if kr.status != 200 || !kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: keep of the genuine signature over junk at its pointer answered %d/%q %+v, want 200 stored:true — junk at the pointer is replaced (%s)", rowKeepRepairs, kr.status, kr.code, kr.out, keepRef))
	}
	if h, ok, err := treeGetHashClient(ctx, client, pointer); err != nil || !ok || h != sig.ContentHash {
		return FailCheck(fmt.Sprintf("%s: after the repair %s holds %v (bound %v, err %v), want the genuine signature (%s)", rowKeepRepairs, pointer, h, ok, err, keepRef))
	}
	kr, err = keep(ctx, client, sig, id, at)
	if err != nil || kr.status != 200 || kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: a second keep of the same signature answered %d/%q %+v (%v), want 200 stored:false (%s)", rowKeepRepairs, kr.status, kr.code, kr.out, err, keepRef))
	}
	return PassCheck("junk at the pointer: replaced by the genuine signature (stored:true); a second keep: stored:false; a relabelled signer: 400 invalid_params")
}

func probeKeepAuthorized(ctx context.Context, client *PeerClient) CheckOutcome {
	target, at, err := keepHeldTarget(ctx, client, "keep-authorized")
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, id, err := signFor(client.Keypair(), target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	params, err := keepParams(sig, id)
	if err != nil {
		return FailCheck(err.Error())
	}
	remote := string(client.RemotePeerID())
	readP := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + at}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	send := func(op string, extra ...types.GrantEntry) (keepResult, error) {
		chain, err := mintSelfChain(client, []chainCap{{grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/signature"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{op}},
		}, extra: extra}})
		if err != nil {
			return keepResult{}, fmt.Errorf("mint: %w", err)
		}
		env, err := executeWithSelfChainParams(client, chain, signatureHandlerURI(client), "keep", params, keepResource(at))
		if err != nil {
			return keepResult{}, fmt.Errorf("build: %w", err)
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return keepResult{}, fmt.Errorf("send: %w", err)
		}
		return decodeKeep(resp)
	}
	ctl, err := send("not-keep", readP)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if ctl.status != 403 {
		return FailCheck(fmt.Sprintf("%s: control: keep under a capability naming system/signature and another operation answered %d/%q, want 403 (%s)", rowKeepAuthorized, ctl.status, ctl.code, keepRef))
	}
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)
	noGet, err := send("keep")
	if err != nil {
		return FailCheck("no get: " + err.Error())
	}
	if noGet.status != 403 || noGet.code != "capability_denied" {
		return FailCheck(fmt.Sprintf("%s: keep under a capability naming system/signature:keep and no get on P answered %d/%q, want 403 capability_denied — keep answers held only at a path the caller may read (post-0.8.3.31-A DRAFT 1 §2.4)", rowKeepAuthorized, noGet.status, noGet.code))
	}
	if exists, err := treeGetExistsClient(ctx, client, pointer); err != nil || exists {
		return FailCheck(fmt.Sprintf("%s: after the keep refused for want of get on P, %s is bound (err %v)", rowKeepAuthorized, pointer, err))
	}
	kr, err := send("keep", readP)
	if err != nil {
		return FailCheck(err.Error())
	}
	if kr.status != 200 || !kr.out.Stored {
		return FailCheck(fmt.Sprintf("%s: keep under a capability naming system/signature:keep and system/tree:get on P answered %d/%q %+v, want 200 stored:true — no grant over a system/signature/ path is needed (%s)", rowKeepAuthorized, kr.status, kr.code, kr.out, keepRef))
	}
	return PassCheck("keep under system/signature:keep with get on P, no path grant over the pointer: 200; without get on P: 403 capability_denied, nothing stored; naming another operation: 403")
}
