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

// The rows of PROPOSAL-POST-0.8.3.41-B G7 as re-ruled in DRAFT 5: a
// request's chain is verified from what the request carries, and that the
// peer's store holds a link or a signature admits it for no request (§6.5
// "a capability that is not carried … is not presented"; §6.8).

const (
	rowG7aStoredSignatureNotPresented = "chain_signature_kept_at_responder_not_carried_403"
	rowG7bStoreDepthNotDisclosed      = "chain_uncarried_parent_403_whatever_the_store_holds"
	rowG7aMultiSigStoredSignature     = "multisig_signature_kept_at_responder_not_carried_403"
	g7Ref                             = "PROPOSAL-POST-0.8.3.41-B G7 (DRAFT 5), §6.5 (\"A capability that is not carried and is named only by hash is not presented\"), §6.8 (\"that the content store holds it admits it for no one\")"
)

// runG7Rows runs G7-a (where the target hosts system/signature) and G7-b.
func runG7Rows(r *CheckRunner, client *PeerClient, keepDeclared bool, keepWhy string) {
	ctx := context.Background()
	admitSkip := securityAdmitArmed(client)
	r.Declare("chain_signature_kept_at_responder_not_carried_403", "ENTITY-CORE-PROTOCOL §6.5, §6.8 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G7 — G7-a: A delegates C to B and keeps its signature over C at the responder; B presents the chain with that signature omitted: 403 capability_denied, the stored signature is not presented. Control: carried, admitted")
	r.Declare("chain_uncarried_parent_403_whatever_the_store_holds", "ENTITY-CORE-PROTOCOL §6.5, §6.8 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G7 — G7-b: an unsigned leaf granted to the check identity whose parent P heads a 66-link chain the responder holds and the request does not carry is 403, never 400 chain_depth_exceeded; the same with P not held is 403")
	r.Declare(rowG7aMultiSigStoredSignature, "ENTITY-CORE-PROTOCOL §5.5 (M4), §6.5, §6.8 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G7 — G7-a's multi-signature arm: a recorded 2-of-3 root listing the peer, the check identity and a third, signed by the peer and the check identity, with the check identity's signature kept at the responder; presented with that signature omitted it is below threshold, 403 capability_denied: M4 counts what the request carries. Control: carried, admitted")
	r.Run(rowG7aStoredSignatureNotPresented, func() CheckOutcome {
		if !keepDeclared {
			return PassCheck(fmt.Sprintf("not applicable: the target registers no handler at system/signature (%s)", keepWhy))
		}
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeG7aStoredSignature(ctx, client)
	})
	r.Run(rowG7bStoreDepthNotDisclosed, func() CheckOutcome {
		return probeG7bStoreDepth(ctx, client)
	})
	r.Run(rowG7aMultiSigStoredSignature, func() CheckOutcome {
		if !keepDeclared {
			return PassCheck(fmt.Sprintf("not applicable: the target registers no handler at system/signature (%s)", keepWhy))
		}
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeG7aMultiSigStoredSignature(ctx, client)
	})
}

func probeG7aStoredSignature(ctx context.Context, client *PeerClient) CheckOutcome {
	b, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	bID, err := b.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	aID := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	parent := client.CapEntity().ContentHash
	c, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{validChainCaps(nil, 1)[0].grant},
		Granter:   types.SingleSigGranter(aID.ContentHash),
		Grantee:   bID.ContentHash,
		Parent:    &parent,
		CreatedAt: nextSelfChainCreatedAt(now),
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, err := signEntity(c.ContentHash, client.Keypair(), aID)
	if err != nil {
		return FailCheck(err.Error())
	}
	at := keepPathFor(c)
	if st, code, err := putEntityAt(ctx, client, at, c, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("bind C at %s: %d/%q %v", at, st, code, err))
	}
	if kr, err := keep(ctx, client, sig, aID, at); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("A's keep of its signature over C: %d/%q %v — the row needs the signature held at A's pointer", kr.status, kr.code, err))
	}

	present := func(carrySig bool) (uint, string, error) {
		included := map[hash.Hash]entity.Entity{bID.ContentHash: bID, aID.ContentHash: aID, c.ContentHash: c}
		if carrySig {
			included[sig.ContentHash] = sig
		}
		connCap := client.CapEntity()
		included[connCap.ContentHash] = connCap
		for h, ent := range client.AuthenticateIncluded() {
			included[h] = entity.Entity{Type: ent.Type, Data: ent.Data, ContentHash: h}
		}
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return 0, "", err
		}
		rawParams, err := ecf.Encode(params)
		if err != nil {
			return 0, "", err
		}
		exec, err := types.ExecuteData{
			RequestID: client.NextRequestID(), URI: serverTreeURI(client), Operation: "get",
			Params: rawParams, Author: bID.ContentHash, Capability: c.ContentHash, Resource: admitResource(),
		}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		execSig, err := signEntity(exec.ContentHash, b, bID)
		if err != nil {
			return 0, "", err
		}
		included[execSig.ContentHash] = execSig
		resp, err := sendAs(client, b, entity.NewEnvelope(exec, included))
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(resp)
		return st, code, err
	}
	st, code, err := present(true)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: B presenting the chain WITH C's signature carried answered %d/%q, want it admitted — the row cannot discriminate", st, code))
	}
	st, code, err = present(false)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("B presenting the chain with C's signature omitted, while the responder holds it at A's pointer, answered %d/%q; want 403/\"capability_denied\": the stored signature is not presented (%s)", st, code, g7Ref))
	}
	return PassCheck("signature kept at the responder and not carried → 403/\"capability_denied\"; carried → admitted")
}

func probeG7bStoreDepth(ctx context.Context, client *PeerClient) CheckOutcome {
	const held = 66
	ch, err := mintEditedChain(client, held, nil)
	if err != nil {
		return FailCheck("mint the stored chain: " + err.Error())
	}
	for i, h := range ch.links {
		link := ch.included[h]
		if st, code, err := putEntityAt(ctx, client, fmt.Sprintf("test/g7b/%s/%d", ch.links[0].String(), i), link, nil); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("store link %d of the held chain: %d/%q %v — G7-b needs the responder to hold it (put requires a writable test/ path)", i, st, code, err))
		}
	}
	p := ch.links[len(ch.links)-1]
	notHeld, _ := hash.Compute("app/g7b-not-held", cbor.RawMessage{0xa0})
	for _, arm := range []struct {
		name   string
		parent hash.Hash
	}{{"P heads a held chain 66 deep", p}, {"P is not held", notHeld}} {
		leaf, err := mintUnsignedLeaf(client, arm.parent)
		if err != nil {
			return FailCheck(arm.name + ": " + err.Error())
		}
		env, err := executeWithSelfChain(client, selfChain{links: []hash.Hash{leaf.ContentHash}, included: map[hash.Hash]entity.Entity{leaf.ContentHash: leaf}}, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		// Carry nothing of the stored chain: only the leaf, the identity and
		// the request's own signature.
		for h, e := range env.Included {
			if h != leaf.ContentHash && h != client.IdentityEntity().ContentHash && e.Type != types.TypeSignature {
				delete(env.Included, h)
			}
		}
		if o := scoreNamed(client, env, 403, "capability_denied", false, g7Ref); o.Severity() != Pass {
			return FailCheck(arm.name + ": " + o.message)
		}
	}
	return PassCheck("an uncarried parent is 403/\"capability_denied\" whether it heads a 66-link chain the responder holds or is not held at all")
}

// mintUnsignedLeaf is a tree:get link granted to the check identity by
// itself, under parent, with no signature: it reaches collection and no
// further.
func mintUnsignedLeaf(client *PeerClient, parent hash.Hash) (entity.Entity, error) {
	id := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	return types.CapabilityTokenData{
		Grants:    []types.GrantEntry{validChainCaps(nil, 1)[0].grant},
		Granter:   types.SingleSigGranter(id.ContentHash),
		Grantee:   id.ContentHash,
		Parent:    &parent,
		CreatedAt: nextSelfChainCreatedAt(now),
		ExpiresAt: &exp,
	}.ToEntity()
}

// probeG7aMultiSigStoredSignature is G7-a at a multi-signature root: the
// threshold is counted over the signatures the request carries, never over
// one the responder holds at a signer's §3.5 pointer (rust -30-d §4: M4's
// count read the pointer).
func probeG7aMultiSigStoredSignature(ctx context.Context, client *PeerClient) CheckOutcome {
	peerKP, _, err := crypto.LookupKeypairByPeerID(string(client.RemotePeerID()))
	if err != nil {
		return SkipCheck("needs the peer's on-disk key to co-sign the root (M6); start it with a persistent name: " + err.Error())
	}
	peerID, err := peerKP.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	aux, err := makeNAuxSigners(1)
	if err != nil {
		return FailCheck(err.Error())
	}
	self := multiSigSigner{kp: client.Keypair(), identity: client.IdentityEntity()}
	peer := multiSigSigner{kp: peerKP, identity: peerID}
	signers := []multiSigSigner{peer, self, aux[0]}
	signWith := []multiSigSigner{peer, self}

	env, root, err := buildMultiSigExecuteFull(client, signers, 2, signWith, nil, "get", "system/type/system/peer")
	if err != nil {
		return FailCheck("build the root: " + err.Error())
	}
	var selfSig entity.Entity
	for _, e := range env.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, derr := types.SignatureDataFromEntity(e); derr == nil && sd.Target == root.ContentHash && sd.Signer == self.identity.ContentHash {
			selfSig = e
		}
	}
	if selfSig.ContentHash.IsZero() {
		return FailCheck("the built envelope carries no signature by the check identity over the root")
	}
	at := keepPathFor(root)
	if st, code, err := putEntityAt(ctx, client, at, root, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("bind the root at %s: %d/%q %v", at, st, code, err))
	}
	if kr, err := keep(ctx, client, selfSig, self.identity, at); err != nil || kr.status != 200 {
		return FailCheck(fmt.Sprintf("the check identity's keep of its signature over the root: %d/%q %v — the row needs it held at its pointer", kr.status, kr.code, err))
	}

	send := func(carry bool) (uint, string, error) {
		e, _, err := buildMultiSigExecuteOpts(client, signers, 2, signWith, nil, "get", "system/type/system/peer", multiSigBuild{reuse: &root})
		if err != nil {
			return 0, "", err
		}
		if !carry {
			delete(e.Included, selfSig.ContentHash)
		}
		resp, _, err := client.SendRawEnvelope(e)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(resp)
		return st, code, err
	}
	st, code, err := send(true)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: the root with both signatures carried answered %d/%q, want it admitted — the row cannot discriminate", st, code))
	}
	st, code, err = send(false)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("the root with the check identity's signature omitted, while the responder holds it at that signer's pointer, answered %d/%q; want 403/\"capability_denied\": one carried signature is below the threshold of 2 (%s)", st, code, g7Ref))
	}
	return PassCheck("a co-signature kept at the responder and not carried → 403/\"capability_denied\"; carried → admitted")
}
