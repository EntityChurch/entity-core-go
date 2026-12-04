package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Multi-granter root helpers for the landed §5.5 M6 rows: a K-of-N root is
// accepted at a peer that is listed in `signers` and has signed. (Revisions
// 4–11's `audience` and withdrawals are deleted in revision 12.)
const multiSigRev4Ref = "V7 §5.5 M6 (landed: the local peer MUST be in signers AND MUST have signed)"

// executeUnderRoot sends a fresh EXECUTE whose capability is an already-minted
// root, reusing the root's signatures and identities from base. author signs.
func executeUnderRoot(client *PeerClient, base map[hash.Hash]entity.Entity, root hash.Hash,
	authorKP crypto.Keypair, author entity.Entity, uri, operation string, params cbor.RawMessage, resource *types.ResourceTarget) (entity.Envelope, error) {
	included := make(map[hash.Hash]entity.Entity, len(base)+2)
	for h, e := range base {
		included[h] = e
	}
	included[author.ContentHash] = author
	execData := types.ExecuteData{
		RequestID:  client.NextRequestID(),
		URI:        uri,
		Operation:  operation,
		Params:     params,
		Author:     author.ContentHash,
		Capability: root,
		Resource:   resource,
	}
	execEntity, err := execData.ToEntity()
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("create execute: %w", err)
	}
	sig, err := signEntity(execEntity.ContentHash, authorKP, author)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign execute: %w", err)
	}
	included[sig.ContentHash] = sig
	return entity.NewEnvelope(execEntity, included), nil
}

// peerSignerOrSkip returns the peer under test as a constituent, or a SKIP
// result when its on-disk key is unavailable (M6 needs the peer's signature).
func peerSignerOrSkip(client *PeerClient, name string) (multiSigSigner, *CheckResult) {
	peerKP, _, err := crypto.LookupKeypairByPeerID(string(client.RemotePeerID()))
	if err != nil {
		r := skip(catMultiSig, name, multiSigRev4Ref, "needs the peer's on-disk key (M6 root-at-local); start it with a persistent name: "+err.Error())
		return multiSigSigner{}, &r
	}
	id, err := peerKP.IdentityEntity()
	if err != nil {
		r := fail(catMultiSig, name, multiSigRev4Ref, "build peer identity: "+err.Error())
		return multiSigSigner{}, &r
	}
	return multiSigSigner{kp: peerKP, identity: id}, nil
}

func signerPeerID(s multiSigSigner) string { return string(s.kp.PeerID()) }

// checkMultiSigListedNotSigned — landed §5.5 M6's second half (core rev 5,
// keystone's C-2): the local peer MUST be in `signers` AND MUST have signed. A
// 2-of-3 root listing the peer under test and signed by the other two meets
// threshold, so a peer that checks membership only admits it.
// local_not_in_signers_rejected covers "not listed"; this covers "listed,
// unsigned", which every M1 peer admitted while that row scored 0F.
func checkMultiSigListedNotSigned(ctx context.Context, client *PeerClient) CheckResult {
	const name = "local_listed_not_signed_rejected"
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return *sk
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "setup: "+err.Error())
	}
	signers := []multiSigSigner{peer, aux[0], aux[1]}
	ctl, _, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{peer, aux[0]}, nil, "get", "system/type/system/peer")
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	if c := sendExpectAccept(client, ctl, name, multiSigRev4Ref); c.Severity != Pass {
		return fail(catMultiSig, name, multiSigRev4Ref, "positive control (the peer and one other signed) not admitted, so the arm cannot discriminate: "+c.Message)
	}
	env, _, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{aux[0], aux[1]}, nil, "get", "system/type/system/peer")
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	r := sendExpectStatus403(client, env, name, multiSigRev4Ref)
	r.Message = "the peer listed, the other two signed: " + r.Message
	return r
}
