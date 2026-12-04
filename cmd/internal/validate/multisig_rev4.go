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

// Core post-0.8.3.25 rev 4 (§3.6, §5.5 M6, S-7): a multi-granter root names
// one `audience` — the one peer at which it is valid, a member of `signers` —
// and it is valid while at least `threshold` of its constituent signatures
// verify, are by unrevoked keys, and have not been WITHDRAWN. A constituent
// withdraws its own signature by a case-(b) revoke of the root.
const multiSigRev4Ref = "V7 §3.6/§5.5 M6 as amended by core post-0.8.3.25 rev 4 (multi-granter audience; S-7 withdrawal counted against threshold; K-23)"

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

// checkMultiSigAudience: a fully-signed 2-of-3 root whose audience is
// `audience` (another constituent, or absent) MUST be refused at the peer
// under test; the same root with the peer as audience is the positive control.
func checkMultiSigAudience(ctx context.Context, client *PeerClient, name string, other bool) CheckResult {
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return *sk
	}
	aux, err := makeNAuxSigners(2)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "setup: "+err.Error())
	}
	signers := []multiSigSigner{peer, aux[0], aux[1]}
	ctl, _, err := buildMultiSigExecuteFull(client, signers, 2, signers, nil, "get", "system/type/system/peer", audienceDefault)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	if c := sendExpectAccept(client, ctl, name, multiSigRev4Ref); c.Severity != Pass {
		return fail(catMultiSig, name, multiSigRev4Ref, "positive control (audience = the peer under test) not admitted, so the arm cannot discriminate: "+c.Message)
	}
	audience, desc := hash.Hash{}, "no audience"
	if other {
		audience, desc = aux[0].identity.ContentHash, "audience = another constituent"
	}
	env, _, err := buildMultiSigExecuteFull(client, signers, 2, signers, nil, "get", "system/type/system/peer", &audience)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	r := sendExpectStatus403(client, env, name, multiSigRev4Ref)
	r.Message = desc + ": " + r.Message
	return r
}

// checkMultiSigWithdrawal drives rev 4's one count. A root signed by
// `len(signWith)` of its constituents at `threshold` 2 is admitted; then each
// constituent in `withdrawers` withdraws its own signature by a case-(b)
// revoke (capability = the root, author = the constituent) and the root is
// re-presented. want[i] is whether the root is still admitted after the i-th
// withdrawal.
func checkMultiSigWithdrawal(ctx context.Context, client *PeerClient, name string, nAux int, want []bool) CheckResult {
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return *sk
	}
	aux, err := makeNAuxSigners(nAux)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "setup: "+err.Error())
	}
	signers := append([]multiSigSigner{peer}, aux...)
	first, root, err := buildMultiSigExecuteFull(client, signers, 2, signers, nil, "get", "system/type/system/peer", audienceDefault)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	if c := sendExpectAccept(client, first, name, multiSigRev4Ref); c.Severity != Pass {
		return fail(catMultiSig, name, multiSigRev4Ref, "positive control (the root before any withdrawal) not admitted: "+c.Message)
	}
	base := map[hash.Hash]entity.Entity{}
	for h, e := range first.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == first.Root.ContentHash {
				continue
			}
		}
		base[h] = e
	}
	getParams, _, err := buildSimpleGetParams()
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build params: "+err.Error())
	}
	getRaw, err := ecf.Encode(getParams)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "encode params: "+err.Error())
	}
	treeURI := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	capURI := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	revokeParams, err := (types.CapabilityRevokeRequestData{Token: root.ContentHash, Reason: "validate-peer rev 4 withdrawal"}).ToEntity()
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build revoke-request: "+err.Error())
	}
	revokeRaw, err := ecf.Encode(revokeParams)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "encode revoke-request: "+err.Error())
	}
	for i, w := range want {
		withdrawer := aux[i]
		env, err := executeUnderRoot(client, base, root.ContentHash, withdrawer.kp, withdrawer.identity, capURI, "revoke", revokeRaw, nil)
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, "build withdrawal: "+err.Error())
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, "send withdrawal: "+err.Error())
		}
		status, code, _, _ := extractStatusAndCode(resp)
		if status != 200 {
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("constituent %d's case-(b) revoke of the root (its own signature's withdrawal) was answered %d/%q, want 200", i+1, status, code))
		}
		// Core rev 7 G-3: revoke answers a revoke-result naming the record it
		// bound; rev 5 §3.6: a withdrawal is its own type, never a
		// revocation; rev 7 R-4: it is charged to its constituent, always.
		res, ent, err := decodeRevokeResult(resp)
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("constituent %d's withdrawal: %v", i+1, err))
		}
		var wd types.CapabilityWithdrawalData
		if ent.Type != types.TypeCapWithdrawal || res.Cached || ecf.Decode(ent.Data, &wd) != nil || wd.Token != root.ContentHash || wd.Signer != withdrawer.identity.ContentHash {
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("constituent %d's withdrawal recorded a %q (cached %v, token match %v, signer match %v); core rev 5 types it system/capability/withdrawal {token, signer, revoked_at, expires_at?, charged_to?}, bound", i+1, ent.Type, res.Cached, wd.Token == root.ContentHash, wd.Signer == withdrawer.identity.ContentHash))
		}
		if wd.ChargedTo != withdrawer.identity.ContentHash {
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("constituent %d's withdrawal is charged_to %s, not the withdrawing constituent; core rev 7 R-4: a withdrawal is charged to its constituent, always", i+1, wd.ChargedTo))
		}
		use, err := executeUnderRoot(client, base, root.ContentHash, client.Keypair(), client.IdentityEntity(), treeURI, "get", getRaw, &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, "build use: "+err.Error())
		}
		resp, _, err = client.SendRawEnvelope(use)
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, "send use: "+err.Error())
		}
		status, code, _, _ = extractStatusAndCode(resp)
		admitted := status >= 200 && status < 300
		if admitted != w {
			verdict := "refused"
			if w {
				verdict = "admitted"
			}
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("after %d withdrawal(s) from a root signed by %d at threshold 2, it was answered %d/%q; rev 4 counts live signatures, so it must be %s", i+1, len(signers), status, code, verdict))
		}
		// Core rev 7 G-4: a root killed by withdrawals fails is_revoked's
		// count — 403 capability_revoked, not capability_denied.
		if !admitted && code != "capability_revoked" {
			return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("after %d withdrawal(s) the root was refused %d/%q; core rev 7 G-4: a root killed by withdrawals is 403 capability_revoked", i+1, status, code))
		}
	}
	return pass(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("a root signed by %d at threshold 2 followed the live-signature count through %d withdrawal(s)", len(signers), len(want)))
}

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
	ctl, _, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{peer, aux[0]}, nil, "get", "system/type/system/peer", audienceDefault)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	if c := sendExpectAccept(client, ctl, name, multiSigRev4Ref); c.Severity != Pass {
		return fail(catMultiSig, name, multiSigRev4Ref, "positive control (the peer and one other signed) not admitted, so the arm cannot discriminate: "+c.Message)
	}
	env, _, err := buildMultiSigExecuteFull(client, signers, 2, []multiSigSigner{aux[0], aux[1]}, nil, "get", "system/type/system/peer", audienceDefault)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, err.Error())
	}
	r := sendExpectStatus403(client, env, name, multiSigRev4Ref)
	r.Message = "the peer listed, the other two signed: " + r.Message
	return r
}

// checkMultiSigConstituentBelowRootDenied — core rev 5 S-7 (Q-11): a
// constituent is a granter of a multi-granter root only to withdraw its own
// signature. It conferred nothing alone, so it is not a granter of a link
// delegated below the root, and letting one of N revoke there would give one
// of N the veto the threshold denies. The root (signed by all three, granted
// to a fresh holder H) has H delegate a link to the validator; the
// validator's use is admitted, a constituent's case-(b)-shaped revoke of that
// link MUST be refused, and the use MUST still be admitted.
func checkMultiSigConstituentBelowRootDenied(ctx context.Context, client *PeerClient) CheckResult {
	const name = "constituent_revoke_below_root_denied"
	peer, sk := peerSignerOrSkip(client, name)
	if sk != nil {
		return *sk
	}
	aux, err := makeNAuxSigners(3) // two constituents and the holder H
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "setup: "+err.Error())
	}
	holder := aux[2]
	signers := []multiSigSigner{peer, aux[0], aux[1]}
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	signerHashes := []hash.Hash{peer.identity.ContentHash, aux[0].identity.ContentHash, aux[1].identity.ContentHash}
	root, err := types.CapabilityTokenData{
		Grants:  grants,
		Granter: types.MultiSigGranter(types.MultiGranter{Signers: signerHashes, Threshold: 2, Audience: client.RemotePeerIdentityHash()}),
		Grantee: holder.identity.ContentHash, CreatedAt: now, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build root: "+err.Error())
	}
	base := map[hash.Hash]entity.Entity{root.ContentHash: root, holder.identity.ContentHash: holder.identity}
	for _, s := range signers {
		sig, err := signEntity(root.ContentHash, s.kp, s.identity)
		if err != nil {
			return fail(catMultiSig, name, multiSigRev4Ref, "sign root: "+err.Error())
		}
		base[sig.ContentHash], base[s.identity.ContentHash] = sig, s.identity
	}
	rh := root.ContentHash
	// A delegated link's bare patterns canonicalize against ITS granter's
	// namespace (§PR-8), so the link below names the peer under test's
	// namespace absolutely to stay within the root.
	belowGrants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(client.RemotePeerID()) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	below, belowSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: belowGrants, Granter: types.SingleSigGranter(holder.identity.ContentHash),
		Grantee: client.IdentityEntity().ContentHash, Parent: &rh, CreatedAt: now, ExpiresAt: &exp,
	}, holder.kp, holder.identity)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "delegate below the root: "+err.Error())
	}
	base[below.ContentHash], base[belowSig.ContentHash] = below, belowSig

	getParams, _, err := buildSimpleGetParams()
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build params: "+err.Error())
	}
	getRaw, err := ecf.Encode(getParams)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "encode params: "+err.Error())
	}
	treeURI := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	use := func() (uint, string, error) {
		env, err := executeUnderRoot(client, base, below.ContentHash, client.Keypair(), client.IdentityEntity(), treeURI, "get", getRaw, &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
		if err != nil {
			return 0, "", err
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		status, code, _, _ := extractStatusAndCode(resp)
		return status, code, nil
	}
	if status, code, err := use(); err != nil || status < 200 || status >= 300 {
		return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("positive control (the link below the root, before any revoke) answered %d/%q, %v", status, code, err))
	}
	revokeParams, err := (types.CapabilityRevokeRequestData{Token: below.ContentHash, Reason: "validate-peer rev 5 Q-11"}).ToEntity()
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build revoke-request: "+err.Error())
	}
	revokeRaw, err := ecf.Encode(revokeParams)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "encode revoke-request: "+err.Error())
	}
	capURI := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	renv, err := executeUnderRoot(client, base, below.ContentHash, aux[0].kp, aux[0].identity, capURI, "revoke", revokeRaw, nil)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "build revoke: "+err.Error())
	}
	resp, _, err := client.SendRawEnvelope(renv)
	if err != nil {
		return fail(catMultiSig, name, multiSigRev4Ref, "send revoke: "+err.Error())
	}
	rs, rc, _, _ := extractStatusAndCode(resp)
	if rs >= 200 && rs < 300 {
		return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("a constituent's revoke of a link below the root was ACCEPTED (%d) — one of N vetoed a K-of-N grant", rs))
	}
	if status, code, err := use(); err != nil || status < 200 || status >= 300 {
		return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("the revoke was refused (%d/%q) but the link below is no longer admitted: %d/%q, %v", rs, rc, status, code, err))
	}
	if rs != 403 || rc != "capability_denied" {
		// Core rev 8 R-i: the leaf grantee is matched by hash before it is
		// resolved, so a well-formed grantee that is not the author is 403
		// whatever the request carried. A WARN until rev 8; now the row.
		return fail(catMultiSig, name, multiSigRev4Ref, fmt.Sprintf("refused, and the link below survives, but answered %d/%q; S-7 names 403 capability_denied, and rev 8 R-i matches the grantee before resolving it", rs, rc))
	}
	return pass(catMultiSig, name, multiSigRev4Ref, "a constituent's revoke below the root refused 403 capability_denied; the link below survives")
}
