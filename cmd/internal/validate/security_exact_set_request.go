package validate

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §7.3 Strict verification: the set of Ed25519 refusals
// is exact, "at every verification of a signature this protocol defines",
// and a verifier that refuses more or fewer is non-conformant. The one row
// that drove the set did so through keep, where every case is refused 400
// invalid_params before verification (the signer is not the author, -31-A
// §2.4), so the set was never verified on a request (keystone -08-e
// G-K08e-7; signature_keep_strict_verification_exact_set measures that
// gate, not the set). Here each case is a capability link's signature,
// verified at §5.2's chain step on an ordinary request: the oracle delegates
// to the case's key, and the case's key "signs" a link back to the oracle.
// A refused case is 403 capability_denied (§5.5, the link's signature); an
// accepted one is the request served, 200.
const (
	rowExactSetOnRequest = "request_path_signature_strict_verification_exact_set"
	exactSetOnRequestRef = "ENTITY-CORE-PROTOCOL §7.3 Strict verification (the exact set, at every verification of a signature this protocol defines), §5.5 (each link's signature), §5.2 (a chain refusal, 403 capability_denied) — a two-link delegation through each case's key, the second link's signature that case: S + L, the identity point as A and R, a non-canonical A, an A that is no point, a small-order A, a small-order R, a non-canonical R, an R that is no point, a mixed-order R, a mixed-order A where only the cofactored equation holds → each 403 capability_denied; a valid signature, and a mixed-order A where the cofactorless equation holds → each 200. The same twelve as the request's own signature, its author the case's key, carried with a signed deadline (§4.2a): the ten → 401, the two → 200"
)

func runExactSetOnRequestRow(r *CheckRunner, client *PeerClient) {
	r.Declare(rowExactSetOnRequest, exactSetOnRequestRef)
	r.Run(rowExactSetOnRequest, func() CheckOutcome {
		if admitSkip := securityAdmitArmed(client); admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeExactSetOnRequest(client)
	})
}

func probeExactSetOnRequest(client *PeerClient) CheckOutcome {
	kp, err := crypto.GenerateForKeyType(crypto.KeyTypeEd25519)
	if err != nil {
		return FailCheck(err.Error())
	}
	shapes, err := exactSetCases(kp, []byte("shapes"))
	if err != nil {
		return fixtureOutcome(rowExactSetOnRequest, err)
	}
	var accepted, refused []string
	for i, shape := range shapes {
		env, err := exactSetRequest(client, kp, i, shape.pub)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: build: %v", shape.name, err))
		}
		st, code, err := cSend(client, env)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: send: %v", shape.name, err))
		}
		switch {
		case shape.accept && st == 200:
			accepted = append(accepted, shape.name)
		case !shape.accept && st == 403 && code == "capability_denied":
			refused = append(refused, shape.name)
		case shape.accept:
			return FailCheck(fmt.Sprintf("%s, as a link's signature: answered %d/%q, want 200 — §7.3's set is exact, and a verifier that refuses more is non-conformant (%s)", shape.name, st, code, exactSetOnRequestRef))
		default:
			return FailCheck(fmt.Sprintf("%s, as a link's signature: answered %d/%q, want 403 capability_denied — §7.3 refuses it at every verification (%s)", shape.name, st, code, exactSetOnRequestRef))
		}
	}
	// The request's own signature: the case's key is the author, its request
	// carried on the oracle's session (§4.2a), under a one-link delegation to
	// it. A refused case is 401 at §5.2's signature step.
	for i, shape := range shapes {
		env, err := exactSetAuthoredRequest(client, kp, i, shape.pub)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s, as the author's: build: %v", shape.name, err))
		}
		st, code, err := cSend(client, env)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s, as the author's: send: %v", shape.name, err))
		}
		switch {
		case shape.accept && st == 200:
		case !shape.accept && st == 401:
		case shape.accept:
			return FailCheck(fmt.Sprintf("%s, as the request's own signature: answered %d/%q, want 200 — §7.3's set is exact (%s)", shape.name, st, code, exactSetOnRequestRef))
		default:
			return FailCheck(fmt.Sprintf("%s, as the request's own signature: answered %d/%q, want 401 at the signature step — §7.3 refuses it at every verification (%s)", shape.name, st, code, exactSetOnRequestRef))
		}
	}
	return PassCheck(fmt.Sprintf("as a link's signature, refused 403 capability_denied: %s; served 200: %s. As the request's own signature: the same %d refused 401, the same %d served", strings.Join(refused, "; "), strings.Join(accepted, "; "), len(refused), len(accepted)))
}

// exactSetAuthoredRequest is a tree:get authored by the system/peer of pub,
// under a one-link delegation from the connection capability to it, carried
// on the oracle's session with a signed deadline (§4.2a), and signed by case i
// of §7.3's set built over the root's content hash.
func exactSetAuthoredRequest(client *PeerClient, kp crypto.Keypair, i int, pub []byte) (entity.Envelope, error) {
	idRaw, err := ecf.Encode(peerMap(pub, crypto.KeyTypeStringEd25519, nil))
	if err != nil {
		return entity.Envelope{}, err
	}
	caseID, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, idRaw)
	if err != nil {
		return entity.Envelope{}, err
	}
	ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) { m["grantee"] = caseID.ContentHash.Bytes() })
	if err != nil {
		return entity.Envelope{}, err
	}
	env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return entity.Envelope{}, err
	}
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, err
	}
	ed.Author = caseID.ContentHash
	ed.ExpiresAt = protocol.RequestDeadline(capability.FreshnessNow())
	root, err := ed.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	cases, err := exactSetCases(kp, root.ContentHash.Bytes())
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := types.SignatureData{Target: root.ContentHash, Signer: caseID.ContentHash, Signature: cases[i].sig}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{sig.ContentHash: sig, caseID.ContentHash: caseID}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, derr := types.SignatureDataFromEntity(e); derr == nil && sd.Target == env.Root.ContentHash {
				continue
			}
		}
		inc[h] = e
	}
	return entity.NewEnvelope(root, inc), nil
}

// exactSetRequest is a tree:get under a two-link delegation from the
// connection capability: the oracle grants to the system/peer of pub, and
// that key grants back to the oracle, its link signed by case i of §7.3's
// set built over that link's content hash.
func exactSetRequest(client *PeerClient, kp crypto.Keypair, i int, pub []byte) (entity.Envelope, error) {
	idMap := peerMap(pub, crypto.KeyTypeStringEd25519, nil)
	idRaw, err := ecf.Encode(idMap)
	if err != nil {
		return entity.Envelope{}, err
	}
	caseID, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, idRaw)
	if err != nil {
		return entity.Envelope{}, err
	}
	ch, err := mintEditedChain(client, 2, func(j int, m map[string]any) {
		if j == 0 {
			m["grantee"] = caseID.ContentHash.Bytes()
		} else {
			m["granter"] = caseID.ContentHash.Bytes()
		}
	})
	if err != nil {
		return entity.Envelope{}, err
	}
	leaf := ch.links[1]
	cases, err := exactSetCases(kp, leaf.Bytes())
	if err != nil {
		return entity.Envelope{}, err
	}
	c := cases[i]
	// The oracle's own signature over the second link names a signer that
	// is not its granter; it goes, and the case's goes in.
	for h, e := range ch.included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, derr := types.SignatureDataFromEntity(e); derr == nil && sd.Target == leaf {
			delete(ch.included, h)
		}
	}
	sig, err := types.SignatureData{Target: leaf, Signer: caseID.ContentHash, Signature: c.sig}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	ch.included[sig.ContentHash] = sig
	ch.included[caseID.ContentHash] = caseID
	return executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
}
