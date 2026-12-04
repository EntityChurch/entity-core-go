package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.25 rev 4 S-9 (K-27): a key's own signed revocation is
// accepted from ANY envelope — anyone may carry it, no one can forge it, and
// signed by a thief it can only destroy the key. It is enforced wherever the
// key is verified, and binding it ends every live session with the key. go
// held the open-acceptance clause through rev 3 (unbounded state from free
// identities); rev 4 bounds it (known keys bound, others cached) and lifts it.
//
// Each Declare cites the LANDED sections S-9 amends (§4.6, §5.2) as a
// literal: the conformance register resolves citations statically against
// the landed spec, so a built-up string or a proposal-only section (§7.7)
// fails pass 0b.
func runSecurityPeerRevocation(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare("peer_revocation_carried_by_another_refuses_authenticate", "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 4 S-9 (K-27) — a fresh key authenticates (positive control) and leaves; ANOTHER peer then carries the key's own signed revocation in the `included` of an ordinary request; the key's next authenticate MUST be 401 peer_revoked")
	r.Declare("peer_revocation_ends_live_session", "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 4 S-9 (K-27) — a key holds a live session; another peer carries its signed revocation; the key's next request on that SAME session MUST NOT be served (the session ends — a key revoked mid-session authenticates nothing more on it than on a new one)")
	r.Declare("peer_revocation_by_wrong_signer_ignored", "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 4 S-9 (K-27) — a revocation of key X signed by a different key is not X's statement: X MUST still authenticate (a revocation counts only signed by the key it revokes)")
	r.Run("peer_revocation_carried_by_another_refuses_authenticate", func() CheckOutcome {
		return probeCarriedRevocation(ctx, client, false)
	})
	r.Run("peer_revocation_ends_live_session", func() CheckOutcome {
		return probeCarriedRevocation(ctx, client, true)
	})
	r.Run("peer_revocation_by_wrong_signer_ignored", func() CheckOutcome {
		return probeWrongSignerRevocation(ctx, client)
	})
	return r.Results()
}

// selfRevocation builds X's revocation, signed by signerKP (X's own key for a
// genuine one), plus the entities that let any receiver verify it.
func selfRevocation(x crypto.Keypair, signerKP crypto.Keypair) (map[hash.Hash]entity.Entity, error) {
	xID, err := x.IdentityEntity()
	if err != nil {
		return nil, err
	}
	signerID, err := signerKP.IdentityEntity()
	if err != nil {
		return nil, err
	}
	rev, err := types.PeerRevocationData{Peer: xID.ContentHash, RevokedAt: uint64(time.Now().UnixMilli()), Reason: "validate-peer K-27"}.ToEntity()
	if err != nil {
		return nil, err
	}
	sig, err := signEntity(rev.ContentHash, signerKP, signerID)
	if err != nil {
		return nil, err
	}
	return map[hash.Hash]entity.Entity{
		xID.ContentHash:      xID,
		signerID.ContentHash: signerID,
		rev.ContentHash:      rev,
		sig.ContentHash:      sig,
	}, nil
}

// carryOnTreeGet sends an ordinary tree:get from client with extras in its
// `included`. The request's own verdict is not under test.
func carryOnTreeGet(ctx context.Context, client *PeerClient, extras map[hash.Hash]entity.Entity) error {
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return err
	}
	_, _, err = client.SendExecuteWithIncluded(ctx, serverTreeURI(client), "get", params, resource, extras)
	return err
}

func probeCarriedRevocation(ctx context.Context, client *PeerClient, live bool) CheckOutcome {
	x, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate key: " + err.Error())
	}
	xc, err := connectAsKeypair(ctx, client.addr, x)
	if err != nil {
		return FailCheck("positive control: a fresh key could not authenticate, so the arm cannot discriminate: " + err.Error())
	}
	if !live {
		xc.Close()
	} else {
		defer xc.Close()
		params, resource, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck("build params: " + err.Error())
		}
		if resp, _, err := xc.SendExecute(ctx, serverTreeURI(xc), "get", params, resource); err != nil {
			return FailCheck("positive control: the live session's request failed before any revocation: " + err.Error())
		} else if st, code, _, _ := extractStatusAndCode(resp); st < 200 || st >= 300 {
			return FailCheck(fmt.Sprintf("positive control: the live session's request was answered %d/%q before any revocation", st, code))
		}
	}
	extras, err := selfRevocation(x, x)
	if err != nil {
		return FailCheck("build revocation: " + err.Error())
	}
	if err := carryOnTreeGet(ctx, client, extras); err != nil {
		return FailCheck("carry the revocation: " + err.Error())
	}

	if live {
		params, resource, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck("build params: " + err.Error())
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			resp, _, err := xc.SendExecute(ctx, serverTreeURI(xc), "get", params, resource)
			if err != nil {
				return PassCheck("the revoked key's live session ended after another peer carried its revocation (" + err.Error() + ")")
			}
			st, code, _, _ := extractStatusAndCode(resp)
			if st < 200 || st >= 300 {
				return PassCheck(fmt.Sprintf("the revoked key's next request on its live session was refused %d/%q", st, code))
			}
			if time.Now().After(deadline) {
				return FailCheck(fmt.Sprintf("the revoked key's request on its live session was still served (%d) 3 s after another peer carried its signed revocation — rev 4 S-9: binding a revocation ends every session with that key", st))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	st, code, ok := authenticateAs(ctx, client.addr, x)
	if !ok {
		return FailCheck("the key's re-authenticate could not be driven: " + code)
	}
	if st == 401 && code == "peer_revoked" {
		return PassCheck("a key whose revocation another peer carried was refused 401 peer_revoked at authenticate")
	}
	return FailCheck(fmt.Sprintf("a key whose own signed revocation another peer carried in `included` authenticated with %d/%q; rev 4 S-9 accepts a revocation from any envelope and refuses the key's authenticate 401 peer_revoked", st, code))
}

func probeWrongSignerRevocation(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate key: " + err.Error())
	}
	y, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate key: " + err.Error())
	}
	extras, err := selfRevocation(x, y)
	if err != nil {
		return FailCheck("build revocation: " + err.Error())
	}
	if err := carryOnTreeGet(ctx, client, extras); err != nil {
		return FailCheck("carry the forged revocation: " + err.Error())
	}
	st, code, ok := authenticateAs(ctx, client.addr, x)
	if !ok {
		return FailCheck("X's authenticate could not be driven: " + code)
	}
	if st >= 200 && st < 300 {
		return PassCheck("a revocation of X signed by another key was ignored: X still authenticates")
	}
	return FailCheck(fmt.Sprintf("X was refused %d/%q at authenticate after a revocation of X signed by ANOTHER key was carried — that is not X's statement and MUST NOT count", st, code))
}

// authenticateAs runs hello then authenticate as kp on a fresh transport and
// reports the authenticate leg's status and code. ok=false when the leg could
// not be driven at all (a transport failure, or a bare close).
func authenticateAs(ctx context.Context, addr string, kp crypto.Keypair) (uint, string, bool) {
	if SessionMode {
		return sessionAuthenticateAs(ctx, addr, kp)
	}
	pc, nonce, w := helloLeg(ctx, addr, kp)
	if w != "" {
		return 0, w, false
	}
	defer pc.Close()
	authEnv, err := protocol.CreateAuthenticateExecute(kp, nonce)
	if err != nil {
		return 0, err.Error(), false
	}
	out := sendConnectAndRead(ctx, pc, authEnv)
	if out.warn != "" || out.noResponse {
		return 0, out.warn, false
	}
	return out.status, out.code, true
}
