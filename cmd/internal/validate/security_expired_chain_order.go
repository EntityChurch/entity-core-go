package validate

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §5.2 *The order*: signature → the author's deadline
// (403 request_expired) → the chain, every refusal it makes whatever its
// status — 400 unsupported_content_hash_format for the capability or an
// address inside the chain under a format the peer does not run, and 401
// unresolvable_grantee. "An expired request is 403 request_expired even if
// its chain would also fail." The order rows driven so far paired expiry
// with a bad signature, a capability that does not cover, and a chain too
// deep; none paired it with an unrun format or with ENTITY-CORE-CONFORMANCE-
// SUITE §8's "expired request whose leaf grantee does not resolve"
// (keystone -08-e G-K08e-5). A peer that tests the chain's formats ahead of
// the deadline answers 400 here.
const (
	rowExpiredPrecedesChainFormat = "chain_expired_request_precedes_unrun_format_and_unresolvable_grantee"
	expiredChainOrderRef          = "ENTITY-CORE-PROTOCOL §5.2 The order (the author's deadline precedes every chain refusal, whatever its status), §1.2; ENTITY-CORE-CONFORMANCE-SUITE §8 The request order (an expired request whose leaf grantee does not resolve → 403 request_expired) — an expired, validly signed request whose capability, carried parent or leaf grantee is under 0x02, or whose leaf has no grantee, is 403 request_expired; controls: each request live → its chain code (400 unsupported_content_hash_format ×3, 401 unresolvable_grantee)"
)

func declareExpiredChainOrderRow(r *CheckRunner) {
	r.Declare(rowExpiredPrecedesChainFormat, expiredChainOrderRef)
}

func runExpiredChainOrderRow(r *CheckRunner, client *PeerClient) {
	r.Run(rowExpiredPrecedesChainFormat, func() CheckOutcome { return probeExpiredPrecedesChain(client) })
}

// probeExpiredPrecedesChain drives each arm twice: live, the chain's own code
// (the control: without it the expired answer proves nothing about the
// order), then the same request with a past expires_at, re-signed, 403
// request_expired.
func probeExpiredPrecedesChain(client *PeerClient) CheckOutcome {
	leafGrantee := func(v any) func(int, map[string]any) {
		return func(_ int, m map[string]any) {
			if v == nil {
				delete(m, "grantee")
				return
			}
			m["grantee"] = v
		}
	}
	arms := []struct {
		name   string
		build  func() (entity.Envelope, error)
		status uint
		code   string
	}{
		{"the capability under 0x02", func() (entity.Envelope, error) {
			ch, err := mintEditedChain(client, 1, nil)
			if err != nil {
				return entity.Envelope{}, err
			}
			return executeAs(client, ch, client.IdentityEntity().ContentHash, reservedAddress())
		}, 400, "unsupported_content_hash_format"},
		{"a carried parent under 0x02", func() (entity.Envelope, error) {
			ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) { m["parent"] = reservedAddress().Bytes() })
			if err != nil {
				return entity.Envelope{}, err
			}
			return executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		}, 400, "unsupported_content_hash_format"},
		{"the leaf grantee under 0x02", func() (entity.Envelope, error) {
			ch, err := mintEditedChain(client, 1, leafGrantee(reservedAddress().Bytes()))
			if err != nil {
				return entity.Envelope{}, err
			}
			return executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		}, 400, "unsupported_content_hash_format"},
		{"a leaf with no grantee (does not resolve)", func() (entity.Envelope, error) {
			ch, err := mintEditedChain(client, 1, leafGrantee(nil))
			if err != nil {
				return entity.Envelope{}, err
			}
			return executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		}, 401, "unresolvable_grantee"},
	}
	var seen []string
	for _, arm := range arms {
		live, err := arm.build()
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		if o := scoreNamed(client, live, arm.status, arm.code, false, expiredChainOrderRef); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("control, %s, live: %s — the control does not reach the chain refusal, so the order is not driven", arm.name, o.message))
		}
		expired, err := withPastDeadline(client, live)
		if err != nil {
			return FailCheck(arm.name + ": expire: " + err.Error())
		}
		if o := scoreNamed(client, expired, 403, "request_expired", false, expiredChainOrderRef); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("%s, expired and validly signed: %s — the author's deadline precedes every chain refusal", arm.name, o.message))
		}
		seen = append(seen, fmt.Sprintf("%s: live %d, expired 403", arm.name, arm.status))
	}
	return PassCheck(fmt.Sprint(seen))
}

// withPastDeadline is env with its root's expires_at an hour before now and
// a fresh request_id, signed again by the check identity; the old root's
// signature is dropped and every other included entity kept.
func withPastDeadline(client *PeerClient, env entity.Envelope) (entity.Envelope, error) {
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, err
	}
	past := capability.FreshnessNow() - 60*60*1000
	ed.ExpiresAt = &past
	ed.RequestID = client.NextRequestID()
	root, err := ed.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(root.ContentHash, client.Keypair(), client.IdentityEntity())
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{sig.ContentHash: sig}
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
