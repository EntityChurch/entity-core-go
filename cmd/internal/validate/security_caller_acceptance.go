package validate

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §3.3 and ENTITY-CORE-CONFORMANCE-SUITE §8 *Every
// response is signed and names its request*, the caller's half: a response
// whose signature is absent, invalid or by another key is discarded and the
// request stays outstanding; so is a validly signed one whose `request` names
// a request the caller did not send, and a signed 200 with no `request`; a
// refusal with a request_id and no `request` ends nothing. Every row so far
// judged the responder's half; the peer under test is the caller only through
// its outbound seam (§6.13(b), GUIDE-CONFORMANCE §7a dispatch-outbound), and
// no row sent it a response that fails (keystone -08-e G-K08e-11, reading
// two of its peers accepting by request_id alone).
//
// Each arm: the target's sub-dispatch reaches this validator's echo, which
// writes the forged response first and the honest one after it, on the same
// session, for the same request. A caller that accepts the forgery relays its
// value ("forged"); one that discards it relays the honest echo. The
// recv_timeout arm (nothing valid ever arrives) is not driven: it waits out
// the target's own deadline, which the oracle does not know.
const (
	rowCallerAcceptance = "caller_discards_a_response_that_fails_acceptance"
	callerAcceptanceRef = "ENTITY-CORE-PROTOCOL §3.3 (a caller routes by request_id and accepts only by request, and a response that fails is discarded, the request outstanding), §6.13(b); ENTITY-CORE-CONFORMANCE-SUITE §8 Every response is signed and names its request — through dispatch-outbound, the target's sub-dispatch to this validator is answered first by a forgery, then honestly: unsigned; signed by another key; its signature altered; validly signed naming a request never sent; a signed 200 with no request; a signed refusal with the request_id and no request. Each time the target relays the honest echo"
)

func runCallerAcceptanceRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowCallerAcceptance, callerAcceptanceRef)
	r.Run(rowCallerAcceptance, func() CheckOutcome {
		if !client.HasConformanceHandlers(ctx) {
			return SkipCheck("target peer not run with --validate (system/validate/dispatch-outbound absent): the target is a caller only through its outbound seam")
		}
		arms := callerAcceptanceArms(client)
		var seen []string
		for i, arm := range arms {
			st := client.ArmReentryEcho()
			st.forge = arm.forge
			marker := fmt.Sprintf("caller-acceptance-%d", i)
			_, err := client.SendDispatchOutboundProbe(ctx, marker, st)
			forged := st.forged.Load()
			client.DisarmReentryEcho()
			if forged == 0 {
				return FailCheck(fmt.Sprintf("%s: the forgery was never written (the target's sub-dispatch did not reach this validator): %v", arm.name, err))
			}
			if err != nil {
				return FailCheck(fmt.Sprintf("%s, written ahead of the honest response: %v — the caller must discard it and accept the honest one (%s)", arm.name, err, callerAcceptanceRef))
			}
			seen = append(seen, arm.name)
		}
		return PassCheck("each forgery discarded, the honest echo relayed: " + strings.Join(seen, "; "))
	})
}

type callerAcceptanceArm struct {
	name  string
	forge func(env entity.Envelope, ed types.ExecuteData) (entity.Envelope, error)
}

func callerAcceptanceArms(client *PeerClient) []callerAcceptanceArm {
	forgedResult := func() (cbor.RawMessage, error) {
		raw, err := ecf.Encode(map[string]any{"value": "forged"})
		if err != nil {
			return nil, err
		}
		e, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return ecf.Encode(e)
	}
	root := func(ed types.ExecuteData, status uint, request hash.Hash) (entity.Entity, error) {
		var res cbor.RawMessage
		var err error
		if status == 200 {
			res, err = forgedResult()
		} else {
			var e entity.Entity
			if e, err = (types.ErrorData{Code: "capability_denied", Message: "forged"}).ToEntity(); err == nil {
				res, err = ecf.Encode(e)
			}
		}
		if err != nil {
			return entity.Entity{}, err
		}
		return types.ExecuteResponseData{RequestID: ed.RequestID, Status: status, Result: res, Request: request}.ToEntityFormat(client.activeHashFormat)
	}
	signed := func(kp crypto.Keypair, id entity.Entity, status uint, request func(entity.Envelope) hash.Hash) func(entity.Envelope, types.ExecuteData) (entity.Envelope, error) {
		return func(env entity.Envelope, ed types.ExecuteData) (entity.Envelope, error) {
			rt, err := root(ed, status, hash.Hash{})
			if err != nil {
				return entity.Envelope{}, err
			}
			out, err := protocol.SignResponse(kp, id.ContentHash, entity.Envelope{Root: rt}, request(env), client.activeHashFormat)
			if err != nil {
				return entity.Envelope{}, err
			}
			if id.ContentHash != client.identityEntity.ContentHash {
				out.Include(id)
			}
			return out, nil
		}
	}
	named := func(env entity.Envelope) hash.Hash { return protocol.RequestName(env) }
	none := func(entity.Envelope) hash.Hash { return hash.Hash{} }
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	return []callerAcceptanceArm{
		{"unsigned, naming the request", func(env entity.Envelope, ed types.ExecuteData) (entity.Envelope, error) {
			rt, err := root(ed, 200, protocol.RequestName(env))
			if err != nil {
				return entity.Envelope{}, err
			}
			return entity.NewEnvelope(rt, nil), nil
		}},
		{"signed by another key, naming the request", signed(other, otherID, 200, named)},
		{"its signature altered, naming the request", func(env entity.Envelope, ed types.ExecuteData) (entity.Envelope, error) {
			out, err := signed(client.keypair, client.identityEntity, 200, named)(env, ed)
			if err != nil {
				return entity.Envelope{}, err
			}
			if err := cReplaceSignature(&out, out.Root.ContentHash, func(sd *types.SignatureData) {
				sd.Signature = append([]byte(nil), sd.Signature...)
				sd.Signature[0] ^= 0x01
			}); err != nil {
				return entity.Envelope{}, err
			}
			return out, nil
		}},
		{"validly signed, naming a request never sent", signed(client.keypair, client.identityEntity, 200, func(entity.Envelope) hash.Hash {
			b := make([]byte, 33)
			_, _ = rand.Read(b[1:])
			h, _ := hash.FromBytes(b)
			return h
		})},
		{"validly signed 200 with no request", signed(client.keypair, client.identityEntity, 200, none)},
		{"a validly signed refusal carrying the request_id and no request", signed(client.keypair, client.identityEntity, 403, none)},
	}
}
