package validate

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The core profile's half of CORE-PREADMISSION-REFUSAL-1 (ENTITY-CORE-
// CONFORMANCE-SUITE §7 and §8, ENTITY-CORE-PROTOCOL §4.11). The arms ran only
// in preadmission_refusal, a category --profile core skips, so a core-profile
// run measured none of (b) and none of (f) (keystone -08-e G-K08e-1, -2). The
// profile is chosen per category and §2's category set is re-derived from the
// suite's text (TestCoreProfileCategoriesMatchSpec), so a category cannot be
// moved into core without the spec moving: these rows drive the same inputs
// from session_layer, a core category, on an established session, which is
// where §4.11 says each arm is driven. The earlier rows keep running in their
// own category under --profile full.
const (
	rowCorePreadmissionRootType  = "core_preadmission_wrong_root_type_invalid_request"
	rowCorePreadmissionMultiplex = "core_preadmission_multiplex_inflight_survives"

	corePreadmissionRootTypeRef  = "ENTITY-CORE-PROTOCOL §3.3, §4.1, §4.11 (pre-admission refusals: a root that is neither EXECUTE nor EXECUTE_RESPONSE, except the responder's first frame, whose root is its hello), ENTITY-CORE-CONFORMANCE-SUITE §7 CORE-PREADMISSION-REFUSAL-1 arm (b), §8 arm (2) — on an established session, a frame whose root is a third type, and one whose root is a hello the initiator sends, are each refused with a coded 400 invalid_request; a bare close and a silent drop each FAIL"
	corePreadmissionMultiplexRef = "ENTITY-CORE-PROTOCOL §4.9(c), §4.10(a), §4.11 (where a close is a choice it is bounded: with an admitted request in flight the peer MUST NOT close and MUST continue), ENTITY-CORE-CONFORMANCE-SUITE §7 CORE-PREADMISSION-REFUSAL-1 arm (f) over members (a1), (b) and (c), §8 arm (6) — with an admitted tree:get in flight on the session, a whole-but-undecodable frame, a frame whose root is a third type, and a frame over the declared maximum (prefix and body) are each answered with their cause's coded refusal (400 invalid_request, 400 invalid_request, 413 payload_too_large), the in-flight request gets its 200, and a new request on the same session after it gets 200"
)

func declarePreadmissionCoreRows(r *CheckRunner) {
	r.Declare(rowCorePreadmissionRootType, corePreadmissionRootTypeRef)
	r.Declare(rowCorePreadmissionMultiplex, corePreadmissionMultiplexRef)
}

// runPreadmissionCoreRows runs the two rows on dedicated connections:
// a refusal may close the connection it arrives on.
func runPreadmissionCoreRows(ctx context.Context, r *CheckRunner, newClient func() (*PeerClient, error), declaredMaxPayload int) {
	if newClient == nil {
		skip := "needs a dedicated connection (single-peer mode / newClient): a refused frame must not reach the shared suite connection"
		r.Run(rowCorePreadmissionRootType, func() CheckOutcome { return SkipCheck(skip) })
		r.Run(rowCorePreadmissionMultiplex, func() CheckOutcome { return SkipCheck(skip) })
		return
	}
	r.Run(rowCorePreadmissionRootType, func() CheckOutcome {
		arms, err := corePreadmissionRootArms()
		if err != nil {
			return FailCheck("build the frames: " + err.Error())
		}
		for _, arm := range arms {
			c, done, se := preadmissionDedicated(ctx, newClient)
			if se != "" {
				return FailCheck(arm.label + ": " + se)
			}
			raw, err := c.SendRawBytesSingleAwait(ctx, arm.frame)
			done()
			if err != nil {
				return FailCheck(fmt.Sprintf("%s: no coded refusal (a bare close or a silent drop; §4.11): %v", arm.label, err))
			}
			if st, code := decodeRawStatusCode(raw); st != 400 || code != "invalid_request" {
				return FailCheck(fmt.Sprintf("%s: refused %d/%q; want 400 invalid_request (§3.3, §4.11)", arm.label, st, code))
			}
		}
		return PassCheck("on an established session, a third-typed root and a hello the initiator sent were each refused with a coded 400 invalid_request (§4.11; the hello exception is the responder's first frame only)")
	})
	r.Run(rowCorePreadmissionMultiplex, func() CheckOutcome {
		if declaredMaxPayload <= 0 {
			return FailCheck(fmt.Sprintf("declared max_payload %d is not positive", declaredMaxPayload))
		}
		third, err := corePreadmissionThirdTypeFrame()
		if err != nil {
			return FailCheck("build the third-typed frame: " + err.Error())
		}
		over := make([]byte, 4+declaredMaxPayload+1)
		binary.BigEndian.PutUint32(over[:4], uint32(declaredMaxPayload+1))
		for _, arm := range []struct {
			label  string
			bad    []byte
			status uint
			code   string
		}{
			{"(a1) a whole but undecodable frame", preadmissionUndecodable(), 400, "invalid_request"},
			{"(b) a frame whose root is a third type", third, 400, "invalid_request"},
			{fmt.Sprintf("(c) a frame of %d bytes, one over the declared maximum, prefix and body", declaredMaxPayload+1), over, 413, "payload_too_large"},
		} {
			c, done, se := preadmissionDedicated(ctx, newClient)
			if se != "" {
				return FailCheck(arm.label + ": " + se)
			}
			o := probeInflightSurvives(ctx, c, arm.label, arm.bad, arm.status, arm.code)
			done()
			if o.Severity() != Pass {
				return o
			}
		}
		return PassCheck("with a tree:get in flight, each of (a1), (b) and (c) was answered with its cause's code, the in-flight request got its 200, and a new request on the same session after it got 200 (§4.11 continue, §4.9(c))")
	})
}

type corePreadmissionArm struct {
	label string
	frame []byte
}

func corePreadmissionRootArms() ([]corePreadmissionArm, error) {
	third, err := corePreadmissionThirdTypeFrame()
	if err != nil {
		return nil, err
	}
	hello, err := types.SessionHelloData{
		PeerID:    "validator-preadmission",
		Protocols: []string{"entity-core/1"},
		Timestamp: uint64(time.Now().UnixMilli()),
	}.ToEntity()
	if err != nil {
		return nil, err
	}
	helloEnv, err := ecf.Encode(entity.NewEnvelope(hello, nil))
	if err != nil {
		return nil, err
	}
	return []corePreadmissionArm{
		{"a third-typed root", third},
		{"a hello the initiator sent on an established session", preadmissionFrame(helloEnv)},
	}, nil
}

// corePreadmissionThirdTypeFrame is a framed, well-formed envelope whose root
// is neither EXECUTE nor EXECUTE_RESPONSE.
func corePreadmissionThirdTypeFrame() ([]byte, error) {
	payload, err := ecf.Encode(map[string]string{"k": "v"})
	if err != nil {
		return nil, err
	}
	third, err := entity.NewEntity("system/validate/preadmission", cbor.RawMessage(payload))
	if err != nil {
		return nil, err
	}
	encoded, err := ecf.Encode(entity.NewEnvelope(third, nil))
	if err != nil {
		return nil, err
	}
	return preadmissionFrame(encoded), nil
}

// probeInflightSurvives is §4.11's multiplexed arm on c: an admitted tree:get
// in flight, then bad written beside it. It requires the bad frame's coded
// refusal (status, code) — a silent drop fails — the in-flight request's 200,
// and a new request's 200 on the same connection after it. A peer that
// drains and then closes answers the in-flight request too; only the new
// request tells continue from close.
func probeInflightSurvives(ctx context.Context, c *PeerClient, label string, bad []byte, status uint, code string) CheckOutcome {
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return FailCheck("build get params: " + err.Error())
	}
	uri := preadmissionTreeURI(c)
	reqID := c.NextRequestID()
	env, err := c.BuildAuthenticatedExecute(reqID, uri, "get", params, resource)
	if err != nil {
		return FailCheck("build the in-flight request: " + err.Error())
	}
	tap, untap := c.TapUncorrelated()
	defer untap()
	await, cleanup, err := c.SendEnvelopeAwaitable(ctx, reqID, env)
	if err != nil {
		return FailCheck(label + ": send the in-flight request: " + err.Error())
	}
	defer cleanup()
	if err := c.writeRawBytes(ctx, bad); err != nil {
		return FailCheck(fmt.Sprintf("%s: the peer stopped reading the session while a request was in flight (write: %v); §4.11 forbids the close", label, err))
	}
	raw, err := await()
	if err != nil {
		return FailCheck(fmt.Sprintf("%s: the in-flight request got no response (%v); §4.9(c) owes it one", label, err))
	}
	var respEnv entity.Envelope
	if err := ecf.Decode(raw, &respEnv); err != nil {
		return FailCheck(label + ": decode the in-flight response: " + err.Error())
	}
	if st, cd, _, err := extractStatusAndCode(respEnv); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: the in-flight request answered %d/%q (%v); want 200", label, st, cd, err))
	}
	select {
	case refusal := <-tap:
		if st, cd := decodeRawStatusCode(refusal); st != status || cd != code {
			return FailCheck(fmt.Sprintf("%s: refused %d/%q; want %d %s, the cause's code (§4.11)", label, st, cd, status, code))
		}
	case <-time.After(10 * time.Second):
		return FailCheck(fmt.Sprintf("%s: no coded refusal arrived within 10s (a silent drop; §4.11 owes a coded frame)", label))
	}
	untap()
	after, _, err := c.SendExecute(ctx, uri, "get", params, resource)
	if err != nil {
		return FailCheck(fmt.Sprintf("%s: a new request after the refusal failed (%v): the peer closed, where with a request in flight §4.11 requires it to continue", label, err))
	}
	if st, cd, _, err := extractStatusAndCode(after); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: a new request after the refusal answered %d/%q (%v); want 200", label, st, cd, err))
	}
	return PassCheck(label + ": refused with its cause's code; the in-flight request and a new one each answered 200")
}
