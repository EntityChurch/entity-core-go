package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// catActiveFormat is §4.5a on a connection whose active content_hash_format
// is not the target's home format: the target runs a non-floor home
// (--hash-type sha384) and this validator runs at the floor, so the two
// negotiate down to SHA-256. Every other pass runs peer and validator at one
// format, where "the active format", "the home format" and "the floor" are
// the same byte, and none of these rows can fail. That is how go authored its
// whole wire surface under its home for as long as it had one, and how py's
// reconnect guard read the format before the frame that negotiates it: right
// by accident at the floor, and the only format a single-format run
// exercises.
//
// Not in ValidationSuite.Run (category_reachability_test.go names why): the
// posture is the peer's start flag and the validator's own home, which no
// single-posture run arms. Scored by validate-complete.sh's mixed-format pass.
const catActiveFormat = "active_format"

func runActiveFormat(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catActiveFormat)
	r.Declare("posture_negotiated_below_the_home",
		"ENTITY-CORE-PROTOCOL §4.5a (the active format is a property of the connection, not of a peer) — this category's posture: the target advertises a non-floor home first and the connection is SHA-256")
	r.Declare("responder_first_frame_at_the_floor",
		"ENTITY-CORE-PROTOCOL §4.5a item 1b (the responder's first frame crosses before a format is negotiated and is encoded under ECFv1-SHA-256)")
	r.Declare("response_framing_under_the_active_format",
		"ENTITY-CORE-PROTOCOL §4.5a items 1 and 2 (EXECUTE_RESPONSE framing and signatures under the active format; never outside it)")
	r.Declare("authenticate_outside_the_floor_is_invalid_request",
		"ENTITY-CORE-PROTOCOL §4.7 step 4 (an authenticate authored under a supported format other than the floor, §4.5a item 1b: 400 invalid_request)")

	homeFirst := ""
	if client.sessionHello != nil && len(client.sessionHello.HashFormats) > 0 {
		homeFirst = client.sessionHello.HashFormats[0]
	}
	postureOK := homeFirst != "" && homeFirst != "ecfv1-sha256" && client.ActiveHashFormat() == hash.AlgorithmSHA256

	r.Run("posture_negotiated_below_the_home", func() CheckOutcome {
		if !postureOK {
			// Fails, never skips: a run with home = active scores every row below
			// as a pass that measured nothing.
			return FailCheck(fmt.Sprintf("posture: the target advertises %v and the connection is 0x%02x; this category needs a non-floor home (peer --hash-type sha384) under a floor validator (no -hash-format), or every row below passes without measuring anything",
				helloFormats(client), client.ActiveHashFormat()))
		}
		return PassCheck(fmt.Sprintf("the target prefers %s and the connection negotiated 0x00", homeFirst))
	})

	r.Run("responder_first_frame_at_the_floor", func() CheckOutcome {
		hello, _, err := rawSessionHello(ctx, client.Addr())
		if err != nil {
			return FailCheck("could not read the responder's first frame: " + err.Error())
		}
		var off []string
		for _, e := range append([]entity.Entity{hello.Root}, includedOf(hello)...) {
			if e.ContentHash.Algorithm != hash.AlgorithmSHA256 {
				off = append(off, fmt.Sprintf("%s at 0x%02x", e.Type, e.ContentHash.Algorithm))
			}
		}
		if len(off) > 0 {
			return FailCheck(fmt.Sprintf("the first frame carries %v; it crosses before negotiation and every entity in it is authored under the floor, 0x00", off))
		}
		return PassCheck(fmt.Sprintf("the hello and its %d included entities are all at 0x00", len(hello.Included)))
	})

	r.Run("response_framing_under_the_active_format", func() CheckOutcome {
		params, resource, err := tree.CreateGetRequest("system/type/system/peer", "entity")
		if err != nil {
			return FailCheck("build tree:get: " + err.Error())
		}
		env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.remotePeerID), "get", params, resource)
		if err != nil {
			return FailCheck("tree:get: " + err.Error())
		}
		active := client.ActiveHashFormat()
		formats := []byte{env.Root.ContentHash.Algorithm}
		for _, e := range env.Included {
			if e.Type != types.TypeSignature {
				continue
			}
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == env.Root.ContentHash {
				formats = append(formats, e.ContentHash.Algorithm)
			}
		}
		if len(formats) < 2 {
			return FailCheck("the response carries no signature over its root (carried-request §3a); the framing format cannot be judged")
		}
		for _, f := range formats {
			if f != active {
				return FailCheck(fmt.Sprintf("the response root and its signature are at %x on a connection whose active format is 0x%02x: framing authored under the home, not the connection", formats, active))
			}
		}
		return PassCheck(fmt.Sprintf("the response root and its signature are at the active 0x%02x", active))
	})

	r.Run("authenticate_outside_the_floor_is_invalid_request", func() CheckOutcome {
		if !postureOK {
			return FailCheck("posture: the target does not advertise a non-floor format, so a non-floor authenticate is §1.2's unsupported_content_hash_format at step 1, not this row")
		}
		st, code, err := sessionAuthenticateAt(ctx, client.Addr(), hash.AlgorithmSHA384)
		if err != nil {
			return FailCheck("probe: " + err.Error())
		}
		ctlSt, ctlCode, err := sessionAuthenticateAt(ctx, client.Addr(), hash.AlgorithmSHA256)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if ctlSt != 200 {
			return FailCheck(fmt.Sprintf("control: the floor authenticate answered %d/%q, so the probe's answer cannot be attributed to its format", ctlSt, ctlCode))
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("an authenticate at 0x01 answered %d/%q, want 400/invalid_request (control at 0x00: %d)", st, code, ctlSt))
		}
		return PassCheck(fmt.Sprintf("an authenticate at 0x01 is 400/invalid_request; the same at 0x00 is %d", ctlSt))
	})
	return r.Results()
}

func helloFormats(c *PeerClient) []string {
	if c.sessionHello == nil {
		return nil
	}
	return c.sessionHello.HashFormats
}

func includedOf(env entity.Envelope) []entity.Entity {
	out := make([]entity.Entity, 0, len(env.Included))
	for _, e := range env.Included {
		out = append(out, e)
	}
	return out
}

// rawSessionHello opens a fresh session to addr as a new key and returns the
// responder's first frame, verified, and the client holding the session.
func rawSessionHello(ctx context.Context, addr string) (entity.Envelope, *PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return entity.Envelope{}, nil, err
	}
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return entity.Envelope{}, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := pc.Connect(ctx); err != nil {
		pc.Close()
		return entity.Envelope{}, nil, fmt.Errorf("session connect: %w", err)
	}
	frame, err := pc.readFrame(ctx)
	if err != nil {
		pc.Close()
		return entity.Envelope{}, nil, fmt.Errorf("no first frame: %w", err)
	}
	var hello entity.Envelope
	if err := ecf.Decode(frame, &hello); err != nil {
		pc.Close()
		return entity.Envelope{}, nil, fmt.Errorf("first frame does not decode: %w", err)
	}
	return hello, pc, nil
}

// sessionAuthenticateAt runs a session handshake whose authenticate EXECUTE is
// authored under alg (its proof and signature as built: the root is what §4.7
// step 4 judges), and returns the answer's status and code.
func sessionAuthenticateAt(ctx context.Context, addr string, alg byte) (uint, string, error) {
	hello, pc, err := rawSessionHello(ctx, addr)
	if err != nil {
		return 0, "", err
	}
	defer pc.Close()
	b := pc.sessionConn.Binding()
	sh, err := protocol.VerifySessionHello(hello, "", pc.sessionConn.Channel(), b[:])
	if err != nil {
		return 0, "", fmt.Errorf("the responder's hello does not verify: %w", err)
	}
	auth, err := protocol.CreateSessionAuthenticate(pc.keypair, sh.PeerID, pc.sessionConn.Channel(), b[:],
		protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
	if err != nil {
		return 0, "", err
	}
	if auth.Root.ContentHash.Algorithm != alg {
		root, err := entity.NewEntityFormat(alg, auth.Root.Type, auth.Root.Data)
		if err != nil {
			return 0, "", err
		}
		auth = entity.NewEnvelope(root, auth.Included)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := pc.writeEnvelope(ctx, auth); err != nil {
		return 0, "", fmt.Errorf("send authenticate: %w", err)
	}
	respBytes, err := pc.readFrame(ctx)
	if err != nil {
		return 0, "", fmt.Errorf("no authenticate response: %w", err)
	}
	var resp entity.Envelope
	if err := ecf.Decode(respBytes, &resp); err != nil {
		return 0, "", fmt.Errorf("authenticate response does not decode: %w", err)
	}
	st, code, _, err := extractStatusAndCode(resp)
	return st, code, err
}
