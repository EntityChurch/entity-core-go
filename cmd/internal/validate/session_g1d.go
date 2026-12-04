package validate

import (
	"bytes"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
)

const (
	g1dRef = "PROPOSAL-POST-0.8.3.41-B G1 (DRAFT 6), §4.10(a), (d), (g) — before establishment a frame refused for its size or its nesting depth ends the session with no byte, whatever the frame: both are judged before its uri and operation can be read"

	// g1dDepth is the nesting depth G1-d's frame reaches: one past §4.10's
	// recommended bound (64), so past any declared bound at or below it.
	g1dDepth = 65
	// g1dPreEstablishmentBytes is §4.10(g)'s recommended bytes-before-
	// establishment bound. The size arm applies only where the declared
	// frame-size bound is below it; above it, (g) refuses first.
	g1dPreEstablishmentBytes = 64 * 1024
)

// withIncluded returns env with one more included entity of the given type
// and raw data, keyed by its content hash.
func withIncluded(env entity.Envelope, typ string, raw []byte) (entity.Envelope, error) {
	h, err := hash.Compute(typ, cbor.RawMessage(raw))
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := make(map[hash.Hash]entity.Entity, len(env.Included)+1)
	for k, v := range env.Included {
		inc[k] = v
	}
	inc[h] = entity.Entity{Type: typ, Data: cbor.RawMessage(raw), ContentHash: h}
	return entity.NewEnvelope(env.Root, inc), nil
}

// runG1dRow is G1-d: an authenticate past the nesting bound, and (where the
// declared frame-size bound is below the pre-establishment byte bound) one
// past the frame-size bound, each sent as the first frame; each must end the
// session with no byte. Without the bound, each is an honest authenticate
// that establishes, so an answer of any kind fails the row.
func runG1dRow(r *CheckRunner, addr string, declaredMaxPayload int) {
	r.Declare("session_preauth_size_or_depth_no_byte", "ENTITY-CORE-PROTOCOL §4.10(a), (d), (g), §4.11 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G1 — G1-d: before establishment an authenticate nested one level past the depth bound, and where the declared frame-size bound is below the bytes-before-establishment bound an authenticate past the frame-size bound, each end the session with no byte: no coded refusal, no CLOSE")
	r.Run("session_preauth_size_or_depth_no_byte", func() CheckOutcome {
		send := func(name string, pad func(entity.Envelope) (entity.Envelope, error)) string {
			rs, err := dialRawSession(addr)
			if err != nil {
				return name + ": " + err.Error()
			}
			defer rs.close()
			sh, err := rs.helloAndProof()
			if err != nil {
				return name + ": " + err.Error()
			}
			kp, _ := crypto.Generate()
			auth, err := protocol.CreateSessionAuthenticate(kp, sh.PeerID, rs.ch.Name, rs.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
			if err == nil {
				auth, err = pad(auth)
			}
			if err == nil {
				err = rs.sendFrame(auth)
			}
			if err != nil {
				return name + ": " + err.Error()
			}
			if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
				return fmt.Sprintf("%s: %s; want the session to end with no byte (%s)", name, why, g1dRef)
			}
			return ""
		}
		// envelope map → included map → entity map → data: g1dDepth-3 arrays.
		deep := append(bytes.Repeat([]byte{0x81}, g1dDepth-3), 0xf6)
		if why := send(fmt.Sprintf("an authenticate %d levels deep", g1dDepth), func(e entity.Envelope) (entity.Envelope, error) {
			return withIncluded(e, "app/g1d-depth", deep)
		}); why != "" {
			return FailCheck(why)
		}
		sizeArm := fmt.Sprintf("size arm not applicable: the declared frame-size bound (%d) is not below the bytes-before-establishment bound (%d), so §4.10(g) refuses first", declaredMaxPayload, g1dPreEstablishmentBytes)
		if declaredMaxPayload > 0 && declaredMaxPayload < g1dPreEstablishmentBytes {
			// A byte string of the bound's length: the frame exceeds it.
			blob, err := cbor.Marshal(make([]byte, declaredMaxPayload))
			if err != nil {
				return FailCheck("size arm: " + err.Error())
			}
			if why := send(fmt.Sprintf("an authenticate past the declared frame-size bound (%d)", declaredMaxPayload), func(e entity.Envelope) (entity.Envelope, error) {
				return withIncluded(e, "app/g1d-size", blob)
			}); why != "" {
				return FailCheck(why)
			}
			sizeArm = fmt.Sprintf("an authenticate past the declared frame-size bound (%d) → no byte", declaredMaxPayload)
		}
		return PassCheck(fmt.Sprintf("an authenticate %d levels deep → no byte; %s", g1dDepth, sizeArm))
	})
}
