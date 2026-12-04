package validate

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// §4.7 as one condition on one candidate (post-0.8.3.29 DRAFT 2, F160 item
// 3). The target is the INITIATOR; the harness is the responder, and its
// hello carries a second system/peer beside the honest one: the same key,
// so the same peer_id, plus an extra data member, so a different content
// hash — and that hash sorts first, so a reader taking included in order
// examines the decoy first. The decoy derives the identity and has a
// verifiable key type, but the session-proof's signature names the honest
// entity as signer, so the decoy fails the third condition. Any candidate
// satisfying all three passes: the initiator completes and goes on to
// authenticate. Refusing the hello — "more than one system/peer" or
// "signer is not the included system/peer" — is the first-match defect.
const rowDecoyHello = "session_hello_decoy_identity_initiator_completes"

const decoyHelloRef = "V7 §4.7 (the initiator authenticates the responder) as amended by post-0.8.3.29 DRAFT 2 F160 items 3 and 6"

// decoyIdentity returns a system/peer carrying identity's key plus an extra
// member, whose content hash sorts before identity's.
func decoyIdentity(identity entity.Entity) (entity.Entity, error) {
	var m map[string]any
	if err := ecf.Decode(identity.Data, &m); err != nil {
		return entity.Entity{}, err
	}
	for i := 0; i < 4096; i++ {
		m["validator_decoy"] = uint64(i)
		raw, err := ecf.Encode(m)
		if err != nil {
			return entity.Entity{}, err
		}
		d, err := entity.NewEntityFormat(identity.ContentHash.Algorithm, identity.Type, cbor.RawMessage(raw))
		if err != nil {
			return entity.Entity{}, err
		}
		if bytes.Compare(d.ContentHash.Bytes(), identity.ContentHash.Bytes()) < 0 {
			return d, nil
		}
	}
	return entity.Entity{}, fmt.Errorf("no decoy hash sorted first in 4096 tries")
}

// decoyHelloEnvelope is the responder's first frame with a decoy identity.
func decoyHelloEnvelope(kp crypto.Keypair, channel string, binding []byte) (entity.Envelope, error) {
	identity, err := kp.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	decoy, err := decoyIdentity(identity)
	if err != nil {
		return entity.Envelope{}, err
	}
	skew := capability.Skew()
	hello, err := types.SessionHelloData{
		PeerID:      string(kp.PeerID()),
		Protocols:   []string{"entity-core/1.0"},
		Timestamp:   uint64(time.Now().UnixMilli()),
		HashFormats: []string{"ecfv1-sha256"},
		KeyTypes:    []string{crypto.KeyTypeString(kp.KeyType)},
		SkewMs:      &skew,
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, err := types.SessionProofData{Role: types.SessionRoleResponder, PeerID: string(kp.PeerID()),
		Channel: channel, Declarations: hello.ContentHash, Binding: binding}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := types.SignatureData{Target: proof.ContentHash, Signer: identity.ContentHash,
		Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: kp.Sign(proof.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(hello, map[hash.Hash]entity.Entity{
		decoy.ContentHash:    decoy,
		identity.ContentHash: identity,
		proof.ContentHash:    proof,
		sig.ContentHash:      sig,
	}), nil
}

// decoyResponder answers each inbound connection with the decoy hello and
// reports what the initiator sent next: the root type of its next frame, or
// the error that ended the connection.
type decoyResponder struct {
	ln      net.Listener
	kp      crypto.Keypair
	outcome chan string
}

func startDecoyResponder() (*decoyResponder, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &decoyResponder{ln: ln, kp: kp, outcome: make(chan string, 8)}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(raw)
		}
	}()
	return d, nil
}

func (d *decoyResponder) report(s string) {
	select {
	case d.outcome <- s:
	default:
	}
}

func (d *decoyResponder) serve(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	sc, err := session.Accept(raw, session.Accepting{Plain: true, TLS13: true})
	if err != nil {
		d.report("handshake failed: " + err.Error())
		return
	}
	defer sc.Close()
	b := sc.Binding()
	env, err := decoyHelloEnvelope(d.kp, sc.Channel(), b[:])
	if err != nil {
		d.report("build decoy hello: " + err.Error())
		return
	}
	if err := wire.WriteEnvelope(sc, env); err != nil {
		d.report("send decoy hello: " + err.Error())
		return
	}
	next, err := wire.ReadEnvelopeNoValidate(sc)
	if err != nil {
		d.report("closed after the hello: " + err.Error())
		return
	}
	var ed types.ExecuteData
	if next.Root.Type == types.TypeExecute && ecf.Decode(next.Root.Data, &ed) == nil {
		d.report("execute:" + ed.Operation)
		return
	}
	d.report("frame:" + next.Root.Type)
}

func (d *decoyResponder) close() { d.ln.Close() }

func runDecoyHelloRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run(rowDecoyHello, func() CheckOutcome {
		if !client.GrantsAllow("system/peer/transport/*") {
			return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
		}
		d, err := startDecoyResponder()
		if err != nil {
			return FailCheck("start the decoy responder: " + err.Error())
		}
		defer d.close()
		h, err := types.ComputePeerIdentityHashFromPeerID(d.kp.PeerID())
		if err != nil {
			return FailCheck("derive responder identity hash: " + err.Error())
		}
		channel := Channel
		if channel == session.ChannelECS {
			channel = ""
		}
		pid := string(d.kp.PeerID())
		if _, err := client.TreePut(ctx, transportProfilePath(types.PeerIdentityHashHex(h)), tcpProfileEntityOn(pid, d.ln.Addr().String(), channel)); err != nil {
			return FailCheck("publish the responder's transport profile: " + err.Error())
		}
		tag := fmt.Sprintf("decoy-hello-%d", time.Now().UnixNano())
		deliverURI := "entity://" + pid + "/system/inbox/" + tag
		token, tokenSig, err := client.CreateDeliveryToken(deliverURI, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}
		if _, _, _, err := client.Subscribe(ctx, "system/validate/"+tag+"/*", deliverURI, "receive",
			token, tokenSig, []string{"created"}, nil); err != nil {
			return FailCheck("subscribe: " + err.Error())
		}
		if _, err := client.TreePut(ctx, "system/validate/"+tag+"/emit", mustCreateEntity("test/liveness-probe", map[string]string{"phase": "decoy-hello"})); err != nil {
			return FailCheck("trigger put: " + err.Error())
		}
		select {
		case got := <-d.outcome:
			if got == "execute:authenticate" {
				return PassCheck("the hello carried a decoy system/peer examined first; the initiator took the candidate that satisfied all three conditions and authenticated")
			}
			return FailCheck(fmt.Sprintf("the responder's hello carried a decoy system/peer (same key, different content hash, sorted first) beside the honest one, and the initiator did not go on to authenticate: %s — any candidate satisfying identity, key type and signature passes (%s)", got, decoyHelloRef))
		case <-time.After(15 * time.Second):
			return FailCheck("the target never dialed the responder within 15s: its subscription delivery did not go out, so the hello was never read")
		}
	})
}
