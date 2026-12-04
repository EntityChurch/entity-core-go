package validate

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// §4.7's candidate is the identity entity (post-0.8.3.29 DRAFT 2 F160 item 3,
// DRAFT 3 F170). The target is the INITIATOR; the harness is an in-process
// responder whose hello carries a second system/peer beside the honest one:
// the same key, so the same peer_id, plus an extra data member, so a
// different content hash — and a signature by it over the session-proof that
// verifies. "Any candidate that verifies" admits both; only the one whose
// hash is the floor hash of its own {public_key, key_type} is the identity.
//
// What the initiator kept is observable by what follows. Every response the
// responder sends is signed under the honest hash, so an initiator that kept
// the decoy discards the authenticate response and never sends its next
// request; one that kept the honest entity goes on to deliver. The row runs
// three times: no decoy (the control — the row is driven), the decoy sorted
// before the honest entity, and the decoy sorted after it.
const rowDecoyHello = "session_hello_decoy_identity_initiator_completes"

const decoyHelloRef = "V7 §4.7 (the initiator authenticates the responder) as amended by post-0.8.3.29 DRAFT 2 F160 items 3 and 6 and DRAFT 3 F170"

// decoyIdentity returns a system/peer carrying identity's key plus an extra
// member, whose content hash sorts before identity's when before is true and
// after it otherwise.
func decoyIdentity(identity entity.Entity, before bool) (entity.Entity, error) {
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
		if (bytes.Compare(d.ContentHash.Bytes(), identity.ContentHash.Bytes()) < 0) == before {
			return d, nil
		}
	}
	return entity.Entity{}, fmt.Errorf("no decoy hash sorted on the asked side in 4096 tries")
}

// decoyPlant is the hello addition: the decoy and its verifying signature
// over the proof.
func decoyPlant(kp crypto.Keypair, before bool) (func(proof entity.Entity) []entity.Entity, error) {
	identity, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	decoy, err := decoyIdentity(identity, before)
	if err != nil {
		return nil, err
	}
	return func(proof entity.Entity) []entity.Entity {
		sig, err := types.SignatureData{Target: proof.ContentHash, Signer: decoy.ContentHash,
			Signature: kp.Sign(proof.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			return []entity.Entity{decoy}
		}
		return []entity.Entity{decoy, sig}
	}, nil
}

// decoyResponder is an in-process session peer that records the operations
// of the EXECUTEs it receives, in order.
type decoyResponder struct {
	p      *peer.Peer
	kp     crypto.Keypair
	cancel context.CancelFunc
	mu     sync.Mutex
	ops    []string
}

func startDecoyResponder(ctx context.Context, plant bool, before bool) (*decoyResponder, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	d := &decoyResponder{kp: kp}
	opts := []peer.Option{
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithSession(true),
		peer.WithAcceptPlain(true),
		peer.WithAcceptTLS13(true),
		peer.WithWireHook("f170-decoy-hello", func(ev peer.WireEvent) {
			if ev.Direction != peer.WireInbound {
				return
			}
			var env entity.Envelope
			if ecf.Decode(ev.FrameBytes, &env) != nil {
				return
			}
			if ex, err := types.ExecuteDataFromEntity(env.Root); err == nil {
				d.mu.Lock()
				d.ops = append(d.ops, ex.Operation)
				d.mu.Unlock()
			}
		}),
	}
	if plant {
		fn, err := decoyPlant(kp, before)
		if err != nil {
			return nil, err
		}
		opts = append(opts, peer.WithSessionHelloIncluded(fn))
	}
	p, err := peer.New(opts...)
	if err != nil {
		return nil, err
	}
	lctx, cancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	go p.ListenReady(lctx, ready)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		_ = p.Close()
		return nil, context.DeadlineExceeded
	}
	d.p, d.cancel = p, cancel
	return d, nil
}

// afterAuthenticate reports whether an authenticate arrived, and whether any
// other EXECUTE arrived after it.
func (d *decoyResponder) afterAuthenticate() (authed, next bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, op := range d.ops {
		if op == "authenticate" {
			authed = true
		} else if authed {
			next = true
		}
	}
	return authed, next
}

func (d *decoyResponder) close() {
	d.cancel()
	_ = d.p.Close()
}

// decoyHelloRun makes the target dial one responder and reports what the
// target did: "" when it sent a request after authenticate, else why not.
func decoyHelloRun(ctx context.Context, client *PeerClient, plant, before bool) (string, error) {
	d, err := startDecoyResponder(ctx, plant, before)
	if err != nil {
		return "", fmt.Errorf("start the responder: %w", err)
	}
	defer d.close()
	h, err := types.ComputePeerIdentityHashFromPeerID(d.kp.PeerID())
	if err != nil {
		return "", fmt.Errorf("derive responder identity hash: %w", err)
	}
	channel := Channel
	if channel == session.ChannelECS {
		channel = ""
	}
	pid := string(d.kp.PeerID())
	if _, err := client.TreePut(ctx, transportProfilePath(types.PeerIdentityHashHex(h)), tcpProfileEntityOn(pid, d.p.Addr().String(), channel)); err != nil {
		return "", fmt.Errorf("publish the responder's transport profile: %w", err)
	}
	tag := fmt.Sprintf("decoy-hello-%d", time.Now().UnixNano())
	deliverURI := "entity://" + pid + "/system/inbox/" + tag
	dID, err := d.kp.IdentityEntity()
	if err != nil {
		return "", fmt.Errorf("responder identity: %w", err)
	}
	dc, err := client.DeliveryTokenFromOwner(d.kp, dID, client.RemotePeerIdentityHash(), deliverURI, "receive", 5*time.Minute)
	if err != nil {
		return "", fmt.Errorf("create delivery token: %w", err)
	}
	if _, _, _, err := client.SubscribeChained(ctx, "system/validate/"+tag+"/*", deliverURI, "receive",
		dc, []string{"created"}, nil); err != nil {
		return "", fmt.Errorf("subscribe: %w", err)
	}
	if _, err := client.TreePut(ctx, "system/validate/"+tag+"/emit", mustCreateEntity("test/liveness-probe", map[string]string{"phase": "decoy-hello"})); err != nil {
		return "", fmt.Errorf("trigger put: %w", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, next := d.afterAuthenticate(); next {
			return "", nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if authed, _ := d.afterAuthenticate(); authed {
		return "it authenticated and sent nothing after, so it discarded the authenticate response signed under the honest identity: it kept the decoy", nil
	}
	return "it never authenticated: it refused the hello, or never dialed", nil
}

func runDecoyHelloRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run(rowDecoyHello, func() CheckOutcome {
		if !client.GrantsAllow("system/peer/transport/*") {
			return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
		}
		// Admitted control: the honest hello alone. If the target does not go
		// on to deliver here, the row is not driven.
		why, err := decoyHelloRun(ctx, client, false, false)
		if err != nil {
			return FailCheck(err.Error())
		}
		if why != "" {
			return FailCheck("control (no decoy): " + why + " — the row is not driven")
		}
		for _, before := range []bool{true, false} {
			side := "after"
			if before {
				side = "before"
			}
			why, err := decoyHelloRun(ctx, client, true, before)
			if err != nil {
				return FailCheck(err.Error())
			}
			if why != "" {
				return FailCheck(fmt.Sprintf("the hello carried a decoy system/peer (same key, extra data member, sorted %s the honest one) with its own verifying signature over the proof; %s — the candidate is the identity entity, whose hash is the floor hash of its own {public_key, key_type} (%s)", side, why, decoyHelloRef))
			}
		}
		return PassCheck("control delivered; with a signing decoy sorted before and then after the honest identity, the initiator kept the derived identity, accepted the honest-signed authenticate response and delivered")
	})
}
