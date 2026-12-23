package validate

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// Core -I and NETWORK §10.4 on the wire: a dispatch marked
// open_connection_only begins no session. The mark is local, so the row sets
// it at the peer under test through its §7a dispatch-outbound scaffold
// (`open_connection_only: true`: the handler marks its own sub-request, I1),
// and counts at a counterpart B over the wire. A dial is an authenticate
// begun at B. B's listener is published in the target's tree, so a dial
// would be accepted and counted: the control shows the count moving.
const (
	rowOCONoSession   = "open_connection_only_no_session_dials_nothing"
	rowOCOOpenSession = "open_connection_only_open_session_carries"
)

const ocoRef = "ENTITY-CORE-PROTOCOL §6.8, §6.12 as core PROPOSAL-POST-0.8.4-I DRAFT 1 I1/I2 adds them; EXTENSION-NETWORK §10 step 1a, §10.4 as arch's open_connection_only proposal adds them"

// RequireOpenConnectionOnly says the target builds core -I: the rows are
// declared and run, and fail closed (validate-peer
// -require-open-connection-only; the gate sets it for go, and for a kernel
// once it reports -I built). Unset, the rows are not in the check set at all.
// -I is a proposal, not folded text, so a peer measured against the folded
// core (keystone's five at 0.8.4.10, a kernel before its -I pass) sees
// exactly the set it would have seen without them. When -I folds, the rows
// join the default set and this flag goes.
var RequireOpenConnectionOnly bool

func declareOpenConnectionOnlyRows(r *CheckRunner) {
	if !RequireOpenConnectionOnly {
		return
	}
	r.Declare(rowOCONoSession, ocoRef+" (rows I-1's refusal, NET-OPEN-ONLY-1) — the target knows B's listener and holds no session with B; its sub-dispatch to B, marked open_connection_only, answers 503 no_open_connection and B counts zero handshakes from it. Control: the same sub-dispatch unmarked reaches B, and B counts a handshake")
	r.Declare(rowOCOOpenSession, ocoRef+" (rows I-2, NET-OPEN-ONLY-4(a)) — with the session the control opened, the same marked sub-dispatch is answered by B, and B counts no new handshake")
}

// ocoCounterpart is B: a listening go peer serving system/validate/echo,
// counting the authenticate EXECUTEs it receives.
type ocoCounterpart struct {
	kp       crypto.Keypair
	identity entity.Entity
	p        *peer.Peer
	cancel   context.CancelFunc
	auths    atomic.Int64
}

func startOCOCounterpart() (*ocoCounterpart, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	b := &ocoCounterpart{kp: kp, identity: id}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithSession(SessionMode),
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithWireHook("oco-dials", func(evt peer.WireEvent) {
			if evt.Direction != peer.WireInbound || evt.RootType != types.TypeExecute {
				return
			}
			var env entity.Envelope
			if ecf.Decode(evt.FrameBytes, &env) != nil {
				return
			}
			if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "authenticate" {
				b.auths.Add(1)
			}
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("construct B: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go p.ListenReady(ctx, ready)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		p.Close()
		return nil, fmt.Errorf("B's listener never became ready")
	}
	b.p, b.cancel = p, cancel
	return b, nil
}

func (b *ocoCounterpart) stop() {
	b.cancel()
	b.p.Close()
}

// ocoOutcome is one dispatch-outbound to B: the outer answer, and B's
// answer as the target relayed it.
type ocoOutcome struct {
	outerStatus int
	outerCode   string
	innerStatus int
	innerCode   string
}

// refused reports the no_open_connection refusal, relayed or wrapped.
func (o ocoOutcome) refused() bool {
	return (o.outerStatus == 503 && o.outerCode == "no_open_connection") ||
		(o.outerStatus == 200 && o.innerStatus == 503 && o.innerCode == "no_open_connection")
}

// sendDispatchOutboundToB asks the target to dispatch echo to B under a
// credential B minted for it, marked or not.
func (c *PeerClient) sendDispatchOutboundToB(ctx context.Context, b *ocoCounterpart, capEnt, sig entity.Entity, marked bool) (ocoOutcome, error) {
	var out ocoOutcome
	capRaw, err := ecf.Encode(capEnt)
	if err != nil {
		return out, err
	}
	granterRaw, err := ecf.Encode(b.identity)
	if err != nil {
		return out, err
	}
	sigRaw, err := ecf.Encode(sig)
	if err != nil {
		return out, err
	}
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "open-connection-only"})
	if err != nil {
		return out, err
	}
	params := map[string]interface{}{
		"target":                 fmt.Sprintf("entity://%s/%s", b.p.PeerID(), conformance.PatternEcho),
		"operation":              "echo",
		"value":                  cbor.RawMessage(valueRaw),
		"reentry_capability":     cbor.RawMessage(capRaw),
		"reentry_granters":       []cbor.RawMessage{granterRaw},
		"reentry_cap_signatures": []cbor.RawMessage{sigRaw},
	}
	if marked {
		params["open_connection_only"] = true
	}
	paramsRaw, err := ecf.Encode(params)
	if err != nil {
		return out, err
	}
	paramsEnt, err := entity.NewEntity("primitive/any", cbor.RawMessage(paramsRaw))
	if err != nil {
		return out, err
	}
	uri := fmt.Sprintf("entity://%s/%s", c.remotePeerID, conformance.PatternDispatchOutbound)
	env, _, err := c.SendExecute(ctx, uri, "dispatch", paramsEnt, nil)
	if err != nil {
		return out, fmt.Errorf("send dispatch-outbound to B: %w", err)
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return out, fmt.Errorf("decode dispatch-outbound response: %w", err)
	}
	out.outerStatus = int(respData.Status)
	if respData.Status != 200 {
		out.outerCode, _ = decodeResultErrorCode(respData)
		return out, nil
	}
	var outer entity.Entity
	if err := ecf.Decode(respData.Result, &outer); err != nil {
		return out, fmt.Errorf("decode dispatch-outbound result: %w", err)
	}
	var inner conformance.DispatchOutboundResult
	if err := ecf.Decode(outer.Data, &inner); err != nil {
		return out, fmt.Errorf("decode dispatch-outbound inner result: %w", err)
	}
	out.innerStatus = int(inner.Status)
	if inner.Status != 200 {
		var errEnt entity.Entity
		if ecf.Decode(inner.Result, &errEnt) == nil {
			if ed, err := types.ErrorDataFromEntity(errEnt); err == nil {
				out.innerCode = ed.Code
			}
		}
	}
	return out, nil
}

// ocoQuiet is how long B is watched for a dial after a refusal: longer than
// a dial to a loopback listener takes.
const ocoQuiet = 1500 * time.Millisecond

func runOpenConnectionOnlyRows(ctx context.Context, r *CheckRunner, target *PeerClient) {
	if !RequireOpenConnectionOnly {
		return
	}
	var b *ocoCounterpart
	var capEnt, sig entity.Entity

	r.Run(rowOCONoSession, func() CheckOutcome {
		if !target.HasConformanceHandlers(ctx) {
			return SkipCheck("target peer not run with --validate (system/validate/dispatch-outbound absent; the mark is local and has no other entry point)")
		}
		var err error
		if b, err = startOCOCounterpart(); err != nil {
			return FailCheck("harness: " + err.Error())
		}
		bHash, err := types.ComputePeerIdentityHashFromPeerID(b.p.PeerID())
		if err != nil {
			return FailCheck("harness: " + err.Error())
		}
		if _, err := target.TreePut(ctx, transportProfilePath(types.PeerIdentityHashHex(bHash)), tcpProfileEntityFor(string(b.p.PeerID()), b.p.Addr().String())); err != nil {
			return FailCheck("harness: publish B's listener in the target's tree: " + err.Error())
		}
		resource := fmt.Sprintf("/%s/%s", b.p.PeerID(), conformance.PatternEcho)
		capEnt, _, sig, err = target.mintReentryCapBy([]string{"echo"}, func(g map[interface{}]interface{}) {
			g["resources"] = map[interface{}]interface{}{"include": []interface{}{resource}}
		}, b.kp, b.identity)
		if err != nil {
			return FailCheck("harness: mint B's credential for the target: " + err.Error())
		}
		if err := capability.RecordIssuance(b.p.Store(), b.p.LocationIndex().Set, capEnt); err != nil {
			return FailCheck("harness: B records its issuance: " + err.Error())
		}

		marked, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, true)
		if err != nil {
			return FailCheck(err.Error())
		}
		time.Sleep(ocoQuiet)
		dialsMarked := b.auths.Load()

		ctl, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, false)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		dialsCtl := b.auths.Load()
		if ctl.outerStatus != 200 || ctl.innerStatus != 200 || dialsCtl == dialsMarked {
			return FailCheck(fmt.Sprintf("control: the unmarked sub-dispatch to B gave outer=%d %q inner=%d %q with B's handshakes %d→%d, want 200/200 and a handshake — without it a zero below is not evidence", ctl.outerStatus, ctl.outerCode, ctl.innerStatus, ctl.innerCode, dialsMarked, dialsCtl))
		}
		if dialsMarked != 0 {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch dialed: B counted %d handshake(s) from it (outer=%d %q inner=%d %q); a dispatch marked open_connection_only begins no session (core -I I1)", dialsMarked, marked.outerStatus, marked.outerCode, marked.innerStatus, marked.innerCode))
		}
		if !marked.refused() {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch with no session answered outer=%d %q inner=%d %q, want 503 no_open_connection relayed or wrapped (core -I I2)", marked.outerStatus, marked.outerCode, marked.innerStatus, marked.innerCode))
		}
		return PassCheck(fmt.Sprintf("marked: 503 no_open_connection, B counted 0 handshakes in %v; control unmarked: answered 200, B counted %d", ocoQuiet, dialsCtl))
	})

	r.Run(rowOCOOpenSession, func() CheckOutcome {
		if out, ok := r.Require(rowOCONoSession); !ok {
			return out
		}
		before := b.auths.Load()
		o, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, true)
		if err != nil {
			return FailCheck(err.Error())
		}
		after := b.auths.Load()
		if o.outerStatus != 200 || o.innerStatus != 200 {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch over the open session answered outer=%d %q inner=%d %q, want B's 200 (core -I I1: carried by a session already established)", o.outerStatus, o.outerCode, o.innerStatus, o.innerCode))
		}
		if after != before {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch over the open session dialed: B's handshakes %d→%d", before, after))
		}
		return PassCheck(fmt.Sprintf("marked, with the session open: answered 200 by B, no new handshake (%d)", after))
	})

	if b != nil {
		b.stop()
	}
}
