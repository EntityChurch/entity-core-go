package validate

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// rowNetClose1Dialer is NET-CLOSE-1's dialing-end arm (EXTENSION-NETWORK
// revision 4, arch -11-p §1.4, G-11e-3): `close` ends a session THIS PEER
// DIALED by core §4.0's two-phase close. The other end's request admitted on
// it before the close is answered; its request after the close began is
// refused 503 session_closing, not admitted; then CLOSE ends the session; and
// no `connect` `close` EXECUTE crosses the wire.
//
// The harness is a peer the target dials (maintain-peer). The harness asks
// the target, back over that session, to pull from it; the target's `fetch`
// reaches the harness over the same session and is held there, so the pull is
// admitted and unanswered when the validator asks the target to close. The
// harness admits the fetch because it carries the grant the harness delivered
// (row 68's road: REVISION pull is the ambient send a validator can drive).
const rowNetClose1Dialer = "network_close_on_the_dialing_end"

const netClose1DialerRef = "EXTENSION-NETWORK §9 close, revision 4, its row NET-CLOSE-1 at the end that dialed (arch -11-p section 1.4), over ENTITY-CORE-PROTOCOL §4.0's two-phase close: the target dials the harness (maintain-peer); the harness sends a request back over that session which the target admits and holds; the target is asked to close → that request is answered, a request the harness sends after the close began is 503 session_closing, then CLOSE ends the session, and no connect:close EXECUTE is sent. Not measured where the target's pull does not reach the harness on that session"

// closeHarness is the peer the target dials for NET-CLOSE-1's dialing end.
type closeHarness struct {
	peer     *peer.Peer
	kp       crypto.Keypair
	cancel   context.CancelFunc
	id, addr string
	fetch    *heldFetch
	closes   atomic.Int64 // connect:close EXECUTEs received
}

// heldFetch is a system/revision handler whose fetch is admitted, then held
// until release, then answers an empty prefix.
type heldFetch struct {
	once     sync.Once
	admitted chan struct{}
	release  chan struct{}
}

func (h *heldFetch) Name() string { return "validate/held-fetch" }

func (h *heldFetch) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	if req.Operation != "fetch" {
		return handler.NewErrorResponse(501, "unsupported_operation", "the harness serves fetch only")
	}
	h.once.Do(func() { close(h.admitted) })
	select {
	case <-h.release:
	case <-time.After(15 * time.Second):
	case <-ctx.Done():
	}
	hasMore := false
	root, err := types.RevisionFetchResultData{HasMore: &hasMore}.ToEntity()
	if err != nil {
		return nil, err
	}
	env, err := entity.Envelope{Root: root, Included: nil}.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: env}, nil
}

func startCloseHarness(kp crypto.Keypair) (*closeHarness, error) {
	g := &closeHarness{kp: kp, fetch: &heldFetch{admitted: make(chan struct{}), release: make(chan struct{})}}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithSession(SessionMode),
		peer.WithHandler("system/revision", g.fetch),
		peer.WithWireHook("net-close-1-count", func(ev peer.WireEvent) {
			if ev.Direction != peer.WireInbound || ev.RootType != types.TypeExecute {
				return
			}
			var env entity.Envelope
			if ecf.Decode(ev.FrameBytes, &env) != nil {
				return
			}
			if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "close" {
				g.closes.Add(1)
			}
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("construct the harness peer: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go p.ListenReady(ctx, ready)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		p.Close()
		return nil, fmt.Errorf("the harness listener never became ready")
	}
	g.peer, g.cancel, g.id, g.addr = p, cancel, string(p.PeerID()), p.Addr().String()
	return g, nil
}

func (g *closeHarness) stop() {
	g.fetch.once.Do(func() { close(g.fetch.admitted) })
	select {
	case <-g.fetch.release:
	default:
		close(g.fetch.release)
	}
	g.cancel()
	g.peer.Close()
}

// sessionFrom is the established session the target opened to the harness.
func (g *closeHarness) sessionFrom(target string, within time.Duration) *peer.Connection {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		for _, c := range g.peer.Connections() {
			if cs := c.ConnState(); cs != nil && cs.Completed && string(cs.RemotePeerID) == target && !c.IsClosed() {
				return c
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil
}

func probeNetClose1Dialer(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	// What the target grants the harness on the session it dials: pull at a
	// prefix of the target's (the held request) and tree get (the request
	// after the close began).
	grants := []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/revision"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"pull"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
	}
	if err := pConfigure(ctx, client, pattern, grants, nil); err != nil {
		return SkipCheck("configure the target's policy entry for the harness identity: " + err.Error() + " — run with -identity framework-admin")
	}
	g, err := startCloseHarness(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer g.stop()

	target := string(client.RemotePeerID())
	maintain, err := types.MaintainRequestData{PeerID: g.id, Address: g.addr}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	resp, _, _, err := client.SendExecuteRaw(ctx, networkURI(client), "maintain-peer", maintain, &types.ResourceTarget{Targets: []string{"system/network"}})
	if err != nil {
		return FailCheck("maintain-peer toward the harness: " + err.Error())
	}
	if resp.Status == 403 {
		return SkipCheck("maintain-peer refused 403: the network handler is admin-only (§3.2); run -identity framework-admin")
	}
	if resp.Status != 200 {
		code, _ := decodeResultErrorCode(resp)
		return FailCheck(fmt.Sprintf("maintain-peer toward the harness answered %d %s, want 200", resp.Status, code))
	}
	defer networkRelease(ctx, client, g.id)
	sess := g.sessionFrom(target, 5*time.Second)
	if sess == nil {
		return WarnCheck("not measured: the target did not open a session to the harness after maintain-peer")
	}

	// The held request: pull from the harness, back over the target's session.
	type answer struct {
		status uint
		err    error
	}
	held := make(chan answer, 1)
	go func() {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		params, err := types.RevisionPullParamsData{Prefix: fmt.Sprintf("validate-net-close-%d/", time.Now().UnixNano()), Remote: g.id}.ToEntity()
		if err != nil {
			held <- answer{err: err}
			return
		}
		r, err := g.peer.RemoteExecute(pctx, "entity://"+target+"/system/revision", "pull", params, nil)
		if err != nil {
			held <- answer{err: err}
			return
		}
		held <- answer{status: r.Status}
	}()
	select {
	case <-g.fetch.admitted:
	case a := <-held:
		return WarnCheck(fmt.Sprintf("not measured: the target's pull answered (%d, %v) without its fetch reaching the harness on the session it dialed", a.status, a.err))
	case <-time.After(10 * time.Second):
		return WarnCheck("not measured: the target's pull did not reach the harness on the session it dialed within 10 s")
	}

	// The close, while the pull is admitted and held.
	closeParams, err := types.CloseRequestData{PeerID: g.id, Reason: "idle"}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	closed := make(chan answer, 1)
	go func() {
		r, _, _, err := client.SendExecuteRaw(ctx, networkURI(client), "close", closeParams, &types.ResourceTarget{Targets: []string{"system/network"}})
		closed <- answer{status: r.Status, err: err}
	}()

	// A request after the close began is refused, not admitted.
	var refusal string
	afterDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(afterDeadline) && refusal == "" {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		get, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
		r, err := sess.Execute(rctx, "entity://"+target+"/system/tree", "get", get, &types.ResourceTarget{Targets: []string{"system/type/primitive/any"}})
		cancel()
		if err != nil {
			refusal = "error: " + err.Error()
			break
		}
		st, code, _, derr := extractStatusAndCode(r)
		if derr == nil && st == 503 && code == "session_closing" {
			refusal = "ok"
			break
		}
		if derr != nil || st != 200 {
			refusal = fmt.Sprintf("%d %s", st, code)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(g.fetch.release)

	var a answer
	select {
	case a = <-held:
	case <-time.After(20 * time.Second):
		return FailCheck("the request the target admitted before the close was never answered (" + netClose1DialerRef + ")")
	}
	if a.err != nil {
		return FailCheck(fmt.Sprintf("the request the target admitted before the close got no answer: %v — the session ended over it (%s)", a.err, netClose1DialerRef))
	}
	if refusal != "ok" {
		if refusal == "" {
			return FailCheck("a request sent within 5 s after the close began was admitted every time: the closing end did not stop admitting (" + netClose1DialerRef + ")")
		}
		return FailCheck("a request sent after the close began was answered " + refusal + ", want 503 session_closing (" + netClose1DialerRef + ")")
	}
	ended := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if sess.EndedByClose() {
			ended = true
			break
		}
	}
	if !ended {
		return FailCheck("the session did not end by the target's CLOSE within 10 s after the held request was answered (" + netClose1DialerRef + ")")
	}
	if n := g.closes.Load(); n != 0 {
		return FailCheck(fmt.Sprintf("the harness received %d connect:close EXECUTE(s): the retired NETWORK close message, not §4.0's CLOSE (%s)", n, netClose1DialerRef))
	}
	if c := <-closed; c.err != nil || c.status != 200 {
		return FailCheck(fmt.Sprintf("close answered %d (%v), want 200", c.status, c.err))
	}
	return PassCheck(fmt.Sprintf("the dialing end closed in two phases: the held request answered %d, a later one 503 session_closing, then CLOSE; no connect:close", a.status))
}
