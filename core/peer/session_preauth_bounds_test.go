package peer

import (
	"errors"
	"io"

	"net"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// readNoByte reads from c until the transport ends or within passes. It
// returns how many bytes arrived and whether the transport ended (EOF or a
// reset) rather than timing out.
func readNoByte(t *testing.T, c net.Conn, within time.Duration) (n int, ended bool) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 512)
	for {
		k, err := c.Read(buf)
		n += k
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return n, false
		}
		return n, true
	}
}

// TestUnestablishedBoundClosesANewSessionWithNoByte is §4.10(e) at the real
// accept path: with the count of sessions not yet established at the bound, a
// new connection is ended with no byte. Go refuses the newcomer; the spec's
// SHOULD (drop the oldest or a random one) is not what go does. The control
// is the same dial below the bound, which is held open waiting for the
// initiator's flight, so the close is (e)'s and not something else's.
// No wire row can drive this: a check set cannot hold 256 sessions at a peer
// it does not run (-42-A DRAFT 6 §4, named in the fold record).
func TestUnestablishedBoundClosesANewSessionWithNoByte(t *testing.T) {
	server := startPeer(t, WithSession(true))
	addr := server.Addr().String()

	server.unestablished.Store(maxUnestablished)
	at, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer at.Close()
	if n, ended := readNoByte(t, at, 3*time.Second); !ended || n != 0 {
		t.Fatalf("at the (e) bound: %d bytes, ended=%v; want the transport ended with no byte", n, ended)
	}
	if got := server.unestablished.Load(); got != maxUnestablished {
		t.Fatalf("a refused newcomer moved the (e) count to %d, want %d", got, maxUnestablished)
	}

	server.unestablished.Store(0)
	below, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer below.Close()
	if n, ended := readNoByte(t, below, 500*time.Millisecond); ended || n != 0 {
		t.Fatalf("below the (e) bound: %d bytes, ended=%v; want the session held open awaiting the initiator", n, ended)
	}
}

// TestASilentInitiatorIsEndedByF is §4.10(f) at the real accept path: an
// initiator that connects and sends nothing is ended with no byte when the
// bound passes, and its place in the (e) count is released. Without (f) it
// would be held forever. No wire row drives (f) (-42-A DRAFT 6 §4).
func TestASilentInitiatorIsEndedByF(t *testing.T) {
	defer func(d time.Duration) { sessionHandshakeDeadline = d }(sessionHandshakeDeadline)
	sessionHandshakeDeadline = 300 * time.Millisecond

	server := startPeer(t, WithSession(true))
	c, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	n, ended := readNoByte(t, c, 5*time.Second)
	if !ended || n != 0 {
		t.Fatalf("a silent initiator: %d bytes, ended=%v after %s; want the transport ended with no byte when (f) passes", n, ended, time.Since(start))
	}
	if took := time.Since(start); took < sessionHandshakeDeadline/2 {
		t.Fatalf("ended after %s, before (f)'s %s: something else closed it", took, sessionHandshakeDeadline)
	}
	deadline := time.Now().Add(2 * time.Second)
	for server.unestablished.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the (e) count is %d after (f) ended the session, want 0", server.unestablished.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFIsDischargedAtTheDecision is (f)'s end at a refused authenticate
// (-42-A DRAFT 6 §1, §4.2): once the authenticate is decided, (f) has done its
// work, and a (f) still running would cut the drain short. With (f) short, the
// initiator reads the refusal and the responder's CLOSE, waits past where (f)
// would have fired, finds the session still open, writes, and sends its own
// CLOSE; the transport ends then, not before. No wire row can see this (DRAFT 6
// §4): both endings look clean on the wire.
func TestFIsDischargedAtTheDecision(t *testing.T) {
	defer func(d time.Duration) { sessionHandshakeDeadline = d }(sessionHandshakeDeadline)
	sessionHandshakeDeadline = 400 * time.Millisecond

	server := startPeer(t, WithSession(true))
	raw, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	accepted := time.Now()
	sc, err := session.Client(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.ReadEnvelope(sc); err != nil {
		t.Fatalf("the responder's first frame: %v", err)
	}
	// An authenticate with a mistyped member: refused 400 at step 1a.
	data, _ := ecf.Encode(map[string]any{"request_id": "f", "uri": "system/protocol/connect", "operation": "authenticate", "params": map[string]any{}, "audience": uint64(7)})
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteEnvelope(sc, entity.NewEnvelope(root, nil)); err != nil {
		t.Fatal(err)
	}
	resp, err := wire.ReadEnvelope(sc)
	if err != nil {
		t.Fatalf("the refusal: %v", err)
	}
	var body struct {
		Status int `cbor:"status"`
	}
	if err := cbor.Unmarshal(resp.Root.Data, &body); err != nil || body.Status != 400 {
		t.Fatalf("the authenticate's answer: status %d (decode err %v), want 400", body.Status, err)
	}
	if _, err := io.ReadAll(sc); err != nil || !sc.PeerClosed() {
		t.Fatalf("the responder's CLOSE after the refusal: err %v, closed %v", err, sc.PeerClosed())
	}

	time.Sleep(time.Until(accepted.Add(2 * sessionHandshakeDeadline)))
	_ = raw.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := raw.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("past where (f) would have fired, the transport ended (%v): (f) was still running after the decision and cut the drain", err)
	}
	if _, err := sc.Write(make([]byte, 4096)); err != nil {
		t.Fatalf("writing into the drain: %v", err)
	}
	if err := sc.CloseWrite(); err != nil {
		t.Fatalf("the initiator's CLOSE: %v", err)
	}
	sent := time.Now()
	_ = raw.SetReadDeadline(time.Now().Add(refusedDrainFor + time.Second))
	if _, err := raw.Read(make([]byte, 1)); isTimeout(err) {
		t.Fatal("the transport did not end after the initiator's CLOSE")
	}
	if took := time.Since(sent); took > refusedDrainFor/2 {
		t.Fatalf("the transport ended %s after the initiator's CLOSE: the drain ran to its deadline instead", took)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// closeSignal is a transport that reports when the responder closes it.
type closeSignal struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignal) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestARefusedSessionEndsWhenTheInitiatorNeverReads is 0.8.4 §4.2's required
// deadline (-42-A DRAFT 9, G-02h-1): after a refused authenticate the responder
// ends the session within a finite time counted no later than its decision,
// the refusal's write and the CLOSE's included. The initiator here sends a
// refused authenticate and then never reads, so over net.Pipe, which buffers
// nothing, the refusal's write blocks. Go's bound is (f)'s deadline, set at
// accept and never cleared on a refusal, over both writes, then the drain's
// refusedDrainFor: the transport ends by (f) + refusedDrainFor. Here it ends at
// (f), since a refusal whose write fails is not drained. With only a read
// deadline at accept the session is held forever: that is the teeth. No wire row drives this: a check
// set cannot fill a responder's send buffer before establishment (-02-n §1).
func TestARefusedSessionEndsWhenTheInitiatorNeverReads(t *testing.T) {
	defer func(d time.Duration) { sessionHandshakeDeadline = d }(sessionHandshakeDeadline)
	sessionHandshakeDeadline = 300 * time.Millisecond

	server := startPeer(t, WithSession(true))
	responder, initiator := net.Pipe()
	defer initiator.Close()
	sig := &closeSignal{Conn: responder, closed: make(chan struct{})}
	accepted := time.Now()
	go server.serveAccepted(sig)

	sc, err := session.Client(initiator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.ReadEnvelope(sc); err != nil {
		t.Fatalf("the responder's first frame: %v", err)
	}
	// An authenticate with a mistyped member: refused 400 at step 1a.
	data, _ := ecf.Encode(map[string]any{"request_id": "r", "uri": "system/protocol/connect", "operation": "authenticate", "params": map[string]any{}, "audience": uint64(7)})
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteEnvelope(sc, entity.NewEnvelope(root, nil)); err != nil {
		t.Fatal(err)
	}
	// From here the initiator neither reads nor closes.

	bound := sessionHandshakeDeadline + refusedDrainFor
	select {
	case <-sig.closed:
	case <-time.After(bound + 2*time.Second):
		t.Fatalf("the refused session was still open %s after accept, past go's bound of %s: a write the initiator never reads held it", time.Since(accepted), bound)
	}
	if took := time.Since(accepted); took < sessionHandshakeDeadline {
		t.Fatalf("ended after %s, before (f)'s %s: the refusal's write did not block, so this did not drive the bound", took, sessionHandshakeDeadline)
	}
	deadline := time.Now().Add(2 * time.Second)
	for server.unestablished.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the (e) count is %d after the refused session ended, want 0", server.unestablished.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
