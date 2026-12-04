// WebSocket transport adapter — wraps a *coderws.Conn as a net.Conn so
// the existing core/peer Connection + wire codec machinery (designed
// around io.Reader/io.Writer over net.Conn) drives WebSocket peers
// unchanged.
//
// V7 §6.5.2c L864 mandates "one V7 §1.6 length-prefixed ECF envelope
// per binary WS message" — opposite of http-live, which forbids the
// prefix because HTTP frames the body natively. This adapter relies
// on core/wire.WriteFrame writing one Write call per frame (length +
// payload concatenated) so each frame maps 1:1 to a binary WS message.
// On the read side, each Read drains from the current buffered message
// until exhausted, then pulls the next message — io.ReadFull naturally
// reads (4-byte length) then (N-byte payload) within the same message
// without any framing-aware glue here.

package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	coderws "github.com/coder/websocket"
)

// wsConn wraps a *coderws.Conn as a net.Conn. Read/Write are NOT safe
// for concurrent use within the same direction (matches net.Conn
// semantics — wire codec serializes via writeMu / read loop).
type wsConn struct {
	conn   *coderws.Conn
	ctx    context.Context
	cancel context.CancelFunc

	// readBuf is the unread tail of the most recent binary message.
	// Subsequent Read calls drain it before pulling the next message.
	readBuf []byte

	// localAddr / remoteAddr expose endpoint addressing via net.Addr.
	// Best-effort — coder/websocket abstracts the underlying TCP conn,
	// so we synthesize string-form addrs from the dial URL or http.Request.
	localAddr  net.Addr
	remoteAddr net.Addr

	closeOnce sync.Once
	closeErr  error

	// readBy / writeBy are the net.Conn deadlines (SetDeadline and kin).
	readBy, writeBy wsDeadline
}

// errWSDeadline is the cause an op's context ends with when its deadline
// passes; the op reports it as os.ErrDeadlineExceeded, as a net.Conn does.
var errWSDeadline = errors.New("ws: deadline exceeded")

// wsDeadline is one direction's net.Conn deadline over coder/websocket, which
// takes a context, not a deadline. Each op in flight runs under a context the
// deadline cancels, and moving the deadline re-arms every op in flight, as a
// net.Conn's does: a deadline set in the past wakes a blocked op now.
type wsDeadline struct {
	mu       sync.Mutex
	by       time.Time
	inFlight map[*wsOp]struct{}
}

type wsOp struct {
	cancel context.CancelCauseFunc
	timer  *time.Timer
}

// arm (re)starts op's timer against d.by. Caller holds d.mu.
func (d *wsDeadline) arm(op *wsOp) {
	if op.timer != nil {
		op.timer.Stop()
		op.timer = nil
	}
	if d.by.IsZero() {
		return
	}
	wait := time.Until(d.by)
	if wait <= 0 {
		op.cancel(errWSDeadline)
		return
	}
	cancel := op.cancel
	op.timer = time.AfterFunc(wait, func() { cancel(errWSDeadline) })
}

func (d *wsDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.by = t
	for op := range d.inFlight {
		d.arm(op)
	}
}

// begin returns the context one op runs under and the func that ends it.
func (d *wsDeadline) begin(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	op := &wsOp{cancel: cancel}
	d.mu.Lock()
	if d.inFlight == nil {
		d.inFlight = make(map[*wsOp]struct{})
	}
	d.inFlight[op] = struct{}{}
	d.arm(op)
	d.mu.Unlock()
	return ctx, func() {
		d.mu.Lock()
		if op.timer != nil {
			op.timer.Stop()
		}
		delete(d.inFlight, op)
		d.mu.Unlock()
		cancel(nil)
	}
}

// timedOut reports whether the op's own deadline ended ctx.
func timedOut(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errWSDeadline)
}

// wsAddr is a minimal net.Addr for WS endpoints. Used so peer logs
// and Conn.RemoteAddr() callers see a sensible "ws://host/path" string.
type wsAddr struct{ url string }

func (a wsAddr) Network() string { return "websocket" }
func (a wsAddr) String() string  { return a.url }

// newWSConn wraps a coder/websocket Conn (returned by Accept or Dial)
// as a net.Conn. The parent ctx scopes Read/Write deadlines; cancelling
// it closes the underlying WS connection.
func newWSConn(parent context.Context, c *coderws.Conn, local, remote net.Addr) *wsConn {
	ctx, cancel := context.WithCancel(parent)
	return &wsConn{
		conn:       c,
		ctx:        ctx,
		cancel:     cancel,
		localAddr:  local,
		remoteAddr: remote,
	}
}

// Read drains bytes from the current binary message buffer, fetching
// the next message when the buffer is empty. Returns io.EOF on normal
// peer close; any other failure surfaces as an error.
func (w *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(w.readBuf) == 0 {
		ctx, end := w.readBy.begin(w.ctx)
		typ, data, err := w.conn.Read(ctx)
		expired := err != nil && timedOut(ctx)
		end()
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		if err != nil {
			// Normalize close to io.EOF so connection.serve's read loop
			// treats it the same as a TCP-side close.
			var ce coderws.CloseError
			if errors.As(err, &ce) {
				return 0, io.EOF
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return 0, io.EOF
			}
			return 0, err
		}
		if typ != coderws.MessageBinary {
			return 0, fmt.Errorf("ws: unexpected non-binary message type %v (V7 §6.5.2c — binary only)", typ)
		}
		w.readBuf = data
	}
	n := copy(p, w.readBuf)
	w.readBuf = w.readBuf[n:]
	return n, nil
}

// Write sends p as a single binary WS message. The wire codec invariant
// (one length-prefixed envelope per WriteFrame call) lines up with one
// Write call per binary message — see file-level doc.
func (w *wsConn) Write(p []byte) (int, error) {
	ctx, end := w.writeBy.begin(w.ctx)
	err := w.conn.Write(ctx, coderws.MessageBinary, p)
	expired := err != nil && timedOut(ctx)
	end()
	if expired {
		return 0, os.ErrDeadlineExceeded
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsConn) Close() error {
	w.closeOnce.Do(func() {
		w.closeErr = w.conn.Close(coderws.StatusNormalClosure, "")
		w.cancel()
	})
	return w.closeErr
}

func (w *wsConn) LocalAddr() net.Addr  { return w.localAddr }
func (w *wsConn) RemoteAddr() net.Addr { return w.remoteAddr }

// The deadline methods were no-ops, so the establishment bound (§4.10(f) at
// a responder, the dial bound at an initiator) did nothing over WebSocket: a
// counterpart that accepted the upgrade and went silent held the dial forever
// (rust -30-b, K-73's shape). One difference from TCP remains:
// coder/websocket closes the connection when a read's context ends, so an
// expired deadline ends the WebSocket. Deadlines here bound establishment
// only, and a failed establishment ends the connection anyway.
func (w *wsConn) SetDeadline(t time.Time) error {
	w.readBy.set(t)
	w.writeBy.set(t)
	return nil
}
func (w *wsConn) SetReadDeadline(t time.Time) error  { w.readBy.set(t); return nil }
func (w *wsConn) SetWriteDeadline(t time.Time) error { w.writeBy.set(t); return nil }
