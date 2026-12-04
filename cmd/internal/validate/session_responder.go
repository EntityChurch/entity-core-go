package validate

import (
	"context"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
)

// sessionResponder is the check set's responder for K-17: an in-process
// session peer at a loopback address that counts the `authenticate`
// operations it receives. A discovery dial the initiator refuses MUST end
// before one arrives.
type sessionResponder struct {
	p      *peer.Peer
	cancel context.CancelFunc
	auths  atomic.Int64
}

func startSessionResponder(ctx context.Context) (*sessionResponder, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	r := &sessionResponder{}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithSession(true),
		peer.WithWireHook("k17-authenticate-counter", func(ev peer.WireEvent) {
			if ev.Direction != peer.WireInbound {
				return
			}
			var env entity.Envelope
			if ecf.Decode(ev.FrameBytes, &env) != nil {
				return
			}
			if ex, err := types.ExecuteDataFromEntity(env.Root); err == nil && ex.Operation == "authenticate" {
				r.auths.Add(1)
			}
		}),
	)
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
		return nil, context.DeadlineExceeded
	}
	r.p, r.cancel = p, cancel
	return r, nil
}

func (r *sessionResponder) Addr() string   { return r.p.Addr().String() }
func (r *sessionResponder) PeerID() string { return string(r.p.PeerID()) }

// Authenticated is the number of authenticate operations received so far.
func (r *sessionResponder) Authenticated() int64 { return r.auths.Load() }

// WaitAuthenticated waits up to d for at least n authenticates.
func (r *sessionResponder) WaitAuthenticated(n int64, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if r.auths.Load() >= n {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return r.auths.Load() >= n
}

func (r *sessionResponder) Close() {
	r.cancel()
	_ = r.p.Close()
}
