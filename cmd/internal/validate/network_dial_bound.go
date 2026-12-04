package validate

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// G14-a (core PROPOSAL-POST-0.8.3.41-B DRAFT 7; rust -30-b V-1): a dial into
// a counterpart that accepts and then stays silent ends, and every dispatch
// waiting on that establishment ends with it. Every other row with a
// counterpart has one that answers or one that closes (dialCounter,
// deliberately); none holds the socket open and says nothing, which is the
// K-73 shape: a dial with no deadline, and every dispatch to that peer queued
// behind it.
//
// The row asks the target to maintain-peer toward such a counterpart, several
// times at once for one peer_id, so every call after the first waits on the
// same establishment. maintain-peer connects before it answers (§4.1 step 1),
// so an answer, any answer, is the dial ending. The draft names the
// dispatch-outbound seam, but that seam re-enters the caller over the
// connection it arrived on and never dials; maintain-peer is the dial a check
// set can drive.
//
// The bound is the peer's declared §4.10(i) value, which is not on the wire.
// The check set allows dialBoundWait: the RECOMMENDED 10 s plus a 20 s
// margin. A peer declaring more than 20 s FAILs here and needs a wider margin:
// a visible failure, never a silent pass. How many connections reach the
// counterpart is reported and not asserted: G14 does not require
// single-flight.

const (
	rowDialIntoSilentCounterpartEnds = "network_dial_into_silent_counterpart_ends"
	dialBoundRef                     = "ENTITY-CORE-PROTOCOL §4.10(i) as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 7 G14, EXTENSION-NETWORK §10 step 3, §4.1 step 1 — G14-a: several maintain-peer at once toward one counterpart that accepts and never writes each end within the declared establishment bound plus the check set's margin (30 s); connections to the counterpart are not counted"
	dialBoundWait                    = 30 * time.Second
	dialBoundWaiters                 = 3
)

// silentCounterpart accepts every connection and never writes, holding each
// socket open until stop.
type silentCounterpart struct {
	ln   net.Listener
	n    atomic.Int64
	mu   sync.Mutex
	held []net.Conn
}

func startSilentCounterpart() (*silentCounterpart, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &silentCounterpart{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.n.Add(1)
			s.mu.Lock()
			s.held = append(s.held, c)
			s.mu.Unlock()
		}
	}()
	return s, nil
}

func (s *silentCounterpart) stop() {
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.held {
		c.Close()
	}
	s.mu.Unlock()
}

func runDialIntoSilentCounterpart(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run(rowDialIntoSilentCounterpartEnds, func() CheckOutcome {
		sc, err := startSilentCounterpart()
		if err != nil {
			return FailCheck("start the silent counterpart: " + err.Error())
		}
		defer sc.stop()
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		pid := string(kp.PeerID())
		// Leave no maintained relationship behind, whatever happened.
		defer networkRelease(context.Background(), client, pid)

		params, err := types.MaintainRequestData{PeerID: pid, Address: sc.ln.Addr().String()}.ToEntity()
		if err != nil {
			return FailCheck("build maintain-request: " + err.Error())
		}
		wctx, cancel := context.WithTimeout(ctx, dialBoundWait)
		defer cancel()

		type answer struct {
			status uint
			code   string
			took   time.Duration
			err    error
		}
		answers := make([]answer, dialBoundWaiters)
		start := time.Now()
		var wg sync.WaitGroup
		for i := range answers {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				resp, _, _, err := client.SendExecuteRaw(wctx, networkURI(client), "maintain-peer", params,
					&types.ResourceTarget{Targets: []string{"system/network"}})
				a := answer{took: time.Since(start).Round(time.Millisecond), err: err}
				if err == nil {
					a.status = resp.Status
					a.code, _ = decodeResultErrorCode(resp)
				}
				answers[i] = a
			}(i)
		}
		wg.Wait()

		var got []string
		for i, a := range answers {
			if a.err != nil {
				if wctx.Err() != nil {
					return FailCheck(fmt.Sprintf("maintain-peer %d of %d toward a counterpart that accepted %d connection(s) and never wrote was not answered within %v: the target's dial is not bounded within the check set's allowance (%s)", i+1, dialBoundWaiters, sc.n.Load(), dialBoundWait, dialBoundRef))
				}
				return FailCheck(fmt.Sprintf("maintain-peer %d of %d: %v", i+1, dialBoundWaiters, a.err))
			}
			if a.status == 403 {
				return SkipCheck("target refused maintain-peer with 403 — the network handler is admin-only (§3.2). Run -identity framework-admin.")
			}
			got = append(got, fmt.Sprintf("%d/%q after %v", a.status, a.code, a.took))
		}
		return PassCheck(fmt.Sprintf("%d maintain-peer at once toward a silent counterpart each answered: %v; %d connection(s) reached it (not asserted)", dialBoundWaiters, got, sc.n.Load()))
	})
}
