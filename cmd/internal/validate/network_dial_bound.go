package validate

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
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
// same establishment. It sends reconnect: false (-41-B DRAFT 10, arch -01-d
// §2), so a failed connect is 502 whatever the target holds and the row
// measures G14 alone; with reconnect at its default the same drive is N-a. maintain-peer connects before it answers (§4.1 step 1),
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
	dialBoundRef                     = "ENTITY-CORE-PROTOCOL §4.10(i) as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 10 G14, EXTENSION-NETWORK §10 step 3, §4.1 step 1 — G14-a: several maintain-peer at once, reconnect false, toward one counterpart that accepts and never writes each answer 502 connection_failed within the declared establishment bound plus the check set's margin (30 s); connections to the counterpart are not counted"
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
	go s.accept()
	return s, nil
}

func (s *silentCounterpart) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.n.Add(1)
		s.mu.Lock()
		s.held = append(s.held, c)
		s.mu.Unlock()
	}
}

func (s *silentCounterpart) stop() {
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.held {
		c.Close()
	}
	s.mu.Unlock()
}

// wireAnswer is one maintain-peer answer, as the check set saw it.
type wireAnswer struct {
	status uint
	code   string
	result types.MaintainResultData
	took   time.Duration
	err    error
}

func (a wireAnswer) String() string {
	if a.status == 200 {
		return fmt.Sprintf("200 session %q after %v", a.result.SessionID, a.took)
	}
	return fmt.Sprintf("%d/%q after %v", a.status, a.code, a.took)
}

// maintainAtOnceWire sends n maintain-peer EXECUTEs carrying params at once
// and returns every answer.
func maintainAtOnceWire(ctx context.Context, client *PeerClient, params entity.Entity, n int) []wireAnswer {
	answers := make([]wireAnswer, n)
	start := time.Now()
	var wg sync.WaitGroup
	for i := range answers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, _, _, err := client.SendExecuteRaw(ctx, networkURI(client), "maintain-peer", params,
				&types.ResourceTarget{Targets: []string{"system/network"}})
			a := wireAnswer{took: time.Since(start).Round(time.Millisecond), err: err}
			if err == nil {
				a.status = resp.Status
				if resp.Status == 200 {
					if _, derr := decodeResultData(resp, &a.result); derr != nil {
						a.err = fmt.Errorf("decode maintain-result: %w", derr)
					}
				} else {
					a.code, _ = decodeResultErrorCode(resp)
				}
			}
			answers[i] = a
		}(i)
	}
	wg.Wait()
	return answers
}

// maintainRequest builds a maintain-peer request entity.
func maintainRequest(req types.MaintainRequestData) (entity.Entity, CheckOutcome, bool) {
	params, err := req.ToEntity()
	if err != nil {
		return entity.Entity{}, FailCheck("build maintain-request: " + err.Error()), false
	}
	return params, CheckOutcome{}, true
}

// screenAnswers settles what the answers themselves decide before a row reads
// them: a transport error or the wait running out FAILs, a 403 SKIPs (§3.2),
// and 404/501 is not applicable only where the target is shown to host no
// network handler (keystone A-01b-1). ok is false when the outcome is final.
func screenAnswers(ctx, wctx context.Context, client *PeerClient, answers []wireAnswer, what string) (CheckOutcome, bool) {
	var got []string
	unrouted := 0
	for i, a := range answers {
		if a.err != nil {
			if wctx.Err() != nil {
				return FailCheck(fmt.Sprintf("maintain-peer %d of %d %s was not answered within %v: the target's dial is not bounded within the check set's allowance (%s)", i+1, len(answers), what, dialBoundWait, dialBoundRef)), false
			}
			return FailCheck(fmt.Sprintf("maintain-peer %d of %d: %v", i+1, len(answers), a.err)), false
		}
		if a.status == 403 {
			return SkipCheck("target refused maintain-peer with 403 — the network handler is admin-only (§3.2). Run -identity framework-admin."), false
		}
		if a.status == 404 || a.status == 501 {
			unrouted++
		}
		got = append(got, a.String())
	}
	if unrouted == 0 {
		return CheckOutcome{}, true
	}
	hosted, err := treeGetExistsClient(ctx, client, "system/handler/system/network")
	if err != nil {
		return FailCheck(fmt.Sprintf("maintain-peer answered %v, and whether the target hosts system/network could not be read (%v): the row cannot tell an unhosted handler from a dispatch that never dialed", got, err)), false
	}
	if hosted {
		return FailCheck(fmt.Sprintf("the target hosts system/handler/system/network, and maintain-peer answered %v: a 404/501 is not a dial that ended (%s)", got, dialBoundRef)), false
	}
	if unrouted != len(answers) {
		return FailCheck(fmt.Sprintf("maintain-peer answered %v: some routed and some did not, at a target with no system/network manifest", got)), false
	}
	return PassCheck(fmt.Sprintf("not applicable: the target registers no handler at system/network, the only dispatch that dials reachable from a check set (maintain-peer answered %v)", got)), false
}

// all502 reports whether every answer is 502 connection_failed, and the list.
func all502(answers []wireAnswer) (bool, []string) {
	ok := true
	var got []string
	for _, a := range answers {
		if a.status != 502 || a.code != "connection_failed" {
			ok = false
		}
		got = append(got, a.String())
	}
	return ok, got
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

		off := false
		params, o, ok := maintainRequest(types.MaintainRequestData{PeerID: pid, Address: sc.ln.Addr().String(), Reconnect: &off})
		if !ok {
			return o
		}
		wctx, cancel := context.WithTimeout(ctx, dialBoundWait)
		defer cancel()
		answers := maintainAtOnceWire(wctx, client, params, dialBoundWaiters)
		if o, ok := screenAnswers(ctx, wctx, client, answers, "toward a counterpart that accepts and never writes"); !ok {
			return o
		}
		if ok, got := all502(answers); !ok {
			// arch -01-d §2: a waiter answers as its own dial would have, and
			// with reconnect false a failed connect is 502 whatever the target
			// holds.
			return FailCheck(fmt.Sprintf("maintain-peer with reconnect false toward a counterpart that never writes answered %v; every call ends with the dial, 502 connection_failed (%s)", got, dialBoundRef))
		} else {
			return PassCheck(fmt.Sprintf("%d maintain-peer at once, reconnect false, toward a silent counterpart each answered %v; %d connection(s) reached it (not asserted)", dialBoundWaiters, got, sc.n.Load()))
		}
	})
}

// --- N-a, N-b, N-c: PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-
// A-TIME-AND-A-RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED (DRAFT 1) §4.

const (
	rowConcurrentMaintainFailedFirst = "network_concurrent_maintain_failed_first_leaves_nothing"
	rowConcurrentMaintainOneSession  = "network_concurrent_maintain_success_one_session"
	rowMaintainOnRelationshipAway    = "network_maintain_on_relationship_unreachable_answers_200"

	concurrentMaintainRef = "EXTENSION-NETWORK §4.1 as PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-A-TIME-AND-A-RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED DRAFT 1 amends it (M1 a relationship begins when it is established; M2 a failed connect is 200 only on a relationship with reconnect on, else 502 with nothing left bound; M3 concurrent calls for one peer answer as one-at-a-time calls)"
)

// residentsUnder lists every path the target binds under the §11 managed
// namespace and the §4.1 inbox residents for one peer, in both the base58 and
// the hex identity forms. A 404 listing is an absent prefix; any other read
// failure is returned, so an unreadable tree never reads as an empty one.
func residentsUnder(ctx context.Context, client *PeerClient, peerID string) ([]string, error) {
	h, err := types.ComputePeerIdentityHashFromPeerID(crypto.PeerID(peerID))
	if err != nil {
		return nil, fmt.Errorf("derive identity hash: %w", err)
	}
	hexID := types.PeerIdentityHashHex(h)
	var found []string
	for _, prefix := range []string{
		"system/network/peers/" + peerID + "/", "system/network/peers/" + hexID + "/",
		"system/inbox/network/" + peerID + "/", "system/inbox/network/" + hexID + "/",
	} {
		entries, _, err := client.TreeListing(ctx, prefix)
		if err != nil {
			if strings.Contains(err.Error(), "listing status 404") {
				continue
			}
			return nil, fmt.Errorf("list %s: %w", prefix, err)
		}
		for name := range entries {
			found = append(found, prefix+name)
		}
	}
	sort.Strings(found)
	return found, nil
}

func runConcurrentMaintainRows(ctx context.Context, r *CheckRunner, client *PeerClient, keepaliveEnvelopeMs int) {
	// N-a: three at once, reconnect at its default, toward a counterpart that
	// accepts and never writes; all 502 within the bound, nothing left; a
	// fourth call after them is 502 too (the control: no relationship was
	// left behind for it to find).
	r.Run(rowConcurrentMaintainFailedFirst, func() CheckOutcome {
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
		defer networkRelease(context.Background(), client, pid)

		params, o, ok := maintainRequest(types.MaintainRequestData{PeerID: pid, Address: sc.ln.Addr().String()})
		if !ok {
			return o
		}
		wctx, cancel := context.WithTimeout(ctx, dialBoundWait)
		defer cancel()
		answers := maintainAtOnceWire(wctx, client, params, dialBoundWaiters)
		if o, ok := screenAnswers(ctx, wctx, client, answers, "toward a counterpart that accepts and never writes"); !ok {
			return o
		}
		if ok, got := all502(answers); !ok {
			return FailCheck(fmt.Sprintf("%d maintain-peer at once toward a counterpart that never writes, no relationship before them, answered %v; each waiter answers as its own dial would have, 502 connection_failed (M2, M3; %s)", dialBoundWaiters, got, concurrentMaintainRef))
		}
		left, err := residentsUnder(ctx, client, pid)
		if err != nil {
			return FailCheck("read what the calls left bound: " + err.Error())
		}
		if len(left) > 0 {
			return FailCheck(fmt.Sprintf("every call answered 502, and %v is bound: a failed connect leaves nothing bound (M2; %s)", left, concurrentMaintainRef))
		}
		cctx, ccancel := context.WithTimeout(ctx, dialBoundWait)
		defer ccancel()
		control := maintainAtOnceWire(cctx, client, params, 1)
		if o, ok := screenAnswers(ctx, cctx, client, control, "(the control)"); !ok {
			return o
		}
		if ok, got := all502(control); !ok {
			return FailCheck(fmt.Sprintf("the three calls answered 502 and left nothing listed, but a fourth call to the same counterpart answered %v: the target kept a relationship the three never established (M1; %s)", got, concurrentMaintainRef))
		}
		return PassCheck(fmt.Sprintf("%d maintain-peer at once toward a silent counterpart each answered 502 connection_failed, nothing bound after them, and a fourth call answered 502; %d connection(s) reached the counterpart (not asserted)", dialBoundWaiters, sc.n.Load()))
	})

	// N-b: three at once toward a counterpart that completes the handshake;
	// all 200, one session, one chain, one set of lifecycle subscriptions.
	r.Run(rowConcurrentMaintainOneSession, func() CheckOutcome {
		cp, err := startNetworkCounterpart()
		if err != nil {
			return FailCheck("start counterpart: " + err.Error())
		}
		defer cp.kill()
		defer networkRelease(context.Background(), client, cp.peerID)

		params, o, ok := maintainRequest(types.MaintainRequestData{PeerID: cp.peerID, Address: cp.addr})
		if !ok {
			return o
		}
		wctx, cancel := context.WithTimeout(ctx, dialBoundWait)
		defer cancel()
		answers := maintainAtOnceWire(wctx, client, params, dialBoundWaiters)
		if o, ok := screenAnswers(ctx, wctx, client, answers, "toward a counterpart that completes the handshake"); !ok {
			return o
		}
		var got []string
		for _, a := range answers {
			got = append(got, a.String())
		}
		first := answers[0].result
		for _, a := range answers {
			if a.status != 200 {
				return FailCheck(fmt.Sprintf("%d maintain-peer at once toward a reachable counterpart answered %v; each connects, so each is 200 (%s)", dialBoundWaiters, got, concurrentMaintainRef))
			}
			if a.result.SessionID != first.SessionID || a.result.ChainID != first.ChainID {
				return FailCheck(fmt.Sprintf("%d maintain-peer at once answered %v with more than one session_id or chain_id: calls that succeed together install one graph and answer one session (M3; %s)", dialBoundWaiters, got, concurrentMaintainRef))
			}
			if !sameStrings(a.result.Subscriptions, first.Subscriptions) {
				return FailCheck(fmt.Sprintf("the calls answered one session but different lifecycle subscriptions (%v and %v): each call created its own set (M3; %s)", first.Subscriptions, a.result.Subscriptions, concurrentMaintainRef))
			}
		}
		// The answers can agree while each call created its own set: the last
		// to record wins, and the others stay live and untracked (arch -01-d
		// §1; go's handler did exactly this, 6 subscribe dispatches for 3
		// calls). So count what the target holds, where it can be read.
		held, err := subscriptionsDeliveringTo(ctx, client, cp.peerID)
		if err != nil {
			return WarnCheck(fmt.Sprintf("%d maintain-peer at once answered one session %q and subscriptions %v, but the target's subscriptions could not be read (%v), so whether the calls created more than one set is not measured (M3; %s)", dialBoundWaiters, first.SessionID, first.Subscriptions, err, concurrentMaintainRef))
		}
		if !sameStrings(held, first.Subscriptions) {
			return FailCheck(fmt.Sprintf("%d maintain-peer at once answered subscriptions %v, and the target holds %v delivering to this peer's graph: calls that succeed together install one set of lifecycle subscriptions (M3; %s)", dialBoundWaiters, first.Subscriptions, held, concurrentMaintainRef))
		}
		return PassCheck(fmt.Sprintf("%d maintain-peer at once answered one session %q, one chain, and subscriptions %v, which are exactly the ones the target holds for this peer", dialBoundWaiters, first.SessionID, first.Subscriptions))
	})

	// N-c: a relationship established by one call; the counterpart then
	// accepts and never writes; one more call, reconnect at its default, is
	// 200 within the bound with the relationship's session and nothing new.
	r.Run(rowMaintainOnRelationshipAway, func() CheckOutcome {
		cp, err := startNetworkCounterpart()
		if err != nil {
			return FailCheck("start counterpart: " + err.Error())
		}
		defer cp.kill()
		defer networkRelease(context.Background(), client, cp.peerID)

		params, o, ok := maintainRequest(types.MaintainRequestData{PeerID: cp.peerID, Address: cp.addr})
		if !ok {
			return o
		}
		ectx, ecancel := context.WithTimeout(ctx, dialBoundWait)
		defer ecancel()
		est := maintainAtOnceWire(ectx, client, params, 1)
		if o, ok := screenAnswers(ctx, ectx, client, est, "(establishing)"); !ok {
			return o
		}
		if est[0].status != 200 {
			return FailCheck(fmt.Sprintf("the establishing maintain-peer toward a reachable counterpart answered %v, want 200", est[0]))
		}
		rel := est[0].result

		// Take the counterpart away, wait for the target to see it, then hold
		// its address with a counterpart that accepts and never writes.
		cp.kill()
		demoteDeadline := time.Duration(keepaliveEnvelopeMs)*time.Millisecond + 30*time.Second
		if _, last, found := pollPeerStatus(ctx, client, cp.hexID, demoteDeadline, func(d types.PeerStatusData) bool {
			return d.Status != types.PeerStatusConnected
		}); !found {
			return FailCheck(fmt.Sprintf("the target's §3.13 status never left connected within %v of the counterpart going away (%s): the row cannot drive a failed connect on the relationship", demoteDeadline, last))
		}
		sc, err := startSilentCounterpartAt(cp.addr)
		if err != nil {
			return FailCheck("hold the counterpart's address silently: " + err.Error())
		}
		defer sc.stop()

		wctx, cancel := context.WithTimeout(ctx, dialBoundWait)
		defer cancel()
		again := maintainAtOnceWire(wctx, client, params, 1)
		if o, ok := screenAnswers(ctx, wctx, client, again, "on the relationship, toward a counterpart that now never writes"); !ok {
			return o
		}
		a := again[0]
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("maintain-peer on an established relationship whose counterpart now never writes answered %v: with reconnect on, a failed connect on a relationship is 200 and the retry stays armed (M2; %s)", a, concurrentMaintainRef))
		}
		if a.result.SessionID != rel.SessionID {
			return FailCheck(fmt.Sprintf("maintain-peer on the relationship answered session %q, the relationship's is %q: a call on an existing relationship answers its ids (M1; %s)", a.result.SessionID, rel.SessionID, concurrentMaintainRef))
		}
		if !sameStrings(a.result.Subscriptions, rel.Subscriptions) {
			return FailCheck(fmt.Sprintf("maintain-peer on the relationship answered subscriptions %v, the relationship's are %v: it installed new ones (M1; %s)", a.result.Subscriptions, rel.Subscriptions, concurrentMaintainRef))
		}
		return PassCheck(fmt.Sprintf("on an established relationship whose counterpart now never writes, maintain-peer answered %v with the relationship's session and subscriptions", a))
	})
}

// subscriptionsDeliveringTo lists the ids of the target's subscriptions (bound
// at system/subscription/{id}) whose delivery URI names peerID, in either
// identity form. A target with none readable there is an error, not an empty
// answer: the caller has just been told at least one exists.
func subscriptionsDeliveringTo(ctx context.Context, client *PeerClient, peerID string) ([]string, error) {
	h, err := types.ComputePeerIdentityHashFromPeerID(crypto.PeerID(peerID))
	if err != nil {
		return nil, fmt.Errorf("derive identity hash: %w", err)
	}
	hexID := types.PeerIdentityHashHex(h)
	entries, _, err := client.TreeListing(ctx, "system/subscription/")
	if err != nil {
		return nil, fmt.Errorf("list system/subscription/: %w", err)
	}
	read, ids := 0, []string{}
	for name := range entries {
		ent, _, err := client.TreeGet(ctx, "system/subscription/"+name)
		if err != nil || ent.Type != types.TypeSubscription {
			continue
		}
		d, err := types.SubscriptionDataFromEntity(ent)
		if err != nil {
			continue
		}
		read++
		if strings.Contains(d.DeliverURI, peerID) || strings.Contains(d.DeliverURI, hexID) {
			id := d.SubscriptionID
			if id == "" {
				id = name
			}
			ids = append(ids, id)
		}
	}
	if read == 0 {
		return nil, fmt.Errorf("no %s entity readable under system/subscription/ (%d entries listed)", types.TypeSubscription, len(entries))
	}
	sort.Strings(ids)
	return ids, nil
}

// startSilentCounterpartAt is startSilentCounterpart on a given address.
func startSilentCounterpartAt(addr string) (*silentCounterpart, error) {
	var ln net.Listener
	var err error
	// The killed counterpart's listener may take a moment to release.
	for i := 0; i < 20; i++ {
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	s := &silentCounterpart{ln: ln}
	go s.accept()
	return s, nil
}

// sameStrings reports whether a and b hold the same strings, in any order.
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
