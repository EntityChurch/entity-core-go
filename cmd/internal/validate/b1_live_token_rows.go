package validate

// Core -39-B B1 (§4.2): recording a fresh handshake token revokes every
// unexpired, unrevoked handshake token recorded for that remote identity,
// whether or not its response was delivered. So a granter holds at most one
// live handshake token per remote identity, however its sessions interleave.
//
// Both rows hold every session they open and present each delivered token on
// one of them, for a path every token covers: no fresh authenticate runs
// between the race and the count, so nothing after the race can revoke a
// token the race left live.

import (
	"context"
	"fmt"
	"sync"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

const (
	rowB1Concurrent = "handshake_tokens_from_concurrent_authenticates_leave_one_live"
	rowB1Sequential = "handshake_tokens_from_sequential_authenticates_leave_one_live"

	// b1Sessions is how many sessions race. Enough that a mint keyed on
	// delivery loses the race at least once; few enough to stay inside a
	// handshake-rate bound (§4.10 (h)) at any peer.
	b1Sessions = 6
	// b1Rounds is how many fresh identities race.
	b1Rounds = 4
)

func runB1LiveTokenRows(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare(rowB1Concurrent, "ENTITY-CORE-PROTOCOL §4.2 as amended by core PROPOSAL-POST-0.8.3.39-B DRAFT 2 B1, §5 row B1-a — one identity opens several sessions and runs authenticate on all of them at once (four rounds, a fresh identity each); after every response, at most one of the delivered tokens is honored on a path each covers, and every other is 403 capability_revoked")
	r.Declare(rowB1Sequential, "ENTITY-CORE-PROTOCOL §4.2 as amended by core PROPOSAL-POST-0.8.3.39-B DRAFT 2 B1, §5 row B1-b (control) — the same identity authenticates on two sessions one after the other, both held open; at most one delivered token is honored, and an earlier one the later mint replaced is 403 capability_revoked")
	r.Run(rowB1Concurrent, func() CheckOutcome {
		// A race is not lost every time: one round missed it at a kernel
		// that leaves several tokens live, so each round takes a fresh
		// identity and any round failing fails the row.
		var out CheckOutcome
		for round := 1; round <= b1Rounds; round++ {
			if out = probeB1(ctx, client, true); out.Severity() != Pass {
				return out
			}
		}
		return out
	})
	r.Run(rowB1Sequential, func() CheckOutcome { return probeB1(ctx, client, false) })
	return r.Results()
}

func probeB1(ctx context.Context, client *PeerClient, concurrent bool) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	// No ttl_ms: a token with no expires_at never ends by itself, so only a
	// revocation can make one of them stop being live.
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the entry: " + err.Error())
	}
	n := b1Sessions
	if !concurrent {
		n = 2
	}
	sessions := make([]*PeerClient, n)
	errs := make([]error, n)
	if concurrent {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range sessions {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				sessions[i], errs[i] = connectAsKeypair(ctx, client.addr, kp)
			}(i)
		}
		close(start)
		wg.Wait()
	} else {
		for i := range sessions {
			sessions[i], errs[i] = connectAsKeypair(ctx, client.addr, kp)
		}
	}
	var held []*PeerClient
	var tokens []heldToken
	seen := map[hash.Hash]bool{}
	for i, z := range sessions {
		if errs[i] != nil {
			continue
		}
		defer z.Close()
		held = append(held, z)
		if t := holdToken(z); !seen[t.cap.ContentHash] {
			seen[t.cap.ContentHash] = true
			tokens = append(tokens, t)
		}
	}
	if len(held) < 2 {
		if !concurrent {
			return FailCheck(fmt.Sprintf("two sequential authenticates for one identity: %d succeeded (%v)", len(held), firstErr(errs)))
		}
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE: of %d concurrent authenticates for one identity, %d succeeded, so no race was driven (%v)", n, len(held), firstErr(errs)))
	}
	return b1Count(ctx, held[0], tokens, len(held), concurrent)
}

// b1Count presents every distinct delivered token on z, in delivery order
// for the sequential row, and judges §4.2's one live token.
func b1Count(ctx context.Context, z *PeerClient, tokens []heldToken, sessions int, concurrent bool) CheckOutcome {
	var honored []int
	for i, t := range tokens {
		st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, t.cap, entity.Entity{}, t.included)
		if out != nil {
			return *out
		}
		switch {
		case st >= 200 && st < 300:
			honored = append(honored, i)
		case st == 403 && code == "capability_revoked":
		default:
			return FailCheck(fmt.Sprintf("delivered token %d of %d, unexpired and covering %s, answered %d/%q; want it honored or 403 capability_revoked", i+1, len(tokens), pProbePath, st, code))
		}
	}
	how := "concurrent"
	if !concurrent {
		how = "sequential"
	}
	if len(honored) > 1 {
		return FailCheck(fmt.Sprintf("%d %s authenticates for one identity delivered %d distinct tokens and %d of them are honored; -39-B B1: recording a fresh token revokes every one recorded for the identity, delivered or not, so at most one is live", sessions, how, len(tokens), len(honored)))
	}
	if len(honored) == 0 {
		return FailCheck(fmt.Sprintf("%d %s authenticates for one identity delivered %d distinct tokens and none is honored, so the identity holds no live token after its last authenticate succeeded", sessions, how, len(tokens)))
	}
	if !concurrent && len(tokens) == 2 && honored[0] != 1 {
		return FailCheck("the later of two sequential authenticates delivered a fresh token, and the earlier one is the one honored")
	}
	if len(tokens) == 1 {
		return PassCheck(fmt.Sprintf("%d %s authenticates for one identity were all delivered one token (§4.2's reuse), and it is honored", sessions, how))
	}
	return PassCheck(fmt.Sprintf("%d %s authenticates for one identity delivered %d distinct tokens; exactly one is honored and the rest are 403 capability_revoked", sessions, how, len(tokens)))
}

func firstErr(errs []error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
