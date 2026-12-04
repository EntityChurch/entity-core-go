package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The destination's half of relayed delivery (EXTENSION-RELAY v1.6 §10.1,
// "Relayed delivery"): a relay delivers a carried request to the destination
// by system/inbox:receive, under a receive grant the DESTINATION gave it, and
// "a relay holding no `receive` grant from the destination is refused
// `403 capability_denied`". Every other relay row runs under open access, so
// every relay holds that grant and the refusal is driven nowhere (arch
// ROUTING-2026-11-20-i §2a, G-20i-4).
//
// Posture: the target is started with --admin-identity and no open access
// (PASS 7b), and the validator runs as that admin identity, so it holds
// receive and a stranger holds only the default connection grants, which
// name no inbox. Under open access the refusal row cannot be judged, so
// pass 7 excludes this category and 7b scores it.
//
// The relay is whoever presents the receive. The request is the admin's own
// carried tree:put in both rows; only the relay differs:
//   - granted: the admin, holding receive, deposits it → the put executes.
//     This is the control.
//   - refused: a fresh stranger deposits the same shape → 403
//     capability_denied, and the put does not execute.
//
// A destination that does not execute the control (no carried admission)
// FAILS the control, and the refused row FAILS with it: a 403 from a peer
// that refuses every deposit proves nothing about the grant. A skip would
// count as a failure anyway; this says why.
const (
	catRelayDestGrant          = "relay_destination_grant"
	rowRelayDestGrantedDeliver = "relay_destination_a_relay_it_granted_receive_delivers"
	rowRelayDestUngrantedIs403 = "relay_destination_a_relay_holding_no_receive_grant_is_403"
)

func runRelayDestinationGrant(ctx context.Context, clients []*PeerClient) []CheckResult {
	r := NewCheckRunner(catRelayDestGrant)
	r.Declare(rowRelayDestGrantedDeliver, "EXTENSION-RELAY v1.6 §10.1 Relayed delivery with EXTENSION-INBOX §3.2a — a relay the destination granted receive deposits a valid carried tree:put → it executes once. The control for the refused row")
	r.Declare(rowRelayDestUngrantedIs403, "EXTENSION-RELAY v1.6 §10.1 Relayed delivery — a relay holding no receive grant from the destination deposits a valid carried tree:put → 403 capability_denied, and the put does not execute")

	if len(clients) == 0 {
		r.Run(rowRelayDestGrantedDeliver, func() CheckOutcome { return FailCheck("no destination peer (-peers)") })
		r.Run(rowRelayDestUngrantedIs403, func() CheckOutcome { return FailCheck("no destination peer (-peers)") })
		return r.Results()
	}
	addr := clients[0].Addr()
	ahead := func() *uint64 { e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs; return &e }

	author, authorErr := newCarriedPartyAs(addr, clients[0].Keypair())
	if authorErr == nil {
		defer author.rs.close()
	}
	controlDelivered := false
	controlEvidence := "not run"

	r.Run(rowRelayDestGrantedDeliver, func() CheckOutcome {
		if authorErr != nil {
			controlEvidence = "admin session: " + authorErr.Error()
			return FailCheck(controlEvidence)
		}
		path := carriedPath(author, "relay-dest-granted")
		st, code, err := author.deposit(author.putRequest(path, carriedInbox("relay-dest-granted"), ahead(), nil))
		if err != nil {
			controlEvidence = "deposit: " + err.Error()
			return FailCheck(controlEvidence)
		}
		bound, berr := author.boundWithin(path, 2*time.Second)
		controlEvidence = fmt.Sprintf("receive answered %d/%q; the carried put's path bound=%v", st, code, bound)
		if berr != nil {
			return FailCheck(controlEvidence + " (" + berr.Error() + ")")
		}
		if !bound {
			return FailCheck(controlEvidence + ": the destination did not execute a carried request delivered by a relay it granted receive (EXTENSION-INBOX §3.2a carried admission)")
		}
		controlDelivered = true
		return PassCheck(controlEvidence)
	})

	r.Run(rowRelayDestUngrantedIs403, func() CheckOutcome {
		if !controlDelivered {
			return FailCheck("the control did not deliver (" + controlEvidence + "), so a refusal here cannot be told from a destination that refuses every deposit")
		}
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		stranger, err := newCarriedPartyAs(addr, kp)
		if err != nil {
			return FailCheck("stranger session: " + err.Error())
		}
		defer stranger.rs.close()
		path := carriedPath(author, "relay-dest-ungranted")
		st, code, err := depositAsRelay(stranger, author, author.putRequest(path, carriedInbox("relay-dest-ungranted"), ahead(), nil))
		if err != nil {
			return FailCheck("deposit: " + err.Error())
		}
		bound, berr := author.boundWithin(path, time.Second)
		if berr != nil {
			return FailCheck(berr.Error())
		}
		if bound {
			return FailCheck(fmt.Sprintf("receive by a relay holding no receive grant answered %d/%q, and the carried put EXECUTED", st, code))
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("not executed, but receive by a relay holding no receive grant answered %d/%q, want 403 capability_denied", st, code))
		}
		return PassCheck("a relay holding no receive grant is refused 403 capability_denied, and the carried put did not execute")
	})

	return r.Results()
}

// depositAsRelay is carriedParty.deposit with the roles split: author signs
// the carried request and its system/inbox/carried wrapper; relay presents
// the receive, on its own session and under its own grant.
func depositAsRelay(relay, author *carriedParty, build func() (entity.Envelope, error)) (uint, string, error) {
	inner, err := build()
	if err != nil {
		return 0, "", err
	}
	carried, err := types.InboxCarriedData{
		Audience: string(author.peer), ExpiresAt: capability.FreshnessNow() + 60_000, Request: inner.Root.ContentHash,
	}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	csig, err := signEntity(carried.ContentHash, author.kp, author.id)
	if err != nil {
		return 0, "", err
	}
	inboxPath := "/" + string(relay.peer) + "/system/inbox/validator-carried"
	recv, err := relay.execute("system/inbox/validator-carried", "receive", carried,
		&types.ResourceTarget{Targets: []string{inboxPath}}, func(d *types.ExecuteData) {
			e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
			d.ExpiresAt = &e
		})
	if err != nil {
		return 0, "", err
	}
	for h, e := range inner.Included {
		recv.Included[h] = e
	}
	recv.Included[inner.Root.ContentHash] = inner.Root
	recv.Included[author.id.ContentHash] = author.id
	recv.Included[csig.ContentHash] = csig
	return sendCarried(relay.rs, recv)
}
