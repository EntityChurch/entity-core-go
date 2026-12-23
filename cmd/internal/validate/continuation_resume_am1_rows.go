package validate

// The CONTINUATION resume draft's Amendment 1 rows
// (PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-JUDGED-BEFORE-IT-CONSUMES-KEEPS-
// ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN, Am. 1 section 9.6): INSTALL-DELIVER-1,
// RESUME-CHAIN-1, RESUME-AUTHOR-1; and go's row for the result deliver_token
// under core -N rule 4, which no draft row names. RESUME-BOUNDS-2's recording
// target and RESUME-DELIVER-1's arm ③ are in continuation_resume_draft_rows.go.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowInstallDeliver1 = "install_deliver_to_on_another_peers_inbox_is_missing_deliver_token"
	rowResumeChain1    = "resume_of_an_entry_with_no_chain_id_is_not_suspended"
	rowResumeAuthor1   = "a_depth_brake_suspension_carries_its_original_author_and_resumes"

	// resumeAuthor1NotApplicableMarker is stamped where no suspended entry
	// appears: the peer registers no suspension handler (CONTINUATION §3.8, a
	// MAY: "returns the error response without creating a suspended
	// entity"), which is CONFORMANCE-SUITE §5's conditional-handler class.
	// The handler is a dispatch-layer interface with no path to probe, so the
	// condition is established by its absence of effect (routed to arch).
	resumeAuthor1NotApplicableMarker = "not-applicable: no suspension handler is registered (CONTINUATION §3.8; CONFORMANCE-SUITE §5)"
	rowResumeDeliverCaveat           = "resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats"

	resumeAm1Ref        = "EXTENSION-CONTINUATION as the resume draft's Am. 1 states it"
	installDeliver1Ref  = resumeAm1Ref + ", section 9.1 and section 9.6 row INSTALL-DELIVER-1 — install of a forward continuation whose deliver_to names an inbox on another peer (the harness's), under an installer capability covering every path: 400 missing_deliver_token, and nothing is stored at the install path; §3.6a's premise (the host mints from its own authority over an inbox it owns) is a check, judged before anything is stored and before Bounded by the installer reads the installer's authority. Control: the same install with deliver_to on the host's own inbox is installed"
	resumeChain1Ref     = resumeAm1Ref + ", section 9.2 and section 9.6 row RESUME-CHAIN-1 — a suspended entry bound by tree:put with no chain_id, which §2.4's type requires and which is identity (core §3.11): resume answers 400 not_suspended, the entry is still bound and the target received nothing; never a fresh chain_id. Control: the same entry with a chain_id is dispatched, and the target receives it on that chain_id. Not applicable where the peer exposes no system/validate/dispatch-outbound (GUIDE-CONFORMANCE §7a), the recording target"
	resumeAuthor1Ref    = resumeAm1Ref + ", section 9.3 and section 9.6 row RESUME-AUTHOR-1 — a chain begun by a request from this harness (author X) reaches the depth brake during a continuation's advance and is suspended: the suspended entry carries original_author = X's identity hash and a suspended_at, and a resume of it is not refused not_suspended (whoever writes a suspended entry writes every member §2.4 requires). Not applicable where the peer registers no §3.9 suspension handler (a MAY), the condition named and established by an answer (-D Am. 5 section 10.2): a request whose bounds.chain_depth is past the ceiling answers 429 bounds_exceeded carrying no suspended_at"
	resumeDeliverCavRef = "core PROPOSAL-POST-0.8.4-N, rule 4 and its Am. 1 section 10.5 (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request), on EXTENSION-CONTINUATION §3.6a's result deliver_token, whose Bounded by the installer is rules 1–4 (-N Am. 1 section 10.7: rule 4 at a result delivery token minted at a caller's request); go's row, no draft row names it — a resume whose deliver_to names the host's own inbox, presented under a leaf the harness delegates from its connection capability carrying delegation_caveats {no_delegation: true}, is 403 capability_denied, the entry still bound and nothing delivered: the token would stand as a child of that leaf, which its caveat forbids. Control: the same leaf without delegation_caveats delivers"
)

func runResumeAm1Rows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowInstallDeliver1, installDeliver1Ref)
	r.Run(rowInstallDeliver1, func() CheckOutcome { return probeInstallDeliver1(ctx, r, client) })
	r.Declare(rowResumeChain1, resumeChain1Ref)
	r.Run(rowResumeChain1, func() CheckOutcome { return probeResumeChain1(ctx, r, client) })
	r.Declare(rowResumeAuthor1, resumeAuthor1Ref)
	r.Run(rowResumeAuthor1, func() CheckOutcome { return probeResumeAuthor1(ctx, r, client) })
	r.Declare(rowResumeDeliverCaveat, resumeDeliverCavRef)
	r.Run(rowResumeDeliverCaveat, func() CheckOutcome { return probeResumeDeliverCaveat(ctx, r, client) })
	r.Declare(rowInstallCaveat1, installCaveat1Ref)
	r.Run(rowInstallCaveat1, func() CheckOutcome { return probeInstallCaveat1(ctx, r, client) })
}

// resumeRelay is the recording target CONTINUATION Am. 1 section 9.6 names for the
// resume rows (R-N1): a suspended entry whose target is P's
// system/validate/dispatch-outbound, which re-dispatches to the harness echo
// with the bounds it received (§5.9's one ttl decrement; nothing seeded), so
// the harness records the bounds the resumed EXECUTE carried at its target.
type resumeRelay struct {
	client *PeerClient
	st     *reentryEchoState
}

// newResumeRelay arms the harness echo, or names why the relay cannot be
// built here.
func newResumeRelay(ctx context.Context, client *PeerClient) (*resumeRelay, string) {
	if !client.HasConformanceHandlers(ctx) {
		return nil, "not applicable: the peer exposes no system/validate/dispatch-outbound (GUIDE-CONFORMANCE §7a; a go peer is started with --validate), so no handler there records the resumed EXECUTE as received"
	}
	if !client.bgReader {
		return nil, "not applicable: this harness transport holds no persistent socket, so the relay cannot reach the harness echo (core §6.11 reentry)"
	}
	return &resumeRelay{client: client, st: client.ArmReentryEcho()}, ""
}

func (rl *resumeRelay) close() { rl.client.DisarmReentryEcho() }

// params are dispatch-outbound's: re-dispatch echo at the harness, carrying
// needle, under a harness-minted reentry credential.
func (rl *resumeRelay) params(needle string) (cbor.RawMessage, error) {
	capEnt, granterEnt, sigEnt, err := rl.client.MintReentryCapability()
	if err != nil {
		return nil, fmt.Errorf("mint the reentry credential: %w", err)
	}
	enc := func(e entity.Entity) cbor.RawMessage { raw, _ := ecf.Encode(e); return raw }
	value, err := ecf.Encode(map[string]interface{}{"value": needle})
	if err != nil {
		return nil, err
	}
	return ecf.Encode(map[string]interface{}{
		"target":                 fmt.Sprintf("entity://%s/%s", rl.client.identityPeerIDString(), conformance.PatternEcho),
		"operation":              "echo",
		"value":                  cbor.RawMessage(value),
		"reentry_capability":     enc(capEnt),
		"reentry_granters":       []cbor.RawMessage{enc(granterEnt)},
		"reentry_cap_signatures": []cbor.RawMessage{enc(sigEnt)},
	})
}

// bind binds at sp a suspended entry whose target is the relay, on chainID,
// with edit (nil: none) applied to its data map before it is encoded, so a
// row can bind an entry §2.4's type does not admit.
func (rl *resumeRelay) bind(ctx context.Context, sp, needle, chainID string, edit func(map[string]interface{})) error {
	params, err := rl.params(needle)
	if err != nil {
		return err
	}
	data := map[string]interface{}{
		"target":          fmt.Sprintf("entity://%s/%s", rl.client.RemotePeerID(), conformance.PatternDispatchOutbound),
		"operation":       "dispatch",
		"params":          params,
		"reason":          "validation_test",
		"chain_id":        chainID,
		"original_author": rl.client.IdentityEntity().ContentHash,
		"suspended_at":    uint64(time.Now().UnixMilli()),
	}
	if edit != nil {
		edit(data)
	}
	raw, err := ecf.Encode(data)
	if err != nil {
		return err
	}
	ent, err := entity.NewEntity(types.TypeContinuationSuspended, cbor.RawMessage(raw))
	if err != nil {
		return err
	}
	_, err = rl.client.TreePut(ctx, sp, ent)
	return err
}

// received reports whether the harness echo served an EXECUTE carrying needle
// within wait.
func (rl *resumeRelay) received(needle string, wait time.Duration) (types.ExecuteData, bool) {
	deadline := time.Now().Add(wait)
	for {
		for _, e := range rl.st.Served() {
			d, err := types.ExecuteDataFromEntity(e.Root)
			if err == nil && strings.Contains(string(d.Params), needle) {
				return d, true
			}
		}
		if time.Now().After(deadline) {
			return types.ExecuteData{}, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// resume binds an entry tagged tag, resumes it with bounds, and answers the
// bounds the target received and the entry's chain_id, or why the row is
// not driven.
func (rl *resumeRelay) resume(ctx context.Context, name, tag string, bounds map[string]interface{}, edit func(map[string]interface{})) (*types.BoundsData, string, string) {
	n := resumeRowNonce()
	sp := resumeSuspendRoot + tag + "-" + n
	chainID := "validate-" + tag + "-" + n
	needle := "validate-relay-" + tag + "-" + n
	if err := rl.bind(ctx, sp, needle, chainID, edit); err != nil {
		return nil, "", "rig cannot be built: bind the suspended entry: " + err.Error()
	}
	defer cleanupPath(sp, ctx, rl.client)
	req := map[string]interface{}{}
	if bounds != nil {
		req["bounds"] = bounds
	}
	rd, err := sendResume(ctx, rl.client, req, []string{sp})
	if err != nil {
		return nil, "", name + ": " + err.Error()
	}
	if rd.Status < 200 || rd.Status >= 300 {
		return nil, "", fmt.Sprintf("%s: resume answered %d %q, want 2xx — the row is not driven", name, rd.Status, errorCodeOf(rd))
	}
	exec, ok := rl.received(needle, resumeRowWait)
	if !ok {
		return nil, "", fmt.Sprintf("%s: the resumed dispatch never reached the harness through %s within %s (%d EXECUTEs served) — the row is not driven", name, conformance.PatternDispatchOutbound, resumeRowWait, rl.st.Hits())
	}
	return exec.Bounds, chainID, ""
}

// probeInstallDeliver1 is INSTALL-DELIVER-1.
func probeInstallDeliver1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
		return out
	}
	harness := client.identityPeerIDString()
	peer := string(client.RemotePeerID())
	n := resumeRowNonce()
	install := func(contPath, deliverURI string) (types.ExecuteResponseData, error) {
		dcap, harnessID, dsig, err := client.MintReentryCapability()
		if err != nil {
			return types.ExecuteResponseData{}, fmt.Errorf("rig cannot be built: mint the harness-rooted dispatch_capability: %w", err)
		}
		one := uint64(1)
		contEnt, err := types.ContinuationData{
			Target:              "entity://" + harness + "/" + conformance.PatternEcho,
			Operation:           "echo",
			DispatchCapability:  dcap.ContentHash,
			RemainingExecutions: &one,
			DeliverTo:           &types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		}.ToEntity()
		if err != nil {
			return types.ExecuteResponseData{}, err
		}
		env, _, err := client.SendInstall(ctx, contPath, contEnt, map[hash.Hash]entity.Entity{
			dcap.ContentHash: dcap, dsig.ContentHash: dsig, harnessID.ContentHash: harnessID,
		})
		if err != nil {
			return types.ExecuteResponseData{}, err
		}
		return types.ExecuteResponseDataFromEntity(env.Root)
	}
	installed := func(contPath string) bool {
		ent, _, err := client.TreeGet(ctx, contPath)
		return err == nil && ent.Type == types.TypeContinuation
	}

	contPath := "system/inbox/validate-id1-" + n
	defer cleanupPath(contPath, ctx, client)
	foreign := "entity://" + harness + "/system/inbox/validate-id1-" + n
	rd, err := install(contPath, foreign)
	if err != nil {
		return FailCheck(err.Error())
	}
	if rd.Status != 400 || errorCodeOf(rd) != "missing_deliver_token" {
		return FailCheck(fmt.Sprintf("install with deliver_to %s, another peer's inbox, answered %d %q, want 400 missing_deliver_token (%s)", foreign, rd.Status, errorCodeOf(rd), installDeliver1Ref))
	}
	if installed(contPath) {
		return FailCheck("the refused install stored a continuation at " + contPath + " (" + installDeliver1Ref + ")")
	}

	ctlPath := "system/inbox/validate-id1-own-" + n
	defer cleanupPath(ctlPath, ctx, client)
	own := "entity://" + peer + "/system/inbox/validate-id1-own-dest-" + n
	rd, err = install(ctlPath, own)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if rd.Status != 200 || !installed(ctlPath) {
		return FailCheck(fmt.Sprintf("control: install with deliver_to %s, the host's own inbox, answered %d %q (installed %v), want 200 and installed — the row is not driven", own, rd.Status, errorCodeOf(rd), installed(ctlPath)))
	}
	return PassCheck("deliver_to on another peer's inbox → 400 missing_deliver_token, nothing stored; control on the host's own inbox → installed")
}

// probeResumeChain1 is RESUME-CHAIN-1.
func probeResumeChain1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("continuation_handler_present"); !ok {
		return out
	}
	relay, skip := newResumeRelay(ctx, client)
	if skip != "" {
		return SkipCheck(skip + " (" + resumeChain1Ref + ")")
	}
	defer relay.close()

	n := resumeRowNonce()
	sp := resumeSuspendRoot + "rc1-" + n
	needle := "validate-relay-rc1-" + n
	if err := relay.bind(ctx, sp, needle, "", func(m map[string]interface{}) { delete(m, "chain_id") }); err != nil {
		return FailCheck("rig cannot be built: bind the suspended entry: " + err.Error())
	}
	defer cleanupPath(sp, ctx, client)
	rd, err := sendResume(ctx, client, map[string]interface{}{}, []string{sp})
	if err != nil {
		return FailCheck("resume: " + err.Error())
	}
	var bad []string
	if rd.Status != 400 || errorCodeOf(rd) != "not_suspended" {
		bad = append(bad, fmt.Sprintf("answered %d %q, want 400 not_suspended", rd.Status, errorCodeOf(rd)))
	}
	if !suspendedStillBound(ctx, client, sp) {
		bad = append(bad, "the entry was consumed")
	}
	if d, ok := relay.received(needle, time.Second); ok {
		chain := ""
		if d.Bounds != nil {
			chain = d.Bounds.ChainID
		}
		bad = append(bad, fmt.Sprintf("the target received the dispatch, on chain_id %q", chain))
	}
	if len(bad) > 0 {
		return FailCheck("an entry with no chain_id: " + strings.Join(bad, "; ") + " (" + resumeChain1Ref + ")")
	}

	b, chainID, msg := relay.resume(ctx, "control (the entry with a chain_id)", "rc1c", nil, nil)
	if msg != "" {
		return FailCheck(msg)
	}
	if b == nil || b.ChainID != chainID {
		return FailCheck(fmt.Sprintf("control: the target received bounds %+v, want chain_id %q, the entry's (%s)", b, chainID, resumeChain1Ref))
	}
	return PassCheck(fmt.Sprintf("an entry with no chain_id → 400 not_suspended, still bound, the target untouched; control dispatched on the entry's chain_id %q", chainID))
}

// probeResumeAuthor1 is RESUME-AUTHOR-1. The chain is cb2's: a standing
// continuation whose advance delivers to its own inbox path, kicked once by
// this harness, runs to the §3.9 depth brake.
func probeResumeAuthor1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
		return out
	}
	// -D Am. 5 §10.2: the condition (no §3.9 suspension handler) is
	// established by an answer, never by an effect that did not appear in
	// time. A request whose chain_depth is past the ceiling crosses the
	// brake: 429 bounds_exceeded without suspended_at establishes it; with
	// suspended_at, an entry is bound there or the peer has a suspension
	// handler that wrote nothing (FAIL); a peer that serves it does not brake
	// at the dispatch layer. §3.9 requires that brake of every request whose
	// inherited chain_depth is past the ceiling, so the row's input cannot be
	// built for the PEER's gap, and the skip stays scored: it names §3.9, so
	// the red is not read as this row's.
	n0 := resumeRowNonce()
	brake, err := probeInboundBrake(ctx, client, "system/validate/ra1-brake-"+n0)
	if err != nil {
		return FailCheck("the brake probe: " + err.Error())
	}
	if !brake.braked {
		return SkipCheck(fmt.Sprintf("a request whose bounds.chain_depth is 2^32 answered %d %q, not 429 bounds_exceeded: this peer does not brake an inbound request at the dispatch layer, which EXTENSION-CONTINUATION §3.9 requires (chain_depth is inherited across peer boundaries, and past the peer's maximum the dispatch layer answers 429 bounds_exceeded, suspending only if it registers a suspension handler). That is the peer's gap, not this row's: the row's input cannot be built until the peer brakes, so the skip is scored (%s)", brake.status, brake.code, resumeAuthor1Ref))
	}
	if brake.suspendedAt == "" {
		return SkipCheck(fmt.Sprintf(resumeAuthor1NotApplicableMarker+": a request whose bounds.chain_depth is 2^32 answered 429 bounds_exceeded carrying no suspended_at — §3.9: \"If no suspension handler is registered, the dispatch layer returns the error response without creating a suspended entity\" — so a depth-brake suspension, the row's input, does not arise here (%s)", resumeAuthor1Ref))
	}
	if ent, _, gerr := client.TreeGet(ctx, brake.suspendedAt); gerr != nil || ent.Type != types.TypeContinuationSuspended {
		return FailCheck(fmt.Sprintf("the brake answered 429 bounds_exceeded with suspended_at %s, and no suspended entry is bound there: a suspension handler that wrote nothing (-D Am. 5 section 10.2; %s)", brake.suspendedAt, resumeAuthor1Ref))
	}
	cleanupPath(brake.suspendedAt, ctx, client)

	const root = "system/continuation/suspended/"
	listing := func() map[string]bool {
		out := map[string]bool{}
		if entries, _, err := client.TreeListing(ctx, root); err == nil {
			for k := range entries {
				out[k] = true
			}
		}
		return out
	}
	n := resumeRowNonce()
	contPath := "system/inbox/validate-ra1-" + n
	before := listing()
	if err := installContinuationFromData(ctx, client, contPath, types.ContinuationData{
		Target:    fmt.Sprintf("entity://%s/system/inbox", client.RemotePeerID()),
		Operation: "receive",
		Resource:  &types.ResourceTarget{Targets: []string{contPath}},
	}); err != nil {
		return FailCheck("rig cannot be built: install the self-referential continuation: " + err.Error())
	}
	kickCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	kick, _ := ecf.Encode(map[string]interface{}{"ra1": n})
	env, _, err := client.SendAdvance(kickCtx, contPath, cbor.RawMessage(kick), nil)
	// The continuation goes before anything is resumed, so a resumed
	// delivery lands in a mailbox and does not loop again.
	cleanupPath(contPath, ctx, client)
	if err != nil {
		return FailCheck("the kick: " + err.Error())
	}
	kd, _ := types.ExecuteResponseDataFromEntity(env.Root)

	// A suspension may be written after the kick is answered (the brake
	// fires deeper in the chain), so the listing is polled before the row
	// concludes there is none: a single read would call a peer that does
	// suspend not-applicable.
	var found []string
	for deadline := time.Now().Add(5 * time.Second); ; {
		for k := range listing() {
			if before[k] {
				continue
			}
			ent, _, gerr := client.TreeGet(ctx, root+k)
			if gerr == nil && ent.Type == types.TypeContinuationSuspended && strings.Contains(string(ent.Data), contPath) {
				found = append(found, root+k)
			}
		}
		if len(found) > 0 || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(found) == 0 {
		// The brake answered with suspended_at, so this peer suspends; a chain
		// that reached it and left nothing is the row failing, not the
		// condition (-D Am. 5 section 10.1).
		return FailCheck(fmt.Sprintf("this peer suspends at the brake (suspended_at on a 2^32 chain_depth), and the self-referential chain this harness began (kick answered %d %q) left no suspended entry naming it under %s (%s)", kd.Status, errorCodeOf(kd), root, resumeAuthor1Ref))
	}
	for _, p := range found {
		defer cleanupPath(p, ctx, client)
	}

	p := found[0]
	ent, _, err := client.TreeGet(ctx, p)
	if err != nil {
		return FailCheck("read the suspended entry " + p + ": " + err.Error())
	}
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(ent.Data, &m); err != nil {
		return FailCheck(fmt.Sprintf("the suspended entry at %s is not a map: %v (%s)", p, err, resumeAuthor1Ref))
	}
	var bad []string
	var author hash.Hash
	if raw, ok := m["original_author"]; !ok || ecf.Decode(raw, &author) != nil {
		bad = append(bad, "original_author is absent or not a system/hash")
	} else if author != client.IdentityEntity().ContentHash {
		bad = append(bad, fmt.Sprintf("original_author %s, want the harness's identity hash %s, who began the chain", author, client.IdentityEntity().ContentHash))
	}
	var at uint64
	if raw, ok := m["suspended_at"]; !ok || ecf.Decode(raw, &at) != nil || at == 0 {
		bad = append(bad, "suspended_at is absent or not a uint")
	}
	if len(bad) > 0 {
		return FailCheck(fmt.Sprintf("the depth-brake suspension at %s: %s (%s)", p, strings.Join(bad, "; "), resumeAuthor1Ref))
	}
	rd, err := sendResume(ctx, client, map[string]interface{}{}, []string{p})
	if err != nil {
		return FailCheck("resume it: " + err.Error())
	}
	if rd.Status == 400 && errorCodeOf(rd) == "not_suspended" {
		return FailCheck(fmt.Sprintf("a resume of the peer's own depth-brake suspension at %s was refused 400 not_suspended (%s)", p, resumeAuthor1Ref))
	}
	return PassCheck(fmt.Sprintf("the depth-brake suspension at %s carries original_author = the harness and suspended_at %d; its resume answered %d %q", p, at, rd.Status, errorCodeOf(rd)))
}

// probeResumeDeliverCaveat is go's row for core -N rule 4 on the result
// deliver_token a resume mints. The leaf is delegated from the harness's
// connection capability and presented on the resume, so the token would be
// its child.
func probeResumeDeliverCaveat(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
		return out
	}
	peer := string(client.RemotePeerID())
	abs := func(p string) string { return "/" + peer + "/" + p }
	n := resumeRowNonce()
	target := "system/validate/cont-test/rdc-" + n
	marker, _ := ecf.Encode(map[string]interface{}{"rdc": n})
	markerEnt, _ := entity.NewEntity(resumeMarkerType, cbor.RawMessage(marker))
	if _, err := client.TreePut(ctx, target, markerEnt); err != nil {
		return FailCheck("rig cannot be built: put the target: " + err.Error())
	}
	defer cleanupPath(target, ctx, client)
	getParams, _ := ecf.Encode(types.GetRequestData{Mode: "entity"})

	// resume binds a suspended get of target and resumes it with deliver_to
	// inbox, under a leaf carrying cav; it answers the status, the code,
	// whether the entry is still bound, and what was delivered.
	resume := func(arm string, cav *types.DelegationCaveats) (uint, string, bool, string, error) {
		sp := resumeSuspendRoot + "rdc-" + arm + "-" + n
		inbox := "system/inbox/validate-rdc-" + arm + "-" + n
		if err := bindSuspended(ctx, client, sp, "system/tree", "get", []string{target}, getParams, "validate-rdc-"+n); err != nil {
			return 0, "", false, "", fmt.Errorf("rig cannot be built: bind the suspended entry: %w", err)
		}
		defer cleanupPath(sp, ctx, client)
		defer clearMailbox(ctx, client, inbox)
		ch, err := mintSelfChain(client, []chainCap{{
			grant: types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/continuation"}}, Operations: types.CapabilityScope{Include: []string{"resume"}}, Resources: types.CapabilityScope{Include: []string{abs(sp)}}},
			extra: []types.GrantEntry{
				{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Operations: types.CapabilityScope{Include: []string{"get"}}, Resources: types.CapabilityScope{Include: []string{abs(target)}}},
				{Handlers: types.CapabilityScope{Include: []string{"system/inbox"}}, Operations: types.CapabilityScope{Include: []string{"receive"}}, Resources: types.CapabilityScope{Include: []string{abs(inbox)}}},
			},
			caveats: cav,
		}})
		if err != nil {
			return 0, "", false, "", fmt.Errorf("rig cannot be built: delegate the resumer's leaf: %w", err)
		}
		req, err := types.ContinuationResumeRequestData{DeliverTo: &types.DeliverySpec{URI: "entity://" + peer + "/" + inbox, Operation: "receive"}}.ToEntity()
		if err != nil {
			return 0, "", false, "", err
		}
		env, err := executeWithSelfChainParams(client, ch, "entity://"+peer+"/system/continuation", "resume", req, &types.ResourceTarget{Targets: []string{sp}})
		if err != nil {
			return 0, "", false, "", err
		}
		st, code, _, err := statusCode(client, env)
		if err != nil {
			return 0, "", false, "", err
		}
		delivered := ""
		wait := resumeRowWait
		if st < 200 || st >= 300 {
			wait = time.Second
		}
		for deadline := time.Now().Add(wait); delivered == "" && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if entries, _, lerr := client.TreeListing(ctx, inbox+"/"); lerr == nil {
				for k := range entries {
					delivered = inbox + "/" + k
				}
			}
		}
		return st, code, suspendedStillBound(ctx, client, sp), delivered, nil
	}

	st, code, _, delivered, err := resume("control", nil)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st < 200 || st >= 300 || delivered == "" {
		return FailCheck(fmt.Sprintf("control: the resume under a leaf without delegation_caveats answered %d %q and delivered %q, want 2xx and a delivery — the refusal arm cannot be attributed to the caveat (%s)", st, code, delivered, resumeDeliverCavRef))
	}
	yes := true
	st, code, bound, delivered, err := resume("nodeleg", &types.DelegationCaveats{NoDelegation: &yes})
	if err != nil {
		return FailCheck(err.Error())
	}
	var bad []string
	if st != 403 || code != "capability_denied" {
		bad = append(bad, fmt.Sprintf("answered %d %q, want 403 capability_denied", st, code))
	}
	if !bound {
		bad = append(bad, "the entry was consumed")
	}
	if delivered != "" {
		bad = append(bad, "a delivery landed at "+delivered)
	}
	if len(bad) > 0 {
		return FailCheck("a resume with deliver_to under a leaf carrying no_delegation: " + strings.Join(bad, "; ") + " (" + resumeDeliverCavRef + ")")
	}
	return PassCheck("under a leaf carrying no_delegation: 403 capability_denied, the entry still bound, nothing delivered; control (no caveats): delivered")
}
