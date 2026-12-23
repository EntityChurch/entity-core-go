package validate

// The CONTINUATION resume draft's rows
// (PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-JUDGED-BEFORE-IT-CONSUMES-KEEPS-
// ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN, DRAFT 1 §6 and its Am. 1 section 9.6), and
// §3.7/§3.8's path_required. Am. 1's new rows are
// continuation_resume_am1_rows.go. Each is driven on the wire through
// system/continuation:resume. The fixture is a suspended entry bound by
// direct tree:put at system/continuation/suspended/{id} (§1.1), with a
// chain_id the request never carries.
//
// The draft's target is "a handler that records the EXECUTE it received".
// On one peer this harness has two: system/inbox:receive at a mailbox path,
// which stores the params it received at {path}/{id} (EXTENSION-INBOX
// write-ahead), and its own system/validate/echo. A resumed dispatch cannot
// reach the harness directly: it runs under the resumer's capability, which P
// minted, and a credential the target did not mint relaxes no peers dimension
// (§5.2 E1). RESUME-BOUNDS-2, which reads bounds, therefore resumes into P's
// system/validate/dispatch-outbound, which relays the EXECUTE to the harness
// echo with the bounds it received (CONTINUATION Am. 1 section 9.6 R-N1: the
// recording target; resumeRelay in continuation_resume_am1_rows.go).

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowResumeBounds1 = "resume_malformed_request_is_refused_before_the_entry_is_read"
	rowResumeBounds2 = "resume_bounds_are_the_requests_and_the_chain_the_suspended_ones"
	rowResumeMerge1  = "resume_resolution_merges_as_merge_mode"
	rowResumeDeliver = "resume_deliver_to_carries_its_deliver_token"
	rowResumePathReq = "resume_and_abandon_without_a_resource_are_path_required"

	resumeDraftRef    = "EXTENSION-CONTINUATION §3.7 as the resume draft (DRAFT 1, and CONTINUATION Am. 1 section 9 where it replaces it) states it"
	resumeBounds1Ref  = resumeDraftRef + ", R1 and §6 row RESUME-BOUNDS-1 — the request is judged after the effective target and before the suspended entry is read: ① bounds: 5 and ② bounds: {ttl: \"x\"} are 400 invalid_params, the entry is still bound and the target received nothing; ③ ① at a path holding no entry is 400 invalid_params, not 404. Control: bounds {budget: 7} dispatches the target and consumes the entry"
	resumeBounds2Ref  = resumeDraftRef + ", R2 and row RESUME-BOUNDS-2 with its recording target (CONTINUATION Am. 1 section 9.6, R-N1, R-N2) — the resumed EXECUTE's target is P's system/validate/dispatch-outbound, which relays it to the harness echo with the bounds it received, §5.9's one ttl decrement apart (the relay seeds nothing), so the harness records them as the target received them: ① bounds {budget: 7, chain_id: \"other\"} reach the target with budget 7 (at most), a ttl (the peer's default: R2's member-by-member fill), and chain_id the suspended entry's, not \"other\" (§3.10.5); ② bounds {budget: 9, ttl: 41} reach it with budget 9 (at most) and ttl 41 or 40 — a carried ttl, told apart from a defaulted one by its value. A member with no default stays absent (R-N2): the row asserts no member the request did not carry except ttl, whose default core §5.9 names. Not applicable where the peer exposes no system/validate/dispatch-outbound (GUIDE-CONFORMANCE §7a) or the harness holds no persistent socket"
	resumeMerge1Ref   = resumeDraftRef + ", R3 and §6 row RESUME-MERGE-1 — merge is §2.1's Merge mode: ① suspended params {a: 1, b: 1}, resolution 5 and ② suspended params \"x\", resolution {b: 2} are each 400 invalid_params (invalid_resolution is no defined code, core §3.3); the entry is still bound and the target received nothing. Control: {a: 1, b: 1} with {b: 2, c: 3} reaches the target as {a: 1, b: 2, c: 3}"
	resumeDeliverRef  = resumeDraftRef + ", R4 and row RESUME-DELIVER-1 (DRAFT 1 §6; arm ③ CONTINUATION Am. 1 section 9.6, section 9.1) — ① the resumer's capability covers the inbox path deliver_to names: the result is delivered there, so the dispatch carried a deliver_token the inbox accepted (§3.6a, EXTENSION-INBOX §2.3); ② it does not: 403 scope_exceeds_authority and the entry is still bound. ③ deliver_to names an inbox on another peer and the resumer's capability covers every path: 400 missing_deliver_token, the entry still bound and nothing delivered; ③ at a path holding no entry is also 400 missing_deliver_token, not 404 — no token this host can mint is one that inbox accepts, a property of the request judged before the entry is read. ① is ②'s and ③'s control; ①'s control is the resume without deliver_to, which answers the dispatch's own response (R5)"
	resumePathReqRef  = "EXTENSION-CONTINUATION §3.7 and §3.8 — a resume or abandon whose effective resource set is empty is 400 path_required (never invalid_params), and consumes nothing. Control: the same resume with the suspended path as its resource dispatches"
	resumeRowWait     = 10 * time.Second
	resumeMarkerType  = "system/validate/cont-test-marker"
	resumeSuspendRoot = "system/continuation/suspended/validate-rd-"
)

func runResumeDraftRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowResumeBounds1, resumeBounds1Ref)
	r.Run(rowResumeBounds1, func() CheckOutcome { return probeResumeBounds1(ctx, r, client) })
	r.Declare(rowResumeBounds2, resumeBounds2Ref)
	r.Run(rowResumeBounds2, func() CheckOutcome { return probeResumeBounds2(ctx, r, client) })
	r.Declare(rowResumeMerge1, resumeMerge1Ref)
	r.Run(rowResumeMerge1, func() CheckOutcome { return probeResumeMerge1(ctx, r, client) })
	r.Declare(rowResumeDeliver, resumeDeliverRef)
	r.Run(rowResumeDeliver, func() CheckOutcome { return probeResumeDeliver1(ctx, r, client) })
	r.Declare(rowResumePathReq, resumePathReqRef)
	r.Run(rowResumePathReq, func() CheckOutcome { return probeResumePathRequired(ctx, r, client) })
	runResumeAm1Rows(ctx, r, client)
}

// resumeRowNonce names one run's paths.
func resumeRowNonce() string { return fmt.Sprintf("%d", time.Now().UnixNano()) }

// bindSuspended binds a suspended entry at path whose target is op on P's
// handler at targetHandler, with resource and params, on chainID.
func bindSuspended(ctx context.Context, client *PeerClient, path, targetHandler, op string, resource []string, params cbor.RawMessage, chainID string) error {
	s := types.ContinuationSuspendedData{
		Target:         fmt.Sprintf("entity://%s/%s", client.RemotePeerID(), targetHandler),
		Operation:      op,
		Params:         params,
		Reason:         "validation_test",
		ChainID:        chainID,
		OriginalAuthor: client.IdentityEntity().ContentHash,
		SuspendedAt:    uint64(time.Now().UnixMilli()),
	}
	if resource != nil {
		s.Resource = &types.ResourceTarget{Targets: resource}
	}
	ent, err := s.ToEntity()
	if err != nil {
		return err
	}
	_, err = client.TreePut(ctx, path, ent)
	return err
}

// resumeRequest is a resume-request entity whose data is data's encoding.
func resumeRequest(data interface{}) (entity.Entity, error) {
	raw, err := ecf.Encode(data)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(types.TypeContinuationResumeRequest, cbor.RawMessage(raw))
}

// sendResume sends resume with data at targets (nil: no resource).
func sendResume(ctx context.Context, client *PeerClient, data interface{}, targets []string) (types.ExecuteResponseData, error) {
	req, err := resumeRequest(data)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	var res *types.ResourceTarget
	if targets != nil {
		res = &types.ResourceTarget{Targets: targets}
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/continuation", client.RemotePeerID()), "resume", req, res)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	return types.ExecuteResponseDataFromEntity(env.Root)
}

// suspendedStillBound reports whether a suspended entry is bound at path.
func suspendedStillBound(ctx context.Context, client *PeerClient, path string) bool {
	ent, _, err := client.TreeGet(ctx, path)
	return err == nil && ent.Type == types.TypeContinuationSuspended
}

// receivedAt answers the first message the mailbox at path holds: what the
// resumed receive was given, or false when it was given nothing.
func receivedAt(ctx context.Context, client *PeerClient, mailbox string) (entity.Entity, bool) {
	entries, _, err := client.TreeListing(ctx, mailbox+"/")
	if err != nil {
		return entity.Entity{}, false
	}
	for k := range entries {
		if ent, _, err := client.TreeGet(ctx, mailbox+"/"+k); err == nil && ent.Type != "" {
			return ent, true
		}
	}
	return entity.Entity{}, false
}

// clearMailbox unbinds every message under mailbox.
func clearMailbox(ctx context.Context, client *PeerClient, mailbox string) {
	if entries, _, err := client.TreeListing(ctx, mailbox+"/"); err == nil {
		for k := range entries {
			cleanupPath(mailbox+"/"+k, ctx, client)
		}
	}
}

// refusedBeforeConsuming judges one refusal arm: 400 invalid_params, the
// entry still bound, the mailbox target received nothing.
func refusedBeforeConsuming(ctx context.Context, client *PeerClient, arm string, rd types.ExecuteResponseData, suspended, target string) string {
	var bad []string
	if rd.Status != 400 || errorCodeOf(rd) != "invalid_params" {
		bad = append(bad, fmt.Sprintf("answered %d %q, want 400 invalid_params", rd.Status, errorCodeOf(rd)))
	}
	if !suspendedStillBound(ctx, client, suspended) {
		bad = append(bad, "the suspended entry was consumed")
	}
	if _, ok := receivedAt(ctx, client, target); ok {
		bad = append(bad, "the target received the dispatch")
	}
	if len(bad) == 0 {
		return ""
	}
	return arm + ": " + strings.Join(bad, "; ")
}

// probeResumeBounds1 is RESUME-BOUNDS-1.
func probeResumeBounds1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("continuation_handler_present"); !ok {
		return out
	}
	n := resumeRowNonce()
	sp := resumeSuspendRoot + "rb1-" + n
	target := "system/inbox/validate-rb1-" + n
	params, _ := ecf.Encode(map[string]interface{}{"rb1": n})
	if err := bindSuspended(ctx, client, sp, "system/inbox", "receive", []string{target}, params, "validate-rb1-"+n); err != nil {
		return FailCheck("rig cannot be built: bind the suspended entry: " + err.Error())
	}
	defer cleanupPath(sp, ctx, client)
	defer clearMailbox(ctx, client, target)

	var fails []string
	for _, arm := range []struct {
		name string
		req  interface{}
	}{
		{"① bounds: 5", map[string]interface{}{"bounds": 5}},
		{"② bounds: {ttl: \"x\"}", map[string]interface{}{"bounds": map[string]interface{}{"ttl": "x"}}},
	} {
		rd, err := sendResume(ctx, client, arm.req, []string{sp})
		if err != nil {
			return FailCheck(arm.name + ": " + err.Error())
		}
		if f := refusedBeforeConsuming(ctx, client, arm.name, rd, sp, target); f != "" {
			fails = append(fails, f)
		}
	}
	rd, err := sendResume(ctx, client, map[string]interface{}{"bounds": 5}, []string{resumeSuspendRoot + "rb1-none-" + n})
	if err != nil {
		return FailCheck("③: " + err.Error())
	}
	if rd.Status != 400 || errorCodeOf(rd) != "invalid_params" {
		fails = append(fails, fmt.Sprintf("③ bounds: 5 at a path holding no entry answered %d %q, want 400 invalid_params — the request is judged before the entry is read", rd.Status, errorCodeOf(rd)))
	}
	if len(fails) > 0 {
		return FailCheck(strings.Join(fails, " · ") + " (" + resumeBounds1Ref + ")")
	}

	rd, err = sendResume(ctx, client, map[string]interface{}{"bounds": map[string]interface{}{"budget": 7}}, []string{sp})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if rd.Status < 200 || rd.Status >= 300 {
		return FailCheck(fmt.Sprintf("control: resume with bounds {budget: 7} answered %d %q, want 2xx — the row is not driven", rd.Status, errorCodeOf(rd)))
	}
	if _, ok := receivedAt(ctx, client, target); !ok || suspendedStillBound(ctx, client, sp) {
		return FailCheck("control: resume with bounds {budget: 7} answered 2xx but the target holds nothing or the entry is still bound — the row is not driven")
	}
	return PassCheck("bounds: 5 and bounds {ttl: \"x\"} → 400 invalid_params, the entry bound and the target untouched; at a path holding no entry → 400 invalid_params; control bounds {budget: 7} dispatched and consumed")
}

// probeResumeMerge1 is RESUME-MERGE-1.
func probeResumeMerge1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("continuation_handler_present"); !ok {
		return out
	}
	n := resumeRowNonce()
	ab, _ := ecf.Encode(map[string]interface{}{"a": 1, "b": 1})
	x, _ := ecf.Encode("x")
	var fails []string
	for i, arm := range []struct {
		name       string
		suspended  cbor.RawMessage
		resolution interface{}
	}{
		{"① suspended {a: 1, b: 1}, resolution 5", ab, 5},
		{"② suspended \"x\", resolution {b: 2}", x, map[string]interface{}{"b": 2}},
	} {
		sp := fmt.Sprintf("%srm1-%d-%s", resumeSuspendRoot, i, n)
		target := fmt.Sprintf("system/inbox/validate-rm1-%d-%s", i, n)
		if err := bindSuspended(ctx, client, sp, "system/inbox", "receive", []string{target}, arm.suspended, "validate-rm1-"+n); err != nil {
			return FailCheck("rig cannot be built: bind the suspended entry: " + err.Error())
		}
		rd, err := sendResume(ctx, client, map[string]interface{}{"resolution": arm.resolution}, []string{sp})
		if err != nil {
			cleanupPath(sp, ctx, client)
			return FailCheck(arm.name + ": " + err.Error())
		}
		if f := refusedBeforeConsuming(ctx, client, arm.name, rd, sp, target); f != "" {
			fails = append(fails, f)
		}
		clearMailbox(ctx, client, target)
		cleanupPath(sp, ctx, client)
	}
	if len(fails) > 0 {
		return FailCheck(strings.Join(fails, " · ") + " (" + resumeMerge1Ref + ")")
	}

	sp := resumeSuspendRoot + "rm1-c-" + n
	target := "system/inbox/validate-rm1-c-" + n
	if err := bindSuspended(ctx, client, sp, "system/inbox", "receive", []string{target}, ab, "validate-rm1-"+n); err != nil {
		return FailCheck("rig cannot be built: bind the suspended entry: " + err.Error())
	}
	defer cleanupPath(sp, ctx, client)
	defer clearMailbox(ctx, client, target)
	rd, err := sendResume(ctx, client, map[string]interface{}{"resolution": map[string]interface{}{"b": 2, "c": 3}}, []string{sp})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if rd.Status < 200 || rd.Status >= 300 {
		return FailCheck(fmt.Sprintf("control: resume of {a: 1, b: 1} with resolution {b: 2, c: 3} answered %d %q, want 2xx — the row is not driven", rd.Status, errorCodeOf(rd)))
	}
	got, ok := receivedAt(ctx, client, target)
	if !ok {
		return FailCheck("control: the resumed receive stored nothing under " + target + " — the row is not driven")
	}
	var m map[string]uint64
	if err := ecf.Decode(got.Data, &m); err != nil || len(m) != 3 || m["a"] != 1 || m["b"] != 2 || m["c"] != 3 {
		return FailCheck(fmt.Sprintf("control: the target received params %x (%v), want {a: 1, b: 2, c: 3} — §2.1 Merge mode, the resolution's keys winning (%s)", []byte(got.Data), m, resumeMerge1Ref))
	}
	return PassCheck("resolution 5 and a resolution over params \"x\" → 400 invalid_params, nothing consumed or dispatched; control {a: 1, b: 1} ⊕ {b: 2, c: 3} → {a: 1, b: 2, c: 3}")
}

// servedEchoCarrying waits for an EXECUTE the harness echo served whose
// params carry needle.
func servedEchoCarrying(st *reentryEchoState, needle string) (types.ExecuteData, bool) {
	deadline := time.Now().Add(resumeRowWait)
	for time.Now().Before(deadline) {
		for _, e := range st.Served() {
			d, err := types.ExecuteDataFromEntity(e.Root)
			if err == nil && bytes.Contains(d.Params, []byte(needle)) {
				return d, true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return types.ExecuteData{}, false
}

// probeResumeBounds2 is RESUME-BOUNDS-2 with its recording target
// (CONTINUATION Am. 1 section 9.6, R-N1). Its first form read the bounds one advance
// later, at an echo a continuation dispatched to, and §3.6 step 6 seeds ttl
// there: a defaulted ttl and a carried one could not be told apart. A resume
// cannot reach the harness itself (it runs under the resumer's capability,
// which P minted, and a credential the target did not mint relaxes no peers
// dimension, core §1.4 E1), so the target is P's system/validate/dispatch-
// outbound (GUIDE-CONFORMANCE §7a), which re-dispatches to the harness echo
// with the bounds it received: §5.9's one ttl decrement and nothing seeded.
func probeResumeBounds2(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("continuation_handler_present"); !ok {
		return out
	}
	// -D Am. 5 §10.3: where the peer provides system/validate/record, the
	// resumed EXECUTE targets it and the bounds are read as the target
	// received them; the relay read is retired there.
	if out, ok := probeResumeBounds2Record(ctx, client); ok {
		return out
	}
	relay, skip := newResumeRelay(ctx, client)
	if skip != "" {
		return SkipCheck(skip + " (" + resumeBounds2Ref + ")")
	}
	defer relay.close()

	b, chainID, msg := relay.resume(ctx, "① bounds {budget: 7, chain_id: other}", "rb2", map[string]interface{}{"budget": 7, "chain_id": "validate-rb2-other"}, nil)
	if msg != "" {
		return FailCheck(msg)
	}
	var bad []string
	switch {
	case b == nil:
		bad = append(bad, "① the target received no bounds")
	default:
		if b.ChainID != chainID {
			bad = append(bad, fmt.Sprintf("① chain_id %q, want the suspended entry's %q (the request carried \"validate-rb2-other\")", b.ChainID, chainID))
		}
		if b.Budget == nil || *b.Budget > 7 || *b.Budget == 0 {
			bad = append(bad, fmt.Sprintf("① budget %v, want the request's 7 (or one decrement less)", fmtUintPtr(b.Budget)))
		}
		if b.TTL == nil {
			bad = append(bad, "① no ttl at the target — the absent member took no default (core §5.9)")
		}
	}
	if len(bad) > 0 {
		return FailCheck(strings.Join(bad, "; ") + " (" + resumeBounds2Ref + ")")
	}

	c, cChain, msg := relay.resume(ctx, "② bounds {budget: 9, ttl: 41}", "rb2c", map[string]interface{}{"budget": 9, "ttl": 41}, nil)
	if msg != "" {
		return FailCheck(msg)
	}
	if c == nil || c.Budget == nil || *c.Budget <= 7 || *c.Budget > 9 || c.ChainID != cChain {
		return FailCheck(fmt.Sprintf("② bounds {budget: 9, ttl: 41} reached the target as %+v, want budget in (7, 9] and chain_id %q — the request's members are not read (%s)", c, cChain, resumeBounds2Ref))
	}
	if c.TTL == nil || (*c.TTL != 41 && *c.TTL != 40) {
		return FailCheck(fmt.Sprintf("② a carried ttl 41 reached the target as %s, want 41 (40 after the relay's one §5.9 decrement) — the request's ttl was replaced (%s)", fmtUintPtr(c.TTL), resumeBounds2Ref))
	}
	return PassCheck(fmt.Sprintf("① bounds {budget: 7, chain_id: other} reached the target on the suspended chain %q with budget %s and a defaulted ttl %s; ② a carried ttl 41 reached it as %s, budget %s",
		chainID, fmtUintPtr(b.Budget), fmtUintPtr(b.TTL), fmtUintPtr(c.TTL), fmtUintPtr(c.Budget)))
}

func fmtUintPtr(v *uint64) string {
	if v == nil {
		return "absent"
	}
	return fmt.Sprint(*v)
}

// probeResumeDeliver1 is RESUME-DELIVER-1. The resumer presents a capability
// it narrows from its connection grant: resume on the suspended path, get on
// the target, and receive on one inbox path. The target is tree:get, whose
// result the dispatch delivers to deliver_to.
func probeResumeDeliver1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
		return out
	}
	peer := string(client.RemotePeerID())
	n := resumeRowNonce()
	target := "system/validate/cont-test/rd1-" + n
	marker, _ := ecf.Encode(map[string]interface{}{"rd1": n})
	markerEnt, _ := entity.NewEntity(resumeMarkerType, cbor.RawMessage(marker))
	if _, err := client.TreePut(ctx, target, markerEnt); err != nil {
		return FailCheck("rig cannot be built: put the target: " + err.Error())
	}
	defer cleanupPath(target, ctx, client)
	getParams, _ := ecf.Encode(types.GetRequestData{Mode: "entity"})
	abs := func(p string) string { return "/" + peer + "/" + p }

	// resume binds a suspended get of target, then resumes it under a
	// capability covering receive at inboxCovered, with deliverTo (nil: none).
	// receiveOn is the absolute resource the resumer's receive grant covers;
	// bind false resumes at a path holding no entry.
	resumeAt := func(arm, receiveOn string, deliverTo *types.DeliverySpec, bind bool) (types.ExecuteResponseData, string, error) {
		sp := resumeSuspendRoot + "rd1-" + arm + "-" + n
		if bind {
			if err := bindSuspended(ctx, client, sp, "system/tree", "get", []string{target}, getParams, "validate-rd1-"+n); err != nil {
				return types.ExecuteResponseData{}, sp, fmt.Errorf("rig cannot be built: bind the suspended entry: %w", err)
			}
		}
		capEnt, sig, err := client.CreateDispatchCapabilityWithGrants([]types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/continuation"}}, Operations: types.CapabilityScope{Include: []string{"resume"}}, Resources: types.CapabilityScope{Include: []string{abs(sp)}}},
			{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Operations: types.CapabilityScope{Include: []string{"get"}}, Resources: types.CapabilityScope{Include: []string{abs(target)}}},
			{Handlers: types.CapabilityScope{Include: []string{"system/inbox"}}, Operations: types.CapabilityScope{Include: []string{"receive"}}, Resources: types.CapabilityScope{Include: []string{receiveOn}}},
		})
		if err != nil {
			return types.ExecuteResponseData{}, sp, fmt.Errorf("rig cannot be built: narrow the resumer's capability: %w", err)
		}
		req, err := types.ContinuationResumeRequestData{DeliverTo: deliverTo}.ToEntity()
		if err != nil {
			return types.ExecuteResponseData{}, sp, err
		}
		env, _, err := client.SendExecuteWithCap(ctx, "entity://"+peer+"/system/continuation", "resume", req,
			&types.ResourceTarget{Targets: []string{sp}}, capEnt, sig, nil)
		if err != nil {
			return types.ExecuteResponseData{}, sp, err
		}
		rd, err := types.ExecuteResponseDataFromEntity(env.Root)
		return rd, sp, err
	}
	resume := func(arm, inboxCovered string, deliverTo *types.DeliverySpec) (types.ExecuteResponseData, string, error) {
		return resumeAt(arm, abs(inboxCovered), deliverTo, true)
	}

	// ①'s control: no deliver_to — resume answers the dispatch's own response.
	inbox := "system/inbox/validate-rd1-" + n
	rd, sp, err := resume("plain", inbox, nil)
	defer cleanupPath(sp, ctx, client)
	if err != nil {
		return FailCheck("control (no deliver_to): " + err.Error())
	}
	var got entity.Entity
	if rd.Status != 200 || ecf.Decode(rd.Result, &got) != nil || got.Type != resumeMarkerType || !bytes.Equal(got.Data, markerEnt.Data) {
		return FailCheck(fmt.Sprintf("control: resume without deliver_to answered %d %q (result type %q), want 200 with the get's own result, the %s at %s — the row is not driven (R5)", rd.Status, errorCodeOf(rd), got.Type, resumeMarkerType, target))
	}

	// ① deliver_to within the resumer's capability.
	deliverTo := &types.DeliverySpec{URI: "entity://" + peer + "/" + inbox, Operation: "receive"}
	rd, sp, err = resume("within", inbox, deliverTo)
	defer cleanupPath(sp, ctx, client)
	if err != nil {
		return FailCheck("①: " + err.Error())
	}
	if rd.Status < 200 || rd.Status >= 300 {
		return FailCheck(fmt.Sprintf("① resume with deliver_to %s inside the resumer's capability answered %d %q, want 2xx (%s)", deliverTo.URI, rd.Status, errorCodeOf(rd), resumeDeliverRef))
	}
	delivered := ""
	for deadline := time.Now().Add(resumeRowWait); delivered == "" && time.Now().Before(deadline); {
		if entries, _, err := client.TreeListing(ctx, inbox+"/"); err == nil {
			for k := range entries {
				delivered = inbox + "/" + k
				break
			}
		}
		if delivered == "" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if delivered == "" {
		return FailCheck(fmt.Sprintf("① resume answered %d but nothing was delivered under %s within %s — the dispatch carried no deliver_token the inbox accepts (§3.6a; EXTENSION-INBOX §2.3: deliver_to without deliver_token is refused) (%s)", rd.Status, inbox, resumeRowWait, resumeDeliverRef))
	}
	defer cleanupPath(delivered, ctx, client)
	defer cleanupPath(inbox, ctx, client)
	if suspendedStillBound(ctx, client, sp) {
		return FailCheck("① the resume delivered but the suspended entry is still bound")
	}

	// ② deliver_to beyond the resumer's capability.
	inbox2 := "system/inbox/validate-rd1-beyond-" + n
	deliverTo2 := &types.DeliverySpec{URI: "entity://" + peer + "/" + inbox2, Operation: "receive"}
	rd, sp, err = resume("beyond", "system/inbox/validate-rd1-elsewhere-"+n, deliverTo2)
	defer cleanupPath(sp, ctx, client)
	if err != nil {
		return FailCheck("②: " + err.Error())
	}
	if rd.Status != 403 || errorCodeOf(rd) != "scope_exceeds_authority" {
		return FailCheck(fmt.Sprintf("② resume with deliver_to %s beyond the resumer's capability answered %d %q, want 403 scope_exceeds_authority (%s)", deliverTo2.URI, rd.Status, errorCodeOf(rd), resumeDeliverRef))
	}
	if !suspendedStillBound(ctx, client, sp) {
		return FailCheck("② the refused resume consumed the suspended entry (" + resumeDeliverRef + ")")
	}

	// ③ a deliver_to on another peer's inbox — here the harness's — under a
	// capability covering receive on every path (CONTINUATION Am. 1 section 9.1,
	// section 9.6): 400 missing_deliver_token, judged with the request before the
	// entry is read, so a path holding no entry answers it too.
	foreignInbox := "system/inbox/validate-rd1-foreign-" + n
	foreign := &types.DeliverySpec{URI: "entity://" + client.identityPeerIDString() + "/" + foreignInbox, Operation: "receive"}
	rd, sp, err = resumeAt("foreign", "/*/*", foreign, true)
	defer cleanupPath(sp, ctx, client)
	if err != nil {
		return FailCheck("③: " + err.Error())
	}
	if rd.Status != 400 || errorCodeOf(rd) != "missing_deliver_token" {
		return FailCheck(fmt.Sprintf("③ resume with deliver_to %s, another peer's inbox, under a capability covering every path answered %d %q, want 400 missing_deliver_token (%s)", foreign.URI, rd.Status, errorCodeOf(rd), resumeDeliverRef))
	}
	if !suspendedStillBound(ctx, client, sp) {
		return FailCheck("③ the refused resume consumed the suspended entry (" + resumeDeliverRef + ")")
	}
	rd, _, err = resumeAt("foreign-none", "/*/*", foreign, false)
	if err != nil {
		return FailCheck("③ at a path holding no entry: " + err.Error())
	}
	if rd.Status != 400 || errorCodeOf(rd) != "missing_deliver_token" {
		return FailCheck(fmt.Sprintf("③ resume with deliver_to on another peer's inbox at a path holding no entry answered %d %q, want 400 missing_deliver_token, not 404 — the deliver_to is the request's, judged before the entry is read (%s)", rd.Status, errorCodeOf(rd), resumeDeliverRef))
	}
	return PassCheck(fmt.Sprintf("① delivered to %s (%s); ② beyond the resumer → 403 scope_exceeds_authority, the entry still bound; ③ another peer's inbox → 400 missing_deliver_token, the entry still bound, and at a path holding no entry the same; without deliver_to the get's own 200", inbox, delivered))
}

// probeResumePathRequired is §3.7/§3.8's empty effective set.
func probeResumePathRequired(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("continuation_handler_present"); !ok {
		return out
	}
	n := resumeRowNonce()
	sp := resumeSuspendRoot + "rpr-" + n
	target := "system/inbox/validate-rpr-" + n
	params, _ := ecf.Encode(map[string]interface{}{"rpr": n})
	if err := bindSuspended(ctx, client, sp, "system/inbox", "receive", []string{target}, params, "validate-rpr-"+n); err != nil {
		return FailCheck("rig cannot be built: bind the suspended entry: " + err.Error())
	}
	defer cleanupPath(sp, ctx, client)
	defer clearMailbox(ctx, client, target)

	var bad []string
	rd, err := sendResume(ctx, client, map[string]interface{}{}, nil)
	if err != nil {
		return FailCheck("resume with no resource: " + err.Error())
	}
	if rd.Status != 400 || errorCodeOf(rd) != "path_required" {
		bad = append(bad, fmt.Sprintf("resume with no resource answered %d %q, want 400 path_required", rd.Status, errorCodeOf(rd)))
	}
	abandonReq, _ := types.ContinuationAbandonRequestData{}.ToEntity()
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/continuation", client.RemotePeerID()), "abandon", abandonReq, nil)
	if err != nil {
		return FailCheck("abandon with no resource: " + err.Error())
	}
	if ad, _ := types.ExecuteResponseDataFromEntity(env.Root); ad.Status != 400 || errorCodeOf(ad) != "path_required" {
		bad = append(bad, fmt.Sprintf("abandon with no resource answered %d %q, want 400 path_required", ad.Status, errorCodeOf(ad)))
	}
	if !suspendedStillBound(ctx, client, sp) {
		bad = append(bad, "the suspended entry was consumed")
	}
	if len(bad) > 0 {
		return FailCheck(strings.Join(bad, "; ") + " (" + resumePathReqRef + ")")
	}
	rd, err = sendResume(ctx, client, map[string]interface{}{}, []string{sp})
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if rd.Status < 200 || rd.Status >= 300 {
		return FailCheck(fmt.Sprintf("control: resume with the suspended path answered %d %q, want 2xx — the row is not driven", rd.Status, errorCodeOf(rd)))
	}
	return PassCheck("resume and abandon with no resource → 400 path_required, nothing consumed; control with the path dispatched")
}

// probeResumeBounds2Record is RESUME-BOUNDS-2 with system/validate/record as
// the target (-D Am. 5 §10.3). ok is false where the peer does not provide
// record, and the relay form runs.
func probeResumeBounds2Record(ctx context.Context, client *PeerClient) (CheckOutcome, bool) {
	probe, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
	if rd, _, _, err := client.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/%s", client.RemotePeerID(), conformance.PatternRecord), "record", probe, nil); err != nil || rd.Status != 200 {
		return CheckOutcome{}, false
	}
	n := resumeRowNonce()
	empty, _ := ecf.Encode(map[string]interface{}{})
	resume := func(tag string, bounds map[string]interface{}) (*types.BoundsData, string, string) {
		sp := resumeSuspendRoot + tag + "-" + n
		chainID := "validate-" + tag + "-" + n
		if err := bindSuspended(ctx, client, sp, conformance.PatternRecord, "record", nil, empty, chainID); err != nil {
			return nil, chainID, "rig cannot be built: bind the suspended entry: " + err.Error()
		}
		defer cleanupPath(sp, ctx, client)
		rd, err := sendResume(ctx, client, map[string]interface{}{"bounds": bounds}, []string{sp})
		if err != nil {
			return nil, chainID, "resume: " + err.Error()
		}
		if rd.Status != 200 {
			return nil, chainID, fmt.Sprintf("the resume into record answered %d %q, want 200 (%s)", rd.Status, errorCodeOf(rd), resumeBounds2Ref)
		}
		var res entity.Entity
		if err := ecf.Decode(rd.Result, &res); err != nil {
			return nil, chainID, "decode the record's answer: " + err.Error()
		}
		var m struct {
			Bounds *types.BoundsData `cbor:"bounds"`
		}
		if err := ecf.Decode(res.Data, &m); err != nil {
			return nil, chainID, "decode the record's answer: " + err.Error()
		}
		return m.Bounds, chainID, ""
	}

	b, chainID, msg := resume("rb2r", map[string]interface{}{"budget": 7, "chain_id": "validate-rb2r-other"})
	if msg != "" {
		return FailCheck(msg), true
	}
	var bad []string
	switch {
	case b == nil:
		bad = append(bad, "① the target received no bounds")
	default:
		if b.ChainID != chainID {
			bad = append(bad, fmt.Sprintf("① chain_id %q, want the suspended entry's %q (the request carried \"validate-rb2r-other\")", b.ChainID, chainID))
		}
		if b.Budget == nil || *b.Budget != 7 {
			bad = append(bad, fmt.Sprintf("① budget %s, want the request's 7", fmtUintPtr(b.Budget)))
		}
		if b.TTL == nil {
			bad = append(bad, "① no ttl at the target — the absent member took no default (core §5.9)")
		}
	}
	if len(bad) > 0 {
		return FailCheck(strings.Join(bad, "; ") + " (" + resumeBounds2Ref + ", target system/validate/record)"), true
	}
	c, cChain, msg := resume("rb2rc", map[string]interface{}{"budget": 9, "ttl": 41})
	if msg != "" {
		return FailCheck(msg), true
	}
	if c == nil || c.Budget == nil || *c.Budget != 9 || c.ChainID != cChain || c.TTL == nil || *c.TTL != 41 {
		return FailCheck(fmt.Sprintf("② bounds {budget: 9, ttl: 41} reached record as %+v, want budget 9, ttl 41 and chain_id %q — the request's members are not what the target received (%s, target system/validate/record)", c, cChain, resumeBounds2Ref)), true
	}
	return PassCheck(fmt.Sprintf("target system/validate/record: ① bounds {budget: 7, chain_id: other} arrived on the suspended chain %q with budget 7 and a defaulted ttl %s; ② a carried ttl 41 arrived as 41, budget 9", chainID, fmtUintPtr(b.TTL))), true
}
