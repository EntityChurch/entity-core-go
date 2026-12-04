package validate

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The carried-admission rows drive EXTENSION-INBOX §3.2a step 5: a carried
// request deposited in an inbox is verified as the core verifies a carried
// request, its own expires_at and once included (core §4.2a, §4.2b). go
// skipped all three of the structure, deadline and once steps until
// 2026-11-16 (G-16b-2).
//
// Every refusal here comes before the carried request's handler runs, and
// INBOX 5.13 §3.2a step 5 makes it a response: delivered once, by the
// request's deliver_to, as a system/inbox/delivery carrying its status and
// error. So a refusal row holds the peer to both: the carried tree:put did not
// run (its path stays unbound), and exactly one delivery with the refusal's
// status and code reached the row's own results inbox. The deposited-then-
// direct once row reads its 409 on the author's own session instead.
//
// Carried admission is optional. A positive control decides whether these
// rows apply: a valid carried tree:put is deposited first, and only if its
// path is then bound do the negative rows run. Otherwise each reads NOT
// APPLICABLE, as a WARN naming the control's evidence, never a PASS. The
// declaration cannot decide it: carried_horizon_ms is optional even where
// admission is built. RequireCarriedAdmission turns NOT APPLICABLE into a
// FAIL, for a peer known to build it, so a harness that breaks the control
// cannot report a clean run there.

const catInboxCarried = "inbox_carried_admission"

// RequireCarriedAdmission makes a control that does not execute a FAIL rather
// than NOT APPLICABLE (validate-peer -require-carried-admission).
var RequireCarriedAdmission bool

const (
	rowCarriedControl     = "inbox_carried_control_a_valid_carried_put_executes"
	rowCarriedNoDeadline  = "inbox_carried_no_inner_expires_at_is_not_executed"
	rowCarriedInnerPassed = "inbox_carried_inner_expires_at_passed_is_not_executed"
	rowCarriedOnceDepDir  = "inbox_carried_once_deposited_then_direct_is_409"
	rowCarriedOnceDirDep  = "inbox_carried_once_direct_then_deposited_is_not_executed"
)

func runInboxCarriedAdmission(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catInboxCarried)
	r.Declare(rowCarriedControl, "EXTENSION-INBOX §3.2a step 5 with ENTITY-CORE-PROTOCOL §4.2a, §4.2b — a live carried tree:put, its own expires_at ahead, deposited by receive → the put executes. The control: it decides whether the rows below apply")
	r.Declare(rowCarriedNoDeadline, "EXTENSION-INBOX §3.2a step 5 with ENTITY-CORE-PROTOCOL §4.2a, §4.2b — a live wrapper whose carried EXECUTE has no expires_at (§2.4: it carries its own; §4.2a: an unprotected request without one is 400) → not executed, and 400 invalid_request delivered once to its deliver_to (INBOX 5.13)")
	r.Declare(rowCarriedInnerPassed, "EXTENSION-INBOX §3.2a step 5 with ENTITY-CORE-PROTOCOL §4.2a, §4.2b — a live wrapper whose carried EXECUTE's own expires_at has passed → not executed, and 403 request_expired delivered once to its deliver_to (INBOX 5.13)")
	r.Declare(rowCarriedOnceDepDir, "EXTENSION-INBOX §3.2a step 5 with ENTITY-CORE-PROTOCOL §4.2a, §4.2b — a once request deposited carried and executed, then sent by its author directly → 409 duplicate_request_id, and not executed")
	r.Declare(rowCarriedOnceDirDep, "EXTENSION-INBOX §3.2a step 5 with ENTITY-CORE-PROTOCOL §4.2a, §4.2b — a once request sent directly and executed, its binding then removed, then deposited carried → not executed (the binding stays removed), and 409 duplicate_request_id delivered once to its deliver_to (INBOX 5.13)")

	a, setupErr := newCarriedParty(client.Addr())
	if setupErr == nil {
		defer a.rs.close()
	}
	fixture := func() (CheckOutcome, bool) {
		if setupErr != nil {
			return FailCheck("author session: " + setupErr.Error()), false
		}
		return CheckOutcome{}, true
	}
	ahead := func() *uint64 { e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs; return &e }

	// applicable is set by the control; nil until it has run.
	var applicable *bool
	var controlEvidence string
	notApplicable := func() (CheckOutcome, bool) {
		if applicable == nil || !*applicable {
			msg := "NOT APPLICABLE: this peer did not execute a valid carried request (" + controlEvidence + "), so it does not build carried admission"
			if RequireCarriedAdmission {
				return FailCheck(msg + " — and -require-carried-admission says it does"), true
			}
			return WarnCheck(msg), true
		}
		return CheckOutcome{}, false
	}

	r.Run(rowCarriedControl, func() CheckOutcome {
		if out, ok := fixture(); !ok {
			f := false
			applicable, controlEvidence = &f, "no author session"
			return out
		}
		path := carriedPath(a, "control")
		st, code, err := a.deposit(a.putRequest(path, carriedInbox("control"), ahead(), nil))
		if err != nil {
			f := false
			applicable, controlEvidence = &f, "deposit: "+err.Error()
			if RequireCarriedAdmission {
				return FailCheck(controlEvidence)
			}
			return WarnCheck("NOT APPLICABLE: " + controlEvidence)
		}
		bound, berr := a.boundWithin(path, 2*time.Second)
		ok := berr == nil && bound
		applicable = &ok
		controlEvidence = fmt.Sprintf("receive answered %d/%q; the carried put's path bound=%v", st, code, bound)
		if berr != nil {
			controlEvidence += " (" + berr.Error() + ")"
		}
		if !ok {
			out, _ := notApplicable()
			return out
		}
		return PassCheck(controlEvidence)
	})

	r.Run(rowCarriedNoDeadline, func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		if out, na := notApplicable(); na {
			return out
		}
		path, inbox := carriedPath(a, "no-deadline"), carriedInbox("no-deadline")
		return a.depositRefused(path, inbox, 400, "invalid_request", a.putRequest(path, inbox, nil, nil))
	})

	r.Run(rowCarriedInnerPassed, func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		if out, na := notApplicable(); na {
			return out
		}
		past := capability.FreshnessNow() - 2*capability.MaxSkewMs
		path, inbox := carriedPath(a, "inner-passed"), carriedInbox("inner-passed")
		return a.depositRefused(path, inbox, 403, "request_expired", a.putRequest(path, inbox, &past, nil))
	})

	// onceExpiry is a once lifetime the peer accepts: inside its declared
	// once_max_ms (§4.2b item 4).
	onceExpiry := func() (uint64, *uint64) {
		decl := a.hello.Hello.OnceMaxMs
		life := uint64(3_000)
		if decl != nil && *decl < 2*life {
			life = *decl / 2
		}
		return capability.FreshnessNow() + life, decl
	}
	// onceReady waits out §4.2b item 5's quiet period with a probe that has
	// no effect beyond its own record: a once tree:get, bounded by what the
	// hello declares.
	onceReady := func() error {
		var skew uint64
		if a.hello.Hello.SkewMs != nil {
			skew = *a.hello.Hello.SkewMs
		}
		decl := a.hello.Hello.OnceMaxMs
		deadline := time.Now().Add(time.Duration(*decl+3*skew)*time.Millisecond + 2*time.Second)
		for {
			exp, _ := onceExpiry()
			yes := true
			env, err := a.requestWith(a.token, a.included, func(d *types.ExecuteData) { d.ExpiresAt, d.Once = &exp, &yes })
			if err != nil {
				return err
			}
			st, code, err := sendCarried(a.rs, env)
			if err != nil {
				return err
			}
			if st == 200 || st == 404 {
				return nil
			}
			if st != 503 || code != "once_record_full" || time.Now().After(deadline) {
				return fmt.Errorf("a once probe answered %d/%q (once_max_ms %d, skew_ms %d)", st, code, *decl, skew)
			}
			time.Sleep(time.Second)
		}
	}
	onceFixture := func() (CheckOutcome, bool) {
		if a.hello.Hello.OnceMaxMs == nil {
			msg := "NOT APPLICABLE: the peer builds carried admission but its hello declares no once_max_ms, so it offers no once (§4.2b item 7)"
			if RequireCarriedAdmission {
				return FailCheck(msg + " — the gate starts it with --once-max-ms"), false
			}
			return WarnCheck(msg), false
		}
		if err := onceReady(); err != nil {
			return FailCheck(err.Error()), false
		}
		return CheckOutcome{}, true
	}

	r.Run(rowCarriedOnceDepDir, func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		if out, na := notApplicable(); na {
			return out
		}
		if out, ok := onceFixture(); !ok {
			return out
		}
		exp, _ := onceExpiry()
		yes := true
		path := carriedPath(a, "once-dep-dir")
		req := a.putRequest(path, carriedInbox("once-dep-dir"), &exp, &yes)
		if _, _, err := a.deposit(req); err != nil {
			return FailCheck("deposit: " + err.Error())
		}
		if bound, err := a.boundWithin(path, 2*time.Second); err != nil || !bound {
			return FailCheck(fmt.Sprintf("the deposited once put did not execute (bound=%v, %v); the control did, so the deposit's once request was refused", bound, err))
		}
		if st, err := a.remove(path); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("removing the binding answered %d (%v)", st, err))
		}
		env, err := req()
		if err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := sendCarried(a.rs, env)
		if err != nil {
			return FailCheck(err.Error())
		}
		bound, berr := a.boundWithin(path, 0)
		if st != 409 || code != "duplicate_request_id" {
			return FailCheck(fmt.Sprintf("the same once request sent directly after its deposit ran answered %d/%q, want 409 duplicate_request_id (bound=%v)", st, code, bound))
		}
		if berr != nil || bound {
			return FailCheck(fmt.Sprintf("409, but the path is bound again (%v): the request ran twice", berr))
		}
		return PassCheck("deposited and executed, then 409 duplicate_request_id directly, and not executed again")
	})

	r.Run(rowCarriedOnceDirDep, func() CheckOutcome {
		if out, ok := fixture(); !ok {
			return out
		}
		if out, na := notApplicable(); na {
			return out
		}
		if out, ok := onceFixture(); !ok {
			return out
		}
		exp, _ := onceExpiry()
		yes := true
		path, inbox := carriedPath(a, "once-dir-dep"), carriedInbox("once-dir-dep")
		req := a.putRequest(path, inbox, &exp, &yes)
		env, err := req()
		if err != nil {
			return FailCheck(err.Error())
		}
		// It names deliver_to, so it is answered 202 and its result goes there.
		if st, code, err := sendCarried(a.rs, env); err != nil || (st != 200 && st != 202) {
			return FailCheck(fmt.Sprintf("the once put sent directly answered %d/%q (%v), want 200 or 202", st, code, err))
		}
		if bound, err := a.boundWithin(path, 2*time.Second); err != nil || !bound {
			return FailCheck(fmt.Sprintf("the once put sent directly did not execute (bound=%v, %v)", bound, err))
		}
		if st, err := a.remove(path); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("removing the binding answered %d (%v)", st, err))
		}
		return a.depositRefused(path, inbox, 409, "duplicate_request_id", req)
	})

	return r.Results()
}

// carriedInbox is a fresh results inbox for one row, under carriedResultsInbox.
func carriedInbox(row string) string {
	return carriedResultsInbox + "/" + row + "-" + protocol.NewRequestID()
}

// carriedPath is a fresh path at the target for one row.
func carriedPath(a *carriedParty, row string) string {
	return fmt.Sprintf("/%s/test/inbox-carried/%s-%s", a.peer, row, protocol.NewRequestID())
}

// putRequest returns a builder for one signed carried EXECUTE: a tree:put at
// path, authored by a under its own grant, delivering its result to a's
// inbox at the target (its own row's, under carriedResultsInbox). Calling it
// again returns the same bytes, so a once
// request can be presented twice.
func (a *carriedParty) putRequest(path, inbox string, expiresAt *uint64, once *bool) func() (entity.Envelope, error) {
	var built *entity.Envelope
	return func() (entity.Envelope, error) {
		if built != nil {
			return *built, nil
		}
		payload, err := entity.NewEntity("test/inbox-carried", cbor.RawMessage([]byte{0xA1, 0x01, 0x01}))
		if err != nil {
			return entity.Envelope{}, err
		}
		params, res, err := tree.CreatePutRequest(path, &payload)
		if err != nil {
			return entity.Envelope{}, err
		}
		tok, tsig, err := a.resultDeliverToken()
		if err != nil {
			return entity.Envelope{}, err
		}
		env, err := a.execute("system/tree", "put", params, res, func(d *types.ExecuteData) {
			d.ExpiresAt, d.Once = expiresAt, once
			d.DeliverTo = &types.DeliverySpec{URI: "entity://" + string(a.peer) + "/" + inbox, Operation: "receive"}
			d.DeliverToken = tok.ContentHash
		})
		if err != nil {
			return entity.Envelope{}, err
		}
		env.Included[tok.ContentHash], env.Included[tsig.ContentHash] = tok, tsig
		built = &env
		return env, nil
	}
}

const carriedResultsInbox = "system/inbox/validator-carried-results"

// resultDeliverToken is the token the target presents to deliver a carried
// request's result to the author's inbox at the target. By the inbox-owner
// rule it is a child of a token rooted there: a's own grant from the target,
// narrowed to receive on that one inbox and delegated to the target.
func (a *carriedParty) resultDeliverToken() (entity.Entity, entity.Entity, error) {
	now := capability.FreshnessNow()
	exp := now + 5*60_000
	parent := a.token.ContentHash
	tok, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + string(a.peer) + "/" + carriedResultsInbox + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}},
		Granter:   types.SingleSigGranter(a.id.ContentHash),
		Grantee:   a.hello.Identity.ContentHash,
		Parent:    &parent,
		CreatedAt: now,
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := signEntity(tok.ContentHash, a.kp, a.id)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	return tok, sig, nil
}

// execute is requestWith for any handler and operation.
func (a *carriedParty) execute(handlerPath, op string, params entity.Entity, res *types.ResourceTarget, mutate func(*types.ExecuteData)) (entity.Envelope, error) {
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	d := types.ExecuteData{
		RequestID: protocol.NewRequestID(), URI: "entity://" + string(a.peer) + "/" + handlerPath, Operation: op,
		Params: cbor.RawMessage(raw), Resource: res, Author: a.id.ContentHash, Capability: a.token.ContentHash,
		Audience: string(a.peer),
	}
	mutate(&d)
	body, err := ecf.Encode(d)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(body))
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(exec.ContentHash, a.kp, a.id)
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range a.included {
		inc[h] = e
	}
	inc[a.id.ContentHash] = a.id
	inc[a.token.ContentHash] = a.token
	inc[sig.ContentHash] = sig
	return entity.NewEnvelope(exec, inc), nil
}

// deposit wraps the carried EXECUTE in a system/inbox/carried a signs, with a
// live wrapper deadline (§2.4), and delivers it by receive to an inbox at the
// target, on a's own session. It builds the wrapper itself rather than with
// relay.WrapCarried, which refuses the malformed requests these rows need.
func (a *carriedParty) deposit(build func() (entity.Envelope, error)) (uint, string, error) {
	inner, err := build()
	if err != nil {
		return 0, "", err
	}
	wrapperExp := capability.FreshnessNow() + 60_000
	carried, err := types.InboxCarriedData{Audience: string(a.peer), ExpiresAt: wrapperExp, Request: inner.Root.ContentHash}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	csig, err := signEntity(carried.ContentHash, a.kp, a.id)
	if err != nil {
		return 0, "", err
	}
	inboxPath := "/" + string(a.peer) + "/system/inbox/validator-carried"
	recv, err := a.execute("system/inbox/validator-carried", "receive", carried,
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
	recv.Included[csig.ContentHash] = csig
	return sendCarried(a.rs, recv)
}

// depositRefused deposits the request and holds the peer to INBOX 5.13 §3.2a
// step 5: the carried put did not run (path stays unbound), and exactly one
// system/inbox/delivery with the refusal's status and code reached inbox.
func (a *carriedParty) depositRefused(path, inbox string, wantSt uint, wantCode string, build func() (entity.Envelope, error)) CheckOutcome {
	st, code, err := a.deposit(build)
	if err != nil {
		return FailCheck("deposit: " + err.Error())
	}
	bound, err := a.boundWithin(path, time.Second)
	if err != nil {
		return FailCheck(err.Error())
	}
	if bound {
		return FailCheck(fmt.Sprintf("receive answered %d/%q, and the carried put EXECUTED: its path is bound", st, code))
	}
	all, err := a.deliveriesWithin(inbox, 2*time.Second)
	if err != nil {
		return FailCheck(err.Error())
	}
	// Only refusals count: a row that sends the same request directly first
	// (once, direct then deposited) also gets that run's own 200 result here.
	var dl []carriedDelivery
	for _, d := range all {
		if d.status >= 400 {
			dl = append(dl, d)
		}
	}
	if len(dl) != 1 {
		return FailCheck(fmt.Sprintf("not executed, but %d refusal deliveries reached deliver_to, want exactly one carrying %d %s (INBOX 5.13 §3.2a step 5: a refusal is a response)", len(dl), wantSt, wantCode))
	}
	if dl[0].status != wantSt || dl[0].code != wantCode {
		return FailCheck(fmt.Sprintf("not executed; the delivery at deliver_to carries %d/%q, want %d %s", dl[0].status, dl[0].code, wantSt, wantCode))
	}
	return PassCheck(fmt.Sprintf("not executed, and its refusal %d %s was delivered once to deliver_to", wantSt, wantCode))
}

type carriedDelivery struct {
	status uint
	code   string
}

// deliveriesWithin lists the system/inbox/delivery messages in inbox at the
// target, polling until a refusal (status ≥ 400) is among them or wait has
// passed.
func (a *carriedParty) deliveriesWithin(inbox string, wait time.Duration) ([]carriedDelivery, error) {
	deadline := time.Now().Add(wait)
	abs := "/" + string(a.peer) + "/" + inbox
	for {
		params, res, err := tree.CreateGetRequest(abs+"/", "")
		if err != nil {
			return nil, err
		}
		env, err := a.execute("system/tree", "get", params, res, func(d *types.ExecuteData) {
			e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
			d.ExpiresAt = &e
		})
		if err != nil {
			return nil, err
		}
		if err := a.rs.sendFrame(env); err != nil {
			return nil, err
		}
		_ = a.rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := a.rs.readEnvelope()
		if err != nil {
			return nil, err
		}
		st, _, rd, err := extractStatusAndCode(resp)
		if err != nil {
			return nil, err
		}
		var out []carriedDelivery
		if st == 200 {
			var le entity.Entity
			if err := ecf.Decode(rd.Result, &le); err != nil {
				return nil, err
			}
			listing, err := types.ListingDataFromEntity(le)
			if err != nil {
				return nil, err
			}
			for name := range listing.Entries {
				ent, err := a.getEntity(abs + "/" + name)
				if err != nil || ent.Type != types.TypeInboxDelivery {
					continue
				}
				dd, err := types.InboxDeliveryDataFromEntity(ent)
				if err != nil {
					continue
				}
				cd := carriedDelivery{status: dd.Status}
				var ee entity.Entity
				var ed types.ErrorData
				if ecf.Decode(dd.Result, &ee) == nil && ecf.Decode(ee.Data, &ed) == nil {
					cd.code = ed.Code
				}
				out = append(out, cd)
			}
		}
		refused := false
		for _, d := range out {
			refused = refused || d.status >= 400
		}
		if refused || !time.Now().Before(deadline) {
			return out, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// getEntity reads the entity bound at path at the target.
func (a *carriedParty) getEntity(path string) (entity.Entity, error) {
	params, res, err := tree.CreateGetRequest(path, "entity")
	if err != nil {
		return entity.Entity{}, err
	}
	env, err := a.execute("system/tree", "get", params, res, func(d *types.ExecuteData) {
		e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		d.ExpiresAt = &e
	})
	if err != nil {
		return entity.Entity{}, err
	}
	if err := a.rs.sendFrame(env); err != nil {
		return entity.Entity{}, err
	}
	_ = a.rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := a.rs.readEnvelope()
	if err != nil {
		return entity.Entity{}, err
	}
	st, code, rd, err := extractStatusAndCode(resp)
	if err != nil {
		return entity.Entity{}, err
	}
	if st != 200 {
		return entity.Entity{}, fmt.Errorf("tree:get %s answered %d/%q", path, st, code)
	}
	var ent entity.Entity
	if err := ecf.Decode(rd.Result, &ent); err != nil {
		return entity.Entity{}, err
	}
	return ent, nil
}

// boundWithin reports whether path is bound at the target, polling until it
// is or wait has passed.
func (a *carriedParty) boundWithin(path string, wait time.Duration) (bool, error) {
	deadline := time.Now().Add(wait)
	for {
		params, res, err := tree.CreateGetRequest(path, "entity")
		if err != nil {
			return false, err
		}
		env, err := a.execute("system/tree", "get", params, res, func(d *types.ExecuteData) {
			e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
			d.ExpiresAt = &e
		})
		if err != nil {
			return false, err
		}
		st, code, err := sendCarried(a.rs, env)
		if err != nil {
			return false, err
		}
		switch {
		case st == 200:
			return true, nil
		case st != 404:
			return false, fmt.Errorf("tree:get %s answered %d/%q", path, st, code)
		case !time.Now().Before(deadline):
			return false, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// remove unbinds path at the target (a tree:put carrying no entity).
func (a *carriedParty) remove(path string) (uint, error) {
	params, res, err := tree.CreatePutRequest(path, nil)
	if err != nil {
		return 0, err
	}
	env, err := a.execute("system/tree", "put", params, res, func(d *types.ExecuteData) {
		e := capability.FreshnessNow() + protocol.DefaultRequestLifetimeMs
		d.ExpiresAt = &e
	})
	if err != nil {
		return 0, err
	}
	st, _, err := sendCarried(a.rs, env)
	return st, err
}
