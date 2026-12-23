//go:build linux

package hostprocess

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rig is a peer with the bridge bound and its own grant installed, and a
// caller the peer has granted.
type rig struct {
	t        *testing.T
	h        *Handler
	cs       store.ContentStore
	li       store.LocationIndex
	kp       crypto.Keypair
	identity entity.Entity
	caller   crypto.Keypair
	callerID entity.Entity
}

func newRig(t *testing.T) *rig {
	t.Helper()
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	cs.Put(identity)
	cs.Put(callerID)
	h := NewHandler(nil)
	if _, err := peer.InstallHandlerGrant(kp, identity, cs, li, HandlerPattern, h.Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	h.Bind(cs, li, kp.PeerID(), identity.ContentHash)
	t.Cleanup(func() { h.endAll() })
	return &rig{t: t, h: h, cs: cs, li: li, kp: kp, identity: identity, caller: caller, callerID: callerID}
}

// grant is a capability the peer grants the caller with these entries.
func (r *rig) grant(entries ...types.GrantEntry) entity.Entity {
	r.t.Helper()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	c, err := types.CapabilityTokenData{Grants: entries, Granter: types.SingleSigGranter(r.identity.ContentHash),
		Grantee: r.callerID.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

// literal is a grant entry naming this extension, every operation, and the
// programs given; terminal sets allowances.terminal.
func literal(terminal bool, programs ...string) types.GrantEntry {
	raw, _ := ecf.Encode(allowances{Programs: programs, Terminal: terminal})
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{HandlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{HandlerPattern + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"run", "spawn", "input", "resize", "signal"}},
		Allowances: raw,
	}
}

func (r *rig) call(capEnt entity.Entity, op, resource string, params any, typ string) *handler.Response {
	r.t.Helper()
	var p entity.Entity
	if params != nil {
		var err error
		if p, err = toEntity(typ, params); err != nil {
			r.t.Fatal(err)
		}
	}
	hctx := &handler.HandlerContext{
		Store: r.cs, LocationIndex: r.li, LocalPeerID: r.kp.PeerID(), HandlerPattern: HandlerPattern,
		Author: r.caller.PeerID(), AuthorHash: r.callerID.ContentHash, CallerCapability: capEnt,
		Resource: &types.ResourceTarget{Targets: []string{resource}},
	}
	if refused := r.admit(hctx, op); refused != nil {
		return refused
	}
	resp, err := r.h.Handle(context.Background(), &handler.Request{Operation: op, Params: p, Context: hctx})
	if err != nil {
		r.t.Fatal(err)
	}
	return resp
}

// admit is what dispatch does before the bridge is reached (core §5.2): the
// presented capability's leaf is checked by check_permission in its
// granter's frame, a request no entry covers is refused 403 by the core, and
// every entry that passes is handed to the handler, in order (-P DRAFT 3). The
// bridge adds nothing to it (Am. 5 16.2). The leaf's chain is the core's to
// verify and is not re-verified here.
func (r *rig) admit(hctx *handler.HandlerContext, op string) *handler.Response {
	r.t.Helper()
	denied := func(msg string) *handler.Response {
		resp, _ := handler.NewErrorResponse(403, "capability_denied", "core (test rig): "+msg)
		return resp
	}
	if hctx.CallerCapability.ContentHash.IsZero() {
		return denied("no capability")
	}
	capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
	if err != nil {
		return denied(err.Error())
	}
	frame, err := capability.ResolveGranterPeerID(capData.Granter, r.cs, r.kp.PeerID())
	if err != nil {
		return denied(err.Error())
	}
	req := types.ExecuteData{Operation: op, Resource: hctx.Resource}
	passing := capability.ScopePassingGrantsForHandler(req, capData, HandlerPattern, r.kp.PeerID(), frame, r.h.Manifest().ConstraintKeys, nil)
	if len(passing) == 0 {
		return denied("no entry covers " + op)
	}
	hctx.MatchingGrant = &passing[0]
	hctx.PassingGrants = passing
	return nil
}

func (r *rig) run(capEnt entity.Entity, p RunParams) (Result, *handler.Response) {
	r.t.Helper()
	if p.TimeoutMs == 0 {
		p.TimeoutMs = 10_000
	}
	resp := r.call(capEnt, "run", HandlerPattern+"/", p, TypeRun)
	var res Result
	if resp.Status == 200 {
		if err := fromEntity(resp.Result, &res); err != nil {
			r.t.Fatal(err)
		}
	}
	return res, resp
}

func code(resp *handler.Response) string {
	e, _ := types.ErrorDataFromEntity(resp.Result)
	return e.Code
}

func stdout(res Result) []byte {
	var b bytes.Buffer
	if res.Output == nil {
		return nil
	}
	for _, it := range *res.Output {
		if it.Channel == ChannelStdout {
			b.Write(it.Bytes)
		}
	}
	return b.Bytes()
}

// PROC-1, PROC-2 (§4.1), PROC-2a as Am. 5 16.7 replaces it: no grant and a
// grant over another prefix are refused run by the core. A wildcard in any
// dimension admits like any covering entry (16.1), and what it starts is its
// allowances: `{*, /*/*, *}` with none is refused run, the same entry with
// programs ["*"] runs (16.4). Mutations: put a literal-naming check back in
// begin → the wildcard arms are refused, red; read allowances from any entry
// but the authorizing one → TestP1_P3_AnEntryThatStartsNothingNeverHidesOneThatDoes, red.
func TestPROC1_2_2a_TheGrantAndItsAllowancesDecide(t *testing.T) {
	r := newRig(t)
	p := RunParams{IdempotencyKey: "k", Program: "/bin/true"}
	with := func(g types.GrantEntry, programs ...string) types.GrantEntry {
		if programs != nil {
			g.Allowances, _ = ecf.Encode(allowances{Programs: programs})
		}
		return g
	}
	scope := func(h, res, op string) types.GrantEntry {
		return types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{h}},
			Resources: types.CapabilityScope{Include: []string{res}}, Operations: types.CapabilityScope{Include: []string{op}}}
	}
	p.IdempotencyKey = "folder"
	if _, resp := r.run(r.grant(with(scope("local/files", "local/files/*", "run"), "/bin/true")), p); resp.Status != 403 || code(resp) != "capability_denied" {
		t.Errorf("a grant over another prefix: run answered %d %s, want 403 capability_denied", resp.Status, code(resp))
	}
	p.IdempotencyKey = "none"
	if _, resp := r.run(entity.Entity{}, p); resp.Status != 403 {
		t.Errorf("no grant: run answered %d, want 403", resp.Status)
	}
	for name, g := range map[string]types.GrantEntry{
		"a wildcard handler":   scope("*", HandlerPattern+"/*", "run"),
		"a wildcard resource":  scope(HandlerPattern, "/*/*", "run"),
		"a wildcard operation": scope(HandlerPattern, HandlerPattern+"/*", "*"),
	} {
		p.IdempotencyKey = name
		if _, resp := r.run(r.grant(with(g, "/bin/true")), p); resp.Status != 200 {
			t.Errorf("%s naming the program: run answered %d %s, want 200 (Am. 5 16.1)", name, resp.Status, code(resp))
		}
	}
	all := scope("*", "/*/*", "*")
	p.IdempotencyKey = "all-none"
	if _, resp := r.run(r.grant(all), p); resp.Status != 403 || code(resp) != "capability_denied" {
		t.Errorf("{*, /*/*, *} with no allowances: run answered %d %s, want 403 capability_denied (16.4)", resp.Status, code(resp))
	}
	p.IdempotencyKey = "all-star"
	if _, resp := r.run(r.grant(with(all, "*")), p); resp.Status != 200 {
		t.Errorf(`{*, /*/*, *} with programs ["*"]: run answered %d %s, want 200 (16.4)`, resp.Status, code(resp))
	}
	p.IdempotencyKey = "control"
	if res, resp := r.run(r.grant(literal(false, "/bin/true")), p); resp.Status != 200 || res.Record.State != StateExited {
		t.Fatalf("control: a host/process grant's run answered %d %s, state %q", resp.Status, code(resp), res.Record.State)
	}
}

// PROC-18 (Am. 2 13.3): a grant naming /bin/sh refuses any other program, and
// one naming none refuses run entirely.
func TestPROC18_AGrantNamesItsPrograms(t *testing.T) {
	r := newRig(t)
	if _, resp := r.run(r.grant(literal(false, "/bin/sh")), RunParams{IdempotencyKey: "a", Program: "/bin/echo"}); resp.Status != 403 {
		t.Errorf("a program the grant does not name: %d, want 403", resp.Status)
	}
	if _, resp := r.run(r.grant(literal(false)), RunParams{IdempotencyKey: "b", Program: "/bin/sh", Args: []string{"-c", "true"}}); resp.Status != 403 {
		t.Errorf("a grant naming no program: %d, want 403", resp.Status)
	}
	if _, resp := r.run(r.grant(literal(false, "/bin/sh")), RunParams{IdempotencyKey: "c", Program: "/bin/sh", Args: []string{"-c", "true"}}); resp.Status != 200 {
		t.Errorf("control: the named program answered %d %s", resp.Status, code(resp))
	}
}

// PROC-3 (Am. 2 13.1): a repeated idempotency_key starts one process and
// answers its record; the key with other parameters is invalid_params.
func TestPROC3_ARepeatedKeyStartsOneProcess(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/bin/echo"))
	a, _ := r.run(g, RunParams{IdempotencyKey: "same", Program: "/bin/echo", Args: []string{"x"}})
	b, resp := r.run(g, RunParams{IdempotencyKey: "same", Program: "/bin/echo", Args: []string{"x"}})
	if resp.Status != 200 || a.Record.ID == "" || a.Record.ID != b.Record.ID {
		t.Fatalf("a repeat answered %d with record %q, the first %q", resp.Status, b.Record.ID, a.Record.ID)
	}
	n := 0
	for _, e := range r.li.List(HandlerPattern + "/") {
		if !strings.Contains(strings.SplitN(e.Path, HandlerPattern+"/", 2)[1], "/") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d records after a repeated key, want 1", n)
	}
	if _, resp := r.run(g, RunParams{IdempotencyKey: "same", Program: "/bin/echo", Args: []string{"y"}}); resp.Status != 400 || code(resp) != "invalid_params" {
		t.Errorf("the key with other args answered %d %s, want 400 invalid_params", resp.Status, code(resp))
	}
}

// PROC-4, PROC-10 (§4.5): the record survives the end with the program's own
// exit code, and the output log is ended with the record as its end record.
func TestPROC4_10_TheRecordEndsWithWhatTheOSReported(t *testing.T) {
	r := newRig(t)
	res, resp := r.run(r.grant(literal(false, "/bin/sh")), RunParams{IdempotencyKey: "x", Program: "/bin/sh", Args: []string{"-c", "echo out; exit 3"}})
	if resp.Status != 200 {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	rec := res.Record
	if rec.State != StateExited || rec.ExitCode == nil || *rec.ExitCode != 3 || rec.EndedBy != EndedByProcess || rec.EndedAt == nil {
		t.Fatalf("record %+v, want exited 3 by the process", rec)
	}
	stored, ok := r.h.readRecord(rec.ID)
	if !ok || stored.State != StateExited {
		t.Fatalf("the stored record is %+v", stored)
	}
	head := r.head(rec.ID)
	if head.State != "ended" || head.End == nil || head.End.ID != rec.ID || head.Current != 0 {
		t.Errorf("the log head is %+v, want ended at page 0 with the record", head)
	}
}

func (r *rig) head(id string) OutputHead {
	r.t.Helper()
	hv, ok := r.li.Get(outputPrefix(id))
	if !ok {
		r.t.Fatal("no output head")
	}
	e, _ := r.cs.Get(hv)
	var head OutputHead
	if err := fromEntity(e, &head); err != nil {
		r.t.Fatal(err)
	}
	return head
}

// PROC-5 (§4.4): a process receives the variables it was given and the host
// account's four, never the peer's own.
func TestPROC5_TheEnvironmentIsDeclared(t *testing.T) {
	t.Setenv("HOSTPROC_PEER_SECRET", "leaked")
	r := newRig(t)
	res, resp := r.run(r.grant(literal(false, "/usr/bin/env")), RunParams{IdempotencyKey: "e", Program: "/usr/bin/env", Env: map[string]string{"GIVEN": "1"}})
	if resp.Status != 200 {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	out := string(stdout(res))
	if strings.Contains(out, "HOSTPROC_PEER_SECRET") {
		t.Error("the peer's own variable reached the process")
	}
	if !strings.Contains(out, "GIVEN=1") || !strings.Contains(out, "PATH=") {
		t.Errorf("the environment was %q, want GIVEN and PATH", out)
	}
	if len(res.Record.EnvNames) != 1 || res.Record.EnvNames[0] != "GIVEN" {
		t.Errorf("env_names %v, want [GIVEN]", res.Record.EnvNames)
	}
}

// PROC-6 (§4.2): a program the OS cannot start is os_refused, never a
// capability denial.
//
// The record of a program that never ran stays starting, ended by the bridge,
// with no exit_code (§4.5: end fields are what the OS reports; R-13h-4's
// interim at both builds). A resend of its key starts nothing and answers the
// record. Mutations: invent an exit code → red; detect a repeat by state
// rather than by key → the resend launches again, red.
func TestPROC6_AnOSRefusalIsNotACapabilityDenial(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/nonexistent/program"))
	_, resp := r.run(g, RunParams{IdempotencyKey: "o", Program: "/nonexistent/program"})
	if resp.Status != 403 || code(resp) != "os_refused" {
		t.Fatalf("answered %d %s, want 403 os_refused", resp.Status, code(resp))
	}
	recs := r.records()
	if len(recs) != 1 {
		t.Fatalf("%d records, want the one written before the start", len(recs))
	}
	rec := recs[0]
	if rec.State != StateStarting || rec.ExitCode != nil || rec.EndedBy != EndedByBridge || rec.EndedAt == nil {
		t.Errorf("record %+v: want starting, ended by the bridge, no exit_code", rec)
	}
	again, resp := r.run(g, RunParams{IdempotencyKey: "o", Program: "/nonexistent/program"})
	if resp.Status != 200 || again.Record.ID != rec.ID {
		t.Errorf("a resend of the key answered %d %s, record %q; want 200 and %q", resp.Status, code(resp), again.Record.ID, rec.ID)
	}
	if n := len(r.records()); n != 1 {
		t.Errorf("%d records after a resend, want 1", n)
	}
}

func (r *rig) records() []Record {
	r.t.Helper()
	var out []Record
	for _, e := range r.li.List(HandlerPattern + "/") {
		rest := strings.SplitN(e.Path, HandlerPattern+"/", 2)[1]
		if strings.Contains(rest, "/") {
			continue
		}
		if rec, ok := r.h.readRecord(rest); ok {
			out = append(out, rec)
		}
	}
	return out
}

// PROC-9 (§5.4): a run past its timeout leaves no process and records
// ended_by timeout.
func TestPROC9_ATimeoutEndsTheProcess(t *testing.T) {
	r := newRig(t)
	start := time.Now()
	res, resp := r.run(r.grant(literal(false, "/bin/sleep")), RunParams{IdempotencyKey: "t", Program: "/bin/sleep", Args: []string{"30"}, TimeoutMs: 200})
	if resp.Status != 200 {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("the run took %s", time.Since(start))
	}
	if res.Record.EndedBy != EndedByTimeout || res.Record.State != StateSignalled {
		t.Errorf("record %+v, want signalled, ended by timeout", res.Record)
	}
}

// PROC-11, PROC-13 (§4.3, §5.2): args reach the program unexpanded by any
// shell, and bytes that are not text arrive byte-identical.
func TestPROC11_13_ArgsAreAVectorAndOutputIsBytes(t *testing.T) {
	r := newRig(t)
	// The argument is text (CBOR's tstr is UTF-8); printf's own octal escapes
	// write the bytes that are not.
	res, resp := r.run(r.grant(literal(false, "/usr/bin/printf")), RunParams{IdempotencyKey: "a", Program: "/usr/bin/printf", Args: []string{`%s|%s|\377\376`, "$HOME", "*"}})
	if resp.Status != 200 {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	if got, want := stdout(res), []byte("$HOME|*|\xff\xfe"); !bytes.Equal(got, want) {
		t.Errorf("output %q, want %q", got, want)
	}
}

// PROC-12 (§5.2): a program that fills its error pipe before writing output
// completes.
func TestPROC12_PipesAreDrainedConcurrently(t *testing.T) {
	r := newRig(t)
	res, resp := r.run(r.grant(literal(false, "/bin/sh")), RunParams{IdempotencyKey: "p", Program: "/bin/sh",
		Args: []string{"-c", "head -c 300000 /dev/zero >&2; echo done"}, TimeoutMs: 5000})
	if resp.Status != 200 || res.Record.EndedBy != EndedByProcess || string(stdout(res)) != "done\n" {
		t.Errorf("answered %d, ended by %q, stdout %q", resp.Status, res.Record.EndedBy, stdout(res))
	}
}

// PROC-15 (§5.3): a repeated seq is applied once. Who may send input is the
// grant's, judged by the core (Am. 5 16.3; PROC-14 is
// TestPROC14_AGrantCoveringThePathReachesAProcess).
func TestPROC15_ARepeatedSeqIsAppliedOnce(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/bin/cat"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "c", Program: "/bin/cat"}, TypeSpawn)
	if resp.Status != 200 {
		t.Fatalf("spawn: %d %s", resp.Status, code(resp))
	}
	var started Result
	_ = fromEntity(resp.Result, &started)
	rec := started.Record
	path := HandlerPattern + "/" + rec.ID
	for _, in := range []InputParams{{Seq: 0, Bytes: []byte("a")}, {Seq: 0, Bytes: []byte("a")}, {Seq: 1, Close: true}} {
		if resp := r.call(g, "input", path, in, TypeInput); resp.Status != 200 {
			t.Fatalf("input %d: %d %s", in.Seq, resp.Status, code(resp))
		}
	}
	rec = r.waitEnded(rec.ID)
	if got := r.output(rec.ID); got != "a" {
		t.Errorf("output %q, want %q: a repeated seq is applied once", got, "a")
	}
}

func (r *rig) waitEnded(id string) Record {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if rec, ok := r.h.readRecord(id); ok && rec.Ended() {
			return rec
		}
	}
	r.t.Fatalf("process %s did not end", id)
	return Record{}
}

func (r *rig) output(id string) string {
	head := r.head(id)
	var b strings.Builder
	if head.Oldest > head.Current {
		return ""
	}
	for n := head.Oldest; n <= head.Current; n++ {
		hv, ok := r.li.Get(outputPrefix(id) + "/" + itoa(n))
		if !ok {
			r.t.Fatalf("page %d missing", n)
		}
		e, _ := r.cs.Get(hv)
		var page OutputPage
		_ = fromEntity(e, &page)
		if page.Page != n {
			r.t.Fatalf("page %d says it is %d", n, page.Page)
		}
		for _, it := range page.Items {
			b.Write(it.Bytes)
		}
	}
	return b.String()
}

// PROC-16 is held: nothing releases a paused log (R-13i-2), so spawn refuses
// retain.overflow pause before any record, as rust's build does. And no
// default pauses: a run that writes past the pipe bound completes.
// Mutations: accept pause → red; default pipes to pause → the run is held
// to its timeout, red.
func TestPROC16_PauseIsRefusedAndNothingPausesByDefault(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/usr/bin/head", "/bin/sh"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "z", Program: "/usr/bin/head",
		Args: []string{"-c", "4000000", "/dev/zero"}, Retain: &Retain{MaxBytes: 64 << 10, Overflow: "pause"}}, TypeSpawn)
	if resp.Status != 400 || code(resp) != "invalid_params" {
		t.Errorf("spawn under pause answered %d %s, want 400 invalid_params", resp.Status, code(resp))
	}
	if n := len(r.records()); n != 0 {
		t.Errorf("%d records after a refused pause, want none", n)
	}
	// A piped spawn past the default bound (4 MiB) runs to its end.
	resp = r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "big", Program: "/bin/sh",
		Args: []string{"-c", "head -c 6000000 /dev/zero; exit 7"}}, TypeSpawn)
	if resp.Status != 200 {
		t.Fatalf("spawn: %d %s", resp.Status, code(resp))
	}
	var res Result
	_ = fromEntity(resp.Result, &res)
	if rec := r.waitEnded(res.Record.ID); rec.ExitCode == nil || *rec.ExitCode != 7 {
		t.Errorf("a piped spawn past the bound ended %+v, want exit 7", rec)
	}
}

// PROC-7 (§5.4, Am. 4 15.6): a peer that restarts reports lost for a process
// it cannot account for, and never for one it stopped in order.
func TestPROC7_ARestartReportsLost(t *testing.T) {
	r := newRig(t)
	rec := Record{ID: newID(), IdempotencyKey: "l", Author: "x", Program: "/bin/cat", Args: []string{}, EnvNames: []string{}, StartedAt: nowMs(), State: StateRunning}
	rec.key = "a/" + rec.ID // under a prefix: a restart finds a record at any depth (Am. 7 18.2)
	if err := r.h.bindRecord(rec); err != nil {
		t.Fatal(err)
	}
	restarted := NewHandler(nil)
	restarted.Bind(r.cs, r.li, r.kp.PeerID(), r.identity.ContentHash)
	got, _ := restarted.readRecord(rec.key)
	if got.State != StateLost {
		t.Errorf("after a restart the record is %q, want lost", got.State)
	}
	// §5.4: nothing is asserted after lost. Mutation: stamp ended_at → red.
	if got.EndedAt != nil || got.EndedBy != "" || got.ExitCode != nil {
		t.Errorf("a lost record asserts an end: %+v", got)
	}

	// Am. 4 15.6: an orderly stop is not lost. A bridge that stops with its
	// peer ends what it holds, records ended_by bridge and ends each log, so
	// a restart finds nothing to call lost. Mutation: Close leaves the
	// process running → the restart marks it lost, red.
	g := r.grant(literal(false, "/bin/cat"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "o", Program: "/bin/cat"}, TypeSpawn)
	var res Result
	_ = fromEntity(resp.Result, &res)
	if err := r.h.Close(); err != nil {
		t.Fatal(err)
	}
	stopped, _ := r.h.readRecord(res.Record.ID)
	if stopped.EndedBy != EndedByBridge || stopped.EndedAt == nil || r.head(res.Record.ID).State != "ended" {
		t.Errorf("an orderly stop recorded %+v, log %q: want ended_by bridge, ended_at, the log ended", stopped, r.head(res.Record.ID).State)
	}
	again := NewHandler(nil)
	again.Bind(r.cs, r.li, r.kp.PeerID(), r.identity.ContentHash)
	if got, _ := again.readRecord(res.Record.ID); got.State == StateLost {
		t.Errorf("a process the bridge stopped in order was called lost after a restart")
	}
}

// A terminal (§1, §5.3): input reaches the shell as typed, and its output is
// one channel.
func TestATerminalRunsAShell(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	r := newRig(t)
	g := r.grant(literal(true, "/bin/sh"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "tty", Program: "/bin/sh",
		Terminal: &Terminal{Cols: 80, Rows: 24, Term: "dumb"}}, TypeSpawn)
	if resp.Status != 200 {
		t.Fatalf("spawn: %d %s", resp.Status, code(resp))
	}
	var started Result
	_ = fromEntity(resp.Result, &started)
	rec := started.Record
	path := HandlerPattern + "/" + rec.ID
	r.call(g, "input", path, InputParams{Seq: 0, Bytes: []byte("echo hi-$((1+1))\nexit 0\n")}, TypeInput)
	rec = r.waitEnded(rec.ID)
	time.Sleep(100 * time.Millisecond)
	if out := r.output(rec.ID); !strings.Contains(out, "hi-2") {
		t.Errorf("terminal output %q, want hi-2", out)
	}
	if noTerm := r.grant(literal(false, "/bin/sh")); r.call(noTerm, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "tty2", Program: "/bin/sh",
		Terminal: &Terminal{Cols: 80, Rows: 24, Term: "dumb"}}, TypeSpawn).Status != 403 {
		t.Error("a grant without allowances.terminal opened a terminal")
	}
}

// PROC-21 (Am. 5 16.2): run's resource is host/process/, the namespace with
// its slash, in either frame. A path under the namespace, which the grant
// covers, is 400 invalid_request; so is a request with no resource, which a
// wildcard grant admits. Mutation: drop startTarget from begin → the process
// path runs, red.
func TestPROC21_RunNamesTheNamespace(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/bin/true"))
	p := RunParams{Program: "/bin/true", TimeoutMs: 5000}
	for i, res := range []string{HandlerPattern + "/", "/" + string(r.kp.PeerID()) + "/" + HandlerPattern + "/"} {
		p.IdempotencyKey = fmt.Sprint("ok", i)
		if resp := r.call(g, "run", res, p, TypeRun); resp.Status != 200 {
			t.Errorf("run at %s answered %d %s, want 200", res, resp.Status, code(resp))
		}
	}
	p.IdempotencyKey = "under"
	if resp := r.call(g, "run", HandlerPattern+"/p1", p, TypeRun); resp.Status != 400 || code(resp) != "invalid_request" {
		t.Errorf("run at a process path answered %d %s, want 400 invalid_request", resp.Status, code(resp))
	}
	raw, _ := ecf.Encode(allowances{Programs: []string{"*"}})
	all := r.grant(types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"*"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}, Allowances: raw})
	p.IdempotencyKey = "elsewhere"
	if resp := r.call(all, "run", "files/x", p, TypeRun); resp.Status != 400 || code(resp) != "invalid_request" {
		t.Errorf("run at another prefix answered %d %s, want 400 invalid_request", resp.Status, code(resp))
	}
	pe, _ := toEntity(TypeRun, RunParams{IdempotencyKey: "absent", Program: "/bin/true", TimeoutMs: 5000})
	hctx := &handler.HandlerContext{Store: r.cs, LocationIndex: r.li, LocalPeerID: r.kp.PeerID(), HandlerPattern: HandlerPattern,
		Author: r.caller.PeerID(), AuthorHash: r.callerID.ContentHash, CallerCapability: all}
	matched := types.GrantEntry{Allowances: raw}
	hctx.MatchingGrant = &matched
	if resp, _ := r.h.Handle(context.Background(), &handler.Request{Operation: "run", Params: pe, Context: hctx}); resp.Status != 400 || code(resp) != "invalid_request" {
		t.Errorf("run with no resource answered %d %s, want 400 invalid_request", resp.Status, code(resp))
	}
}
