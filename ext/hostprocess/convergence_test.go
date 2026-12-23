//go:build linux

package hostprocess

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The rows of rust -13-i (G-13i-1, G-13i-2) and the readings both builds now
// share. Each names the mutation that turns it red.

// entry is a literal grant entry over resource for ops, with allowances.
func entry(resource string, a allowances, ops ...string) types.GrantEntry {
	raw, _ := ecf.Encode(a)
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{HandlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{resource}},
		Operations: types.CapabilityScope{Include: ops},
		Allowances: raw,
	}
}

// Core -P DRAFT 3 as Am. 7 18.1 applies it, replacing Am. 5's first-wins
// reading: the authorizing entry is the first passing entry that admits the
// program and, for a terminal, allows one. An entry that passes and starts
// nothing never hides one that starts the program (P-1), whatever the order
// (P-2); a program no entry admits is refused (P-3); and one entry's
// allowances apply whole, so a program from one entry and a terminal from
// another never combine (M5). An entry the check passes over (run only) still
// hands spawn to the next. Mutations: authorize by the first passing entry
// (first-wins) → P-1's second program refused, red; union the allowances of
// every passing entry → the mixed terminal opens, red.
func TestP1_P3_AnEntryThatStartsNothingNeverHidesOneThatDoes(t *testing.T) {
	r := newRig(t)
	ns := HandlerPattern + "/*"
	floor := types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"*"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}
	policy := entry(ns, allowances{Programs: []string{"/bin/true"}}, "run")
	if _, resp := r.run(r.grant(floor, policy), RunParams{IdempotencyKey: "p1", Program: "/bin/true"}); resp.Status != 200 {
		t.Errorf("P-1: the floor first, the policy entry after: run answered %d %s, want 200", resp.Status, code(resp))
	}
	if _, resp := r.run(r.grant(floor), RunParams{IdempotencyKey: "p1c", Program: "/bin/true"}); resp.Status != 403 || code(resp) != "capability_denied" {
		t.Errorf("P-1 control: the floor alone answered %d %s, want 403 capability_denied", resp.Status, code(resp))
	}
	if _, resp := r.run(r.grant(policy, floor), RunParams{IdempotencyKey: "p2", Program: "/bin/true"}); resp.Status != 200 {
		t.Errorf("P-2: the entries reversed answered %d %s, want 200", resp.Status, code(resp))
	}
	if _, resp := r.run(r.grant(floor, policy), RunParams{IdempotencyKey: "p3", Program: "/bin/false"}); resp.Status != 403 || code(resp) != "capability_denied" {
		t.Errorf("P-3: a program no entry admits answered %d %s, want 403 capability_denied", resp.Status, code(resp))
	}
	byOp := r.grant(
		entry(ns, allowances{Programs: []string{"/bin/true"}}, "run"),
		entry(ns, allowances{Programs: []string{"/bin/echo"}}, "spawn", "signal"),
	)
	resp := r.call(byOp, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "op", Program: "/bin/echo", IdleHangupMs: ms(5000)}, TypeSpawn)
	if resp.Status != 200 {
		t.Errorf("an entry the check passes over (run only) did not hand spawn to the next: %d %s", resp.Status, code(resp))
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	tty := &Terminal{Cols: 80, Rows: 24, Term: "dumb"}
	mixed := r.grant(
		entry(ns, allowances{Programs: []string{"/bin/sh"}}, "spawn"),
		entry(ns, allowances{Programs: []string{"/bin/echo"}, Terminal: true}, "spawn", "signal"),
	)
	if resp := r.call(mixed, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "m", Program: "/bin/sh", Terminal: tty, IdleHangupMs: ms(5000)}, TypeSpawn); resp.Status != 403 {
		t.Errorf("M5: a program from one entry and a terminal from another answered %d, want 403", resp.Status)
	}
	later := r.grant(
		entry(ns, allowances{Programs: []string{"/bin/sh"}}, "spawn"),
		entry(ns, allowances{Programs: []string{"/bin/sh"}, Terminal: true}, "spawn", "signal"),
	)
	resp = r.call(later, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "w", Program: "/bin/sh", Terminal: tty, IdleHangupMs: ms(5000)}, TypeSpawn)
	if resp.Status != 200 {
		t.Fatalf("a later entry admitting the program and a terminal answered %d %s, want 200", resp.Status, code(resp))
	}
	var res Result
	_ = fromEntity(resp.Result, &res)
	r.call(later, "signal", HandlerPattern+"/"+res.Record.ID, SignalParams{Signal: "kill"}, TypeSignal)
}

// -P P-9 (M3 on the wire): a holder admits what its delegate admits. The
// holder's second entry, delegated alone (§5.6 covers it by that one parent
// entry), starts X; so does the holder. Under first-wins the holder was
// refused X while its delegate ran it. The chain itself is the core's to
// verify; here each capability is presented as dispatch would hand it over.
func TestP9_AHolderAdmitsWhatItsDelegateAdmits(t *testing.T) {
	r := newRig(t)
	floor := types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"*"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}
	policy := entry(HandlerPattern+"/*", allowances{Programs: []string{"/bin/true"}}, "run")
	if _, resp := r.run(r.grant(policy), RunParams{IdempotencyKey: "delegate", Program: "/bin/true"}); resp.Status != 200 {
		t.Errorf("the delegate (the second entry alone) answered %d %s, want 200", resp.Status, code(resp))
	}
	if _, resp := r.run(r.grant(floor, policy), RunParams{IdempotencyKey: "holder", Program: "/bin/true"}); resp.Status != 200 {
		t.Errorf("the holder answered %d %s, want 200: it must admit what its delegate admits", resp.Status, code(resp))
	}
}

func ms(n uint64) *uint64 { return &n }

// G-13i-2 (§5.4): idle hangup counts a live subscription on the output, not
// input alone. Watched, an idle process keeps running; once nobody watches it
// is hung up, ended_by hangup. Mutation: ignore the probe → hung up while
// watched, red.
func TestG13i2_AWatchedProcessIsNotIdle(t *testing.T) {
	r := newRig(t)
	var watching atomic.Bool
	watching.Store(true)
	var asked atomic.Value
	r.h.SetWatchProbe(func(path string) bool {
		asked.Store(path)
		return watching.Load()
	})
	g := r.grant(literal(false, "/bin/cat"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "idle", Program: "/bin/cat", IdleHangupMs: ms(150)}, TypeSpawn)
	if resp.Status != 200 {
		t.Fatalf("spawn: %d %s", resp.Status, code(resp))
	}
	var res Result
	_ = fromEntity(resp.Result, &res)
	time.Sleep(600 * time.Millisecond)
	if rec, _ := r.h.readRecord(res.Record.ID); rec.Ended() {
		t.Fatalf("a watched process was hung up: %+v", rec)
	}
	want := "/" + string(r.kp.PeerID()) + "/" + outputPrefix(res.Record.ID)
	if p, _ := asked.Load().(string); p != want && p != want+"/0" {
		t.Errorf("the bridge asked about %q, want its output %q", p, want)
	}
	watching.Store(false)
	if rec := r.waitEnded(res.Record.ID); rec.EndedBy != EndedByHangup {
		t.Errorf("unwatched and idle, it ended by %q, want hangup", rec.EndedBy)
	}
}

// §5.1: an ended process's input answers not accepted with its state; signal
// answers its record; never a code no specification defines. An unknown id is
// 404. Mutation: refuse an ended process 409 → red.
func TestAnEndedProcessAnswersItsState(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/bin/cat"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "e", Program: "/bin/cat"}, TypeSpawn)
	var res Result
	_ = fromEntity(resp.Result, &res)
	path := HandlerPattern + "/" + res.Record.ID
	r.call(g, "input", path, InputParams{Seq: 0, Bytes: []byte("a")}, TypeInput)
	r.call(g, "input", path, InputParams{Seq: 1, Close: true}, TypeInput)
	r.waitEnded(res.Record.ID)
	resp = r.call(g, "input", path, InputParams{Seq: 2, Bytes: []byte("b")}, TypeInput)
	var in InputResult
	if resp.Status != 200 || fromEntity(resp.Result, &in) != nil || in.Accepted || in.State != StateExited || in.NextSeq != 2 {
		t.Errorf("input to an ended process answered %d %+v, want 200 not accepted, exited, next_seq 2", resp.Status, in)
	}
	resp = r.call(g, "signal", path, SignalParams{Signal: "terminate"}, TypeSignal)
	var rec Record
	if resp.Status != 200 || fromEntity(resp.Result, &rec) != nil || rec.State != StateExited {
		t.Errorf("signal to an ended process answered %d %+v, want 200 and its record", resp.Status, rec)
	}
	if resp := r.call(g, "input", HandlerPattern+"/"+newID(), InputParams{Seq: 0}, TypeInput); resp.Status != 404 {
		t.Errorf("input to an unknown id answered %d, want 404", resp.Status)
	}
}

// PROC-14 as Am. 5 16.7 replaces it (16.3): a process is reached by the
// grant that covers its path, whoever started it. Another caller's grant over
// host/process/* admits input; a grant whose resource is this process's path
// admits it, and one naming another process's path, or only this one's
// subtree (core §5.4: a subtree pattern does not match its bare prefix), is
// refused by the core. Each caller's seq is its own (15.4). Mutation: put the
// owner rule back in process() → the namespace grant is refused, red.
func TestPROC14_AGrantCoveringThePathReachesAProcess(t *testing.T) {
	r := newRig(t)
	g := r.grant(literal(false, "/bin/cat"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "s", Program: "/bin/cat"}, TypeSpawn)
	var res Result
	_ = fromEntity(resp.Result, &res)
	path := HandlerPattern + "/" + res.Record.ID
	starter, starterID := r.caller, r.callerID
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	r.cs.Put(otherID)
	for _, in := range []InputParams{{Seq: 0, Bytes: []byte("a")}, {Seq: 1, Bytes: []byte("b")}} {
		if resp := r.call(g, "input", path, in, TypeInput); resp.Status != 200 {
			t.Fatalf("the starter's seq %d: %d %s", in.Seq, resp.Status, code(resp))
		}
	}
	r.caller, r.callerID = other, otherID
	accepted := func(what string, resp *handler.Response, next uint64) {
		t.Helper()
		var in InputResult
		_ = fromEntity(resp.Result, &in)
		if resp.Status != 200 || !in.Accepted || in.NextSeq != next {
			t.Errorf("%s: answered %d %s %+v, want accepted, next_seq %d", what, resp.Status, code(resp), in, next)
		}
	}
	accepted("another caller's namespace grant, its seq 0 after the starter's 0 and 1",
		r.call(r.grant(literal(false)), "input", path, InputParams{Seq: 0, Bytes: []byte("w")}, TypeInput), 1)
	for name, res := range map[string]string{"another process's path": HandlerPattern + "/elsewhere", "this process's subtree": path + "/*"} {
		if resp := r.call(r.grant(entry(res, allowances{}, "input")), "input", path, InputParams{Seq: 1, Bytes: []byte("x")}, TypeInput); resp.Status != 403 || code(resp) != "capability_denied" {
			t.Errorf("a grant over %s reached %s: %d %s, want 403 capability_denied", name, path, resp.Status, code(resp))
		}
	}
	accepted("a grant whose resource is the path", r.call(r.grant(entry(path, allowances{}, "input")), "input", path, InputParams{Seq: 1, Bytes: []byte("z")}, TypeInput), 2)
	r.caller, r.callerID = starter, starterID
	r.call(g, "input", path, InputParams{Seq: 2, Close: true}, TypeInput)
	r.waitEnded(res.Record.ID)
	if got := r.output(res.Record.ID); got != "abwz" {
		t.Errorf("output %q, want %q: each caller's seq is its own (15.4)", got, "abwz")
	}
}

// rust -13-i §2: a terminal names cols, rows and term; close does not apply
// to one (§5.3, end-of-file is a byte); run and spawn answer one type whose
// log is always present, and run's output is present and empty for a program
// that wrote nothing. Mutations: default a missing term → red; let close
// reach a terminal → red; omit log when output is inline → red.
func TestTheSharedSurface(t *testing.T) {
	r := newRig(t)
	res, resp := r.run(r.grant(literal(false, "/bin/true")), RunParams{IdempotencyKey: "q", Program: "/bin/true"})
	if resp.Status != 200 || res.Log != "/"+string(r.kp.PeerID())+"/host/process-output/"+res.Record.ID+"/output" || res.Output == nil || len(*res.Output) != 0 {
		t.Errorf("run answered %d, log %q, output %v; want the log and an empty inline output", resp.Status, res.Log, res.Output)
	}
	if resp.Result.Type != TypeResult {
		t.Errorf("run answered type %q, want %q", resp.Result.Type, TypeResult)
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	g := r.grant(literal(true, "/bin/sh"))
	if resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "t0", Program: "/bin/sh", Terminal: &Terminal{Cols: 80, Rows: 24}}, TypeSpawn); resp.Status != 400 {
		t.Errorf("a terminal with no term answered %d, want 400", resp.Status)
	}
	resp = r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "t1", Program: "/bin/sh", Terminal: &Terminal{Cols: 80, Rows: 24, Term: "dumb"}}, TypeSpawn)
	var sp Result
	if resp.Status != 200 || resp.Result.Type != TypeResult || fromEntity(resp.Result, &sp) != nil || sp.Log != "/"+string(r.kp.PeerID())+"/host/process-output/"+sp.Record.ID+"/output" || sp.Output != nil {
		t.Fatalf("spawn answered %d %q %+v, want the record and its log", resp.Status, resp.Result.Type, sp)
	}
	path := HandlerPattern + "/" + sp.Record.ID
	if resp := r.call(g, "input", path, InputParams{Seq: 0, Close: true}, TypeInput); resp.Status != 400 {
		t.Errorf("close on a terminal answered %d, want 400", resp.Status)
	}
	r.call(g, "signal", path, SignalParams{Signal: "kill"}, TypeSignal)
	r.waitEnded(sp.Record.ID)
}

// Core §5.6: host/process declares no constraint keys, so a literal entry
// carrying one is unreadable here and admits nothing; the next entry still
// may. Mutation: match with FindMatchingGrant (no skip) → the constrained
// entry admits, red.
func TestAConstrainedEntryAdmitsNothingHere(t *testing.T) {
	r := newRig(t)
	constrained := literal(false, "/bin/true")
	constrained.Constraints, _ = ecf.Encode(map[string]string{"max_bytes": "1"})
	if _, resp := r.run(r.grant(constrained), RunParams{IdempotencyKey: "c", Program: "/bin/true"}); resp.Status != 403 {
		t.Errorf("an entry carrying a constraint host/process does not declare admitted run: %d", resp.Status)
	}
	if _, resp := r.run(r.grant(constrained, literal(false, "/bin/true")), RunParams{IdempotencyKey: "d", Program: "/bin/true"}); resp.Status != 200 {
		t.Errorf("control: a readable entry after it answered %d %s", resp.Status, code(resp))
	}
}

// PROC-2b as Am. 5 16.7 replaces it: a leaf its holder delegated itself,
// naming one process's path, admits input under a parent of `{*, *, *}`, of
// the namespace, or of the path. The core judges the presented leaf; the
// chain's attenuation is the core's to verify (core §5.5), and a holder of the
// broader grant gains nothing by narrowing it (16.1). Mutation: put
// LiteralChain's walk back in process() → the wildcard and namespace parents
// are refused, red.
func TestPROC2b_ALeafDelegatedUnderABroadParentAdmits(t *testing.T) {
	r := newRig(t)
	owner := r.grant(literal(false, "/bin/cat"))
	resp := r.call(owner, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: "o", Program: "/bin/cat"}, TypeSpawn)
	var started Result
	_ = fromEntity(resp.Result, &started)
	path := HandlerPattern + "/" + started.Record.ID
	abs := "/" + string(r.kp.PeerID()) + "/" + path
	defer r.call(owner, "signal", path, SignalParams{Signal: "kill"}, TypeSignal)

	// W: another identity, granted by this peer.
	w, _ := crypto.Generate()
	wID, _ := w.IdentityEntity()
	r.cs.Put(wID)
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	rootFor := func(e types.GrantEntry) entity.Entity {
		c, err := types.CapabilityTokenData{Grants: []types.GrantEntry{e}, Granter: types.SingleSigGranter(r.identity.ContentHash),
			Grantee: wID.ContentHash, CreatedAt: now - 2000, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leafUnder := func(parent entity.Entity) entity.Entity {
		ph := parent.ContentHash
		c, err := types.CapabilityTokenData{Grants: []types.GrantEntry{entry(abs, allowances{}, "input")},
			Granter: types.SingleSigGranter(wID.ContentHash), Grantee: wID.ContentHash, Parent: &ph,
			CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	asW := func(leaf, parent entity.Entity, seq uint64) *handler.Response {
		p, _ := toEntity(TypeInput, InputParams{Seq: seq, Bytes: []byte("x")})
		hctx := &handler.HandlerContext{
			Store: r.cs, LocationIndex: r.li, LocalPeerID: r.kp.PeerID(), HandlerPattern: HandlerPattern,
			Author: w.PeerID(), AuthorHash: wID.ContentHash, CallerCapability: leaf,
			Included: map[hash.Hash]entity.Entity{parent.ContentHash: parent},
			Resource: &types.ResourceTarget{Targets: []string{path}},
		}
		if refused := r.admit(hctx, "input"); refused != nil {
			return refused
		}
		resp, err := r.h.Handle(context.Background(), &handler.Request{Operation: "input", Params: p, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	wildcard := rootFor(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	})
	for seq, parent := range []entity.Entity{
		wildcard,
		rootFor(entry("/"+string(r.kp.PeerID())+"/"+HandlerPattern+"/*", allowances{}, "input")),
		rootFor(entry(abs, allowances{}, "input")),
	} {
		if resp := asW(leafUnder(parent), parent, uint64(seq)); resp.Status != 200 {
			t.Errorf("parent %d: a leaf naming the process's path, delegated by its holder, answered %d %s, want 200 (Am. 5 16.1)", seq, resp.Status, code(resp))
		}
	}
}
