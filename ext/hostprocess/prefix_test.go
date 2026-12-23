//go:build linux

package hostprocess

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Am. 7 18.2 and Am. 8 19.1-19.2: run and spawn name a prefix, the record is
// created beneath it, its output sits under host/process-output/, and no
// path is both a record and a prefix. Mutations: accept a resource not
// ending in "/" → PROC-21 red; skip the record-ancestor check → PROC-23 red;
// drop the prefix from the idempotency compare → PROC-24 red; write the log
// under the record → PROC-25's "no subtree" arm red.

func underPrefix(prefix string, ops ...string) types.GrantEntry {
	return entry(HandlerPattern+"/"+prefix+"*", allowances{Programs: []string{"/bin/true", "/bin/cat"}}, ops...)
}

// PROC-21 (replaced): run's resource is a prefix; one naming a/ creates the
// record under a/.
func TestPROC21_RunNamesAPrefix(t *testing.T) {
	r := newRig(t)
	g := r.grant(entry(HandlerPattern+"/*", allowances{Programs: []string{"/bin/true"}}, "run"))
	raw, _ := ecf.Encode(allowances{Programs: []string{"/bin/true"}})
	wide := r.grant(types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"*"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}, Allowances: raw})
	for i, res := range []string{HandlerPattern + "/a", "files/"} {
		p := RunParams{IdempotencyKey: "bad" + itoa(uint64(i)), Program: "/bin/true", TimeoutMs: 5000}
		if resp := r.call(wide, "run", res, p, TypeRun); resp.Status != 400 || code(resp) != "invalid_request" {
			t.Errorf("run at %q answered %d %s, want 400 invalid_request", res, resp.Status, code(resp))
		}
	}
	resp := r.call(g, "run", HandlerPattern+"/a/", RunParams{IdempotencyKey: "a", Program: "/bin/true", TimeoutMs: 5000}, TypeRun)
	var res Result
	if resp.Status != 200 || fromEntity(resp.Result, &res) != nil {
		t.Fatalf("run at host/process/a/: %d %s", resp.Status, code(resp))
	}
	if _, ok := r.h.readRecord("a/" + res.Record.ID); !ok {
		t.Errorf("the record is not at host/process/a/%s", res.Record.ID)
	}
	if want := "/" + string(r.kp.PeerID()) + "/" + OutputPattern + "/a/" + res.Record.ID + "/output"; res.Log != want {
		t.Errorf("log %q, want %q", res.Log, want)
	}
}

// PROC-22: a grant over host/process/a/* starts under a/ and drives what it
// started; it starts nothing at host/process/ or b/, and drives nothing
// under b/.
func TestPROC22_AGrantOverAPrefixIsThatPrefixsProcesses(t *testing.T) {
	r := newRig(t)
	mine := r.grant(underPrefix("a/", "spawn", "input", "signal"))
	resp := r.call(mine, "spawn", HandlerPattern+"/a/", SpawnParams{IdempotencyKey: "s", Program: "/bin/cat", IdleHangupMs: ms(5000)}, TypeSpawn)
	var sp Result
	if resp.Status != 200 || fromEntity(resp.Result, &sp) != nil {
		t.Fatalf("spawn under a/: %d %s, want 200", resp.Status, code(resp))
	}
	defer r.call(mine, "signal", HandlerPattern+"/a/"+sp.Record.ID, SignalParams{Signal: "kill"}, TypeSignal)
	if resp := r.call(mine, "input", HandlerPattern+"/a/"+sp.Record.ID, InputParams{Seq: 0, Bytes: []byte("x")}, TypeInput); resp.Status != 200 {
		t.Errorf("input to its own process answered %d %s, want 200", resp.Status, code(resp))
	}
	for _, at := range []string{HandlerPattern + "/", HandlerPattern + "/b/"} {
		if resp := r.call(mine, "spawn", at, SpawnParams{IdempotencyKey: "x" + at, Program: "/bin/cat", IdleHangupMs: ms(5000)}, TypeSpawn); resp.Status != 403 || code(resp) != "capability_denied" {
			t.Errorf("spawn at %s answered %d %s, want 403 capability_denied", at, resp.Status, code(resp))
		}
	}
	other := r.grant(underPrefix("b/", "spawn", "signal"))
	resp = r.call(other, "spawn", HandlerPattern+"/b/", SpawnParams{IdempotencyKey: "o", Program: "/bin/cat", IdleHangupMs: ms(5000)}, TypeSpawn)
	var ob Result
	if resp.Status != 200 || fromEntity(resp.Result, &ob) != nil {
		t.Fatalf("spawn under b/: %d %s", resp.Status, code(resp))
	}
	defer r.call(other, "signal", HandlerPattern+"/b/"+ob.Record.ID, SignalParams{Signal: "kill"}, TypeSignal)
	if resp := r.call(mine, "input", HandlerPattern+"/b/"+ob.Record.ID, InputParams{Seq: 0, Bytes: []byte("x")}, TypeInput); resp.Status != 403 {
		t.Errorf("input to a process under b/ answered %d, want 403", resp.Status)
	}
}

// PROC-23: a prefix that is, or lies under, a record's path is 400
// invalid_request, both at the record and below it.
func TestPROC23_APrefixUnderARecordIsRefused(t *testing.T) {
	r := newRig(t)
	g := r.grant(entry(HandlerPattern+"/*", allowances{Programs: []string{"/bin/true"}}, "run"))
	resp := r.call(g, "run", HandlerPattern+"/a/", RunParams{IdempotencyKey: "first", Program: "/bin/true", TimeoutMs: 5000}, TypeRun)
	var res Result
	if resp.Status != 200 || fromEntity(resp.Result, &res) != nil {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	for i, under := range []string{"a/" + res.Record.ID + "/", "a/" + res.Record.ID + "/deeper/"} {
		p := RunParams{IdempotencyKey: "under" + itoa(uint64(i)), Program: "/bin/true", TimeoutMs: 5000}
		if resp := r.call(g, "run", HandlerPattern+"/"+under, p, TypeRun); resp.Status != 400 || code(resp) != "invalid_request" {
			t.Errorf("run under the record (%s) answered %d %s, want 400 invalid_request", under, resp.Status, code(resp))
		}
	}
	if resp := r.call(g, "run", HandlerPattern+"/a/sibling/", RunParams{IdempotencyKey: "sib", Program: "/bin/true", TimeoutMs: 5000}, TypeRun); resp.Status != 200 {
		t.Errorf("control: a prefix beside the record answered %d %s, want 200", resp.Status, code(resp))
	}
}

// PROC-24: a repeated idempotency_key naming another prefix is 400
// invalid_params; naming the same prefix answers the record it caused.
func TestPROC24_ARepeatedKeyComparesThePrefix(t *testing.T) {
	r := newRig(t)
	g := r.grant(entry(HandlerPattern+"/*", allowances{Programs: []string{"/bin/true"}}, "run"))
	p := RunParams{IdempotencyKey: "k", Program: "/bin/true", TimeoutMs: 5000}
	first := r.call(g, "run", HandlerPattern+"/a/", p, TypeRun)
	var a Result
	if first.Status != 200 || fromEntity(first.Result, &a) != nil {
		t.Fatalf("run: %d %s", first.Status, code(first))
	}
	if resp := r.call(g, "run", HandlerPattern+"/b/", p, TypeRun); resp.Status != 400 || code(resp) != "invalid_params" {
		t.Errorf("the key repeated under another prefix answered %d %s, want 400 invalid_params", resp.Status, code(resp))
	}
	again := r.call(g, "run", HandlerPattern+"/a/", p, TypeRun)
	var b Result
	if again.Status != 200 || fromEntity(again.Result, &b) != nil || b.Record.ID != a.Record.ID {
		t.Errorf("the key repeated under the same prefix answered %d, record %s; want the record it caused, %s", again.Status, b.Record.ID, a.Record.ID)
	}
}

// PROC-25 at the bridge (Am. 8 19.1): the record has nothing beneath it, and
// its output is under host/process-output/, so a get over host/process/*
// reads no output.
func TestPROC25_ARecordHasNoSubtree(t *testing.T) {
	r := newRig(t)
	g := r.grant(entry(HandlerPattern+"/*", allowances{Programs: []string{"/bin/true"}}, "run"))
	resp := r.call(g, "run", HandlerPattern+"/a/", RunParams{IdempotencyKey: "q", Program: "/bin/true", TimeoutMs: 5000}, TypeRun)
	var res Result
	if resp.Status != 200 || fromEntity(resp.Result, &res) != nil {
		t.Fatalf("run: %d %s", resp.Status, code(resp))
	}
	for _, e := range r.li.List(HandlerPattern + "/") {
		if strings.Contains(e.Path, "/output") {
			t.Errorf("%s is under host/process/: a listing of records would read it", e.Path)
		}
	}
	if _, ok := r.li.Get(OutputPattern + "/a/" + res.Record.ID + "/output"); !ok {
		t.Error("no output head at host/process-output/a/{id}/output")
	}
}
