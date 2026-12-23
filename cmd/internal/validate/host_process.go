package validate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/cmd/internal/tmuxread"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/hostprocess"
)

const catHostProcess = "host_process"

// Each row cites the process draft (DRAFT 1 with Amendments 1–4) or the
// append-log draft, in words: neither is folded, so the register pins them
// non-normative until EXTENSION-HOST-PROCESS lands.

// runHostProcess drives EXTENSION-HOST-PROCESS over the wire, against a peer
// started with the bridge installed and a literal grant for this validator's
// identity (peer-manager --host-process --host-process-grant <identity>=…;
// validate-complete.sh's host_process pass). Every row is on a reading both
// builds share (go and rust, rust -13-i/-13-j and go's reply); a reading only
// one build holds stays in that build's own tests until arch rules.
//
// The programs the grant must name: /bin/sh, /bin/echo, and
// /nonexistent/host-process-program (for the OS refusal), with :terminal.
func runHostProcess(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catHostProcess)

	r.Declare("proc_handler_present", "the host/process draft, section 3: the bridge serves host/process")
	r.Declare("proc_2a_a_broad_grant_starts_what_its_allowances_name", "the host/process draft, Am. 5 sections 16.1, 16.4: a grant of every handler, resource and operation with no allowances is refused run (PROC-2a)")
	r.Declare("proc_2c_an_entry_that_starts_nothing_never_hides_one_that_does", "the host/process draft, Am. 7 section 18.1, core -P DRAFT 3 section 1: a capability holding every handler, resource and operation with no allowances and an entry naming the program admits run of it in either order; a program neither names is refused (PROC-2c)")
	r.Declare("proc_18_unnamed_program_refused", "the host/process draft, Am. 2 section 13.3, Am. 5 section 16.4: a grant naming programs refuses any other; programs [\"*\"] admits any (PROC-18)")
	r.Declare("proc_run_answer_shape", "the host/process draft, section 5.1, 5.2, Am. 4 section 15.7, Am. 8 section 19.1: run answers the ended record, its log as an absolute path under host/process-output/, and its output inline")
	r.Declare("proc_10_exit_code_is_the_programs", "the host/process draft, section 4.5: end fields are what the OS reports (PROC-4, PROC-10)")
	r.Declare("proc_record_bound_in_the_tree", "the host/process draft, section 4.5: the record is written and survives the end (PROC-4)")
	r.Declare("proc_3_repeated_key_starts_one", "the host/process draft, Am. 2 section 13.1: a repeated idempotency_key starts one process (PROC-3)")
	r.Declare("proc_11_13_args_vector_and_bytes", "the host/process draft, section 4.3, 5.2: args unexpanded by any shell; output bytes, never lines (PROC-11, PROC-13)")
	r.Declare("proc_5_environment_is_declared", "the host/process draft, section 4.4: the environment is declared; env_names carries names only (PROC-5)")
	r.Declare("proc_12_pipes_drained_concurrently", "the host/process draft, section 5.2, Am. 4 section 15.7: pipes are drained concurrently; the row states its own max_output_bytes (PROC-12)")
	r.Declare("proc_9_timeout_ends_the_process", "the host/process draft, section 5.4: a timeout ends the process, recorded (PROC-9)")
	r.Declare("proc_6_os_refusal_is_not_a_capability_denial", "the host/process draft, section 4.2: an OS refusal is os_refused (PROC-6)")
	r.Declare("proc_15_input_in_seq_order_applied_once", "the host/process draft, section 5.3, Am. 4 section 15.4: a repeated seq is applied once; an input carrying only its seq takes its place (PROC-15, PROC-20)")
	r.Declare("proc_input_to_an_ended_process_answers_its_state", "the host/process draft, Am. 4 section 15.4: input to an ended process answers not accepted, with its state (PROC-20)")
	r.Declare("proc_pause_is_not_offered", "the host/process draft, Am. 4 section 15.5: pause on spawn is refused 400 invalid_params (PROC-16; run takes no retain, section 5.1)")
	r.Declare("proc_terminal_size_and_resize", "the host/process draft, section 5.1, Am. 4 section 15.7: a terminal has the size spawn named, resize changes it and answers the record")
	r.Declare("proc_29_a_resize_is_an_item_in_the_log", "the host/process draft, Am. 11 sections 22.1, 22.2: a terminal spawned at 80x24 and resized to 100x30 has one resize item {100, 30} before the bytes the program writes at its new size; a second resize to 100x30 appends nothing; the record's terminal stays 80x24 (PROC-29)")
	r.Declare("proc_30_the_bridge_answers_the_program_once", "the host/process draft, Am. 11 section 22.3: with nothing subscribed, a program that writes CSI 6 n reads one reply naming the cursor position, and no second (PROC-30)")
	r.Declare("proc_31_the_screen_rebuilds_what_a_drop_removed", "the host/process draft, Am. 11 section 22.4, Am. 12 sections 23.1, 23.2, 23.4, Am. 13 section 24: once oldest is above 0 and at or below current a screen is bound at or above it, every screen read is in the set, and in a terminal other than the bridge's own the screen and the items after it show the cells, cursor and modes every byte does (PROC-31)")
	r.Declare("proc_32_an_ended_terminal_shows_how_it_was_left", "the host/process draft, Am. 11 section 22.4, Am. 13 section 24: an ended terminal's screen names the log's last item, is in the set, and rebuilds how it was left (PROC-32)")
	r.Declare("proc_2b_a_leaf_delegated_under_a_broad_parent_admits", "the host/process draft, Am. 5 sections 16.1, 16.7: a leaf its holder delegated itself, naming a process's path, admits input under a parent of every handler, resource and operation, of the namespace, or of the path (PROC-2b)")
	r.Declare("proc_14_a_grant_covering_the_path_reaches_the_process", "the host/process draft, Am. 5 section 16.3, Am. 4 section 15.4: another caller's namespace grant admits input to a process it did not start; a grant naming another process's path is refused; each caller's seq is its own (PROC-14)")
	r.Declare("proc_21_run_names_a_prefix", "the host/process draft, Am. 7 section 18.2: run with no resource, or with one not ending in /, is 400 invalid_request; run naming a prefix creates its record under it (PROC-21)")
	r.Declare("proc_22_a_grant_over_a_prefix_is_that_prefixs_processes", "the host/process draft, Am. 7 section 18.2: a grant over a prefix starts and drives processes under it, and starts nothing outside it (PROC-22)")
	r.Declare("proc_23_a_prefix_under_a_record_is_refused", "the host/process draft, Am. 8 section 19.2: a prefix that is, or lies under, a record's path is 400 invalid_request (PROC-23)")
	r.Declare("proc_24_a_repeated_key_compares_the_prefix", "the host/process draft, Am. 7 section 18.2: a repeated idempotency_key naming another prefix is 400 invalid_params (PROC-24)")
	r.Declare("proc_25_listing_records_reads_no_output", "the host/process draft, Am. 8 section 19.1: a grant of get over host/process/* lists records and reads nothing under host/process-output/ (PROC-25)")
	r.Declare("proc_26_one_process_output_and_no_other", "the host/process draft, Am. 8 section 19.1: a grant over one process's output subtree reads its output and not another's (PROC-26)")
	r.Declare("proc_28_a_record_id_is_the_minted_segment", "the host/process draft, Am. 9 section 20.1: a record's id is the segment the bridge minted, listed at host/process/{prefix}{id} (PROC-28)")
	r.Declare("proc_signal_ends_the_group", "the host/process draft, section 5.1, 5.4: signal reaches the process group; ended_by caller")

	peer := string(client.RemotePeerID())
	uri := "entity://" + peer + "/host/process"
	ns := "/" + peer + "/host/process/"
	stamp := hpStamp()

	type answer struct {
		status uint
		code   string
		resp   types.ExecuteResponseData
		err    error
	}
	// held is a capability this validator presents: a child of its
	// connection grant carrying the entries given, in that order. Each
	// entry's resources are made absolute in the target's frame, since the
	// child's granter is this validator and a relative pattern would read in
	// its own namespace (PR-8).
	type held struct{ cap, sig entity.Entity }
	child := func(entries ...types.GrantEntry) (held, error) {
		abs := make([]types.GrantEntry, len(entries))
		for i, g := range entries {
			g.Resources.Include = append([]string(nil), g.Resources.Include...)
			for j, r := range g.Resources.Include {
				if !strings.HasPrefix(r, "/") && r != "*" {
					g.Resources.Include[j] = "/" + peer + "/" + r
				}
			}
			abs[i] = g
		}
		c, sig, err := client.CreateDispatchCapabilityWithGrants(abs)
		return held{c, sig}, err
	}
	// The rows present the host/process entry that names their programs, the
	// narrowest capability for the job. Under core -P the connection grant
	// itself would admit the same runs: its floor starts nothing and no
	// longer hides the entry after it (PROC-2c drives that).
	named, star := hostProcessEntries(client.Grants())
	presented, presentErr := child(named)
	execAs := func(h held, op, resource string, params any, typ string) answer {
		if h.cap.ContentHash.IsZero() {
			return answer{err: fmt.Errorf("no capability to present (%v)", presentErr)}
		}
		raw, err := ecf.Encode(params)
		if err != nil {
			return answer{err: err}
		}
		p, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			return answer{err: err}
		}
		var target *types.ResourceTarget
		if resource != "" {
			target = &types.ResourceTarget{Targets: []string{resource}}
		}
		env, _, err := client.SendExecuteWithCap(ctx, uri, op, p, target, h.cap, h.sig, nil)
		if err != nil {
			return answer{err: err}
		}
		st, code, resp, err := extractStatusAndCode(env)
		return answer{st, code, resp, err}
	}
	exec := func(op, resource string, params any, typ string) answer {
		return execAs(presented, op, resource, params, typ)
	}
	run := func(key string, p hostprocess.RunParams) (hostprocess.Result, answer) {
		p.IdempotencyKey = stamp + "-" + key
		if p.TimeoutMs == 0 {
			p.TimeoutMs = 10_000
		}
		a := exec("run", ns, p, hostprocess.TypeRun)
		var res hostprocess.Result
		if a.err == nil && a.status == 200 {
			if _, err := decodeResultData(a.resp, &res); err != nil {
				a.err = err
			}
		}
		return res, a
	}
	spawn := func(key string, p hostprocess.SpawnParams) (hostprocess.Result, answer) {
		p.IdempotencyKey = stamp + "-" + key
		a := exec("spawn", ns, p, hostprocess.TypeSpawn)
		var res hostprocess.Result
		if a.err == nil && a.status == 200 {
			if _, err := decodeResultData(a.resp, &res); err != nil {
				a.err = err
			}
		}
		return res, a
	}
	stdout := func(res hostprocess.Result) []byte {
		var b bytes.Buffer
		if res.Output != nil {
			for _, it := range *res.Output {
				if it.Channel == hostprocess.ChannelStdout {
					b.Write(it.Bytes)
				}
			}
		}
		return b.Bytes()
	}
	record := func(id string) (hostprocess.Record, error) {
		ent, _, err := client.TreeGet(ctx, "host/process/"+id)
		if err != nil {
			return hostprocess.Record{}, err
		}
		if ent.Type != hostprocess.TypeRecord {
			return hostprocess.Record{}, fmt.Errorf("host/process/%s holds a %q, want %q", id, ent.Type, hostprocess.TypeRecord)
		}
		var rec hostprocess.Record
		err = ecf.Decode(ent.Data, &rec)
		return rec, err
	}
	waitEnded := func(id string, within time.Duration) (hostprocess.Record, error) {
		deadline := time.Now().Add(within)
		for {
			rec, err := record(id)
			if err == nil && rec.EndedAt != nil {
				return rec, nil
			}
			if time.Now().After(deadline) {
				return rec, fmt.Errorf("process %s did not end within %s (state %q, err %v)", id, within, rec.State, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	// output reads the log's pages oldest..current from the tree, once the head
	// says ended (or the deadline passes).
	output := func(id string, within time.Duration) (string, error) {
		deadline := time.Now().Add(within)
		var head hostprocess.OutputHead
		for {
			ent, _, err := client.TreeGet(ctx, hostprocess.OutputPattern+"/"+id+"/output")
			if err == nil && ecf.Decode(ent.Data, &head) == nil && head.State == "ended" {
				break
			}
			if time.Now().After(deadline) {
				return "", fmt.Errorf("the log of %s did not end within %s (head %+v, err %v)", id, within, head, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		var b strings.Builder
		for n := head.Oldest; n <= head.Current && head.Oldest <= head.Current; n++ {
			ent, _, err := client.TreeGet(ctx, fmt.Sprintf("%s/%s/output/%d", hostprocess.OutputPattern, id, n))
			if err != nil {
				return b.String(), fmt.Errorf("page %d: %v", n, err)
			}
			var page hostprocess.OutputPage
			if err := ecf.Decode(ent.Data, &page); err != nil {
				return b.String(), fmt.Errorf("page %d: %v", n, err)
			}
			for _, it := range page.Items {
				b.Write(it.Bytes)
			}
		}
		return b.String(), nil
	}

	// heldLog reads the log's pages held now, oldest to current, and the
	// screen beside it, without waiting for an end (Am. 11 22.4, 22.6).
	heldLog := func(id string) (hostprocess.OutputHead, []hostprocess.OutputPage, error) {
		var head hostprocess.OutputHead
		ent, _, err := client.TreeGet(ctx, hostprocess.OutputPattern+"/"+id+"/output")
		if err != nil {
			return head, nil, err
		}
		if err := ecf.Decode(ent.Data, &head); err != nil {
			return head, nil, err
		}
		var pages []hostprocess.OutputPage
		for n := head.Oldest; n <= head.Current && head.Oldest <= head.Current; n++ {
			ent, _, err := client.TreeGet(ctx, fmt.Sprintf("%s/%s/output/%d", hostprocess.OutputPattern, id, n))
			if err != nil {
				continue // dropped since the head was read
			}
			var page hostprocess.OutputPage
			if err := ecf.Decode(ent.Data, &page); err != nil {
				return head, nil, fmt.Errorf("page %d: %v", n, err)
			}
			pages = append(pages, page)
		}
		return head, pages, nil
	}
	screenOf := func(id string) (hostprocess.Screen, bool, error) {
		ent, _, err := client.TreeGet(ctx, hostprocess.OutputPattern+"/"+id+"/screen")
		if err != nil {
			return hostprocess.Screen{}, false, nil
		}
		if ent.Type != hostprocess.TypeScreen {
			return hostprocess.Screen{}, true, fmt.Errorf("the screen holds a %q, want %q", ent.Type, hostprocess.TypeScreen)
		}
		var sc hostprocess.Screen
		return sc, true, ecf.Decode(ent.Data, &sc)
	}
	bytesOf := func(pages []hostprocess.OutputPage) string {
		var b strings.Builder
		for _, p := range pages {
			for _, it := range p.Items {
				b.Write(it.Bytes)
			}
		}
		return b.String()
	}
	until := func(within time.Duration, ok func() bool) bool {
		for deadline := time.Now().Add(within); ; time.Sleep(50 * time.Millisecond) {
			if ok() {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
		}
	}
	terminal := func(cols, rows uint64) *hostprocess.Terminal {
		return &hostprocess.Terminal{Cols: cols, Rows: rows, Term: "xterm-256color"}
	}

	// otherCaller drives Am. 5 16.1 and 16.3 and Am. 4 15.4 with a second
	// identity W, granted by this peer through a policy entry (the road the P
	// rows use) and reconnected for each grant shape, acting on a process
	// this validator started. The entry is written empty at the end. seqRow
	// false is PROC-2b (W's own leaf naming the path, under each parent);
	// true is PROC-14 (W's token itself, and its own seq).
	otherCaller := func(seqRow bool) CheckOutcome {
		hangup := uint64(20_000)
		res, a := spawn("other-"+fmt.Sprint(seqRow), hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", "cat"}, IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn answered %d %s %v", a.status, a.code, a.err))
		}
		id := res.Record.ID
		path := ns + id
		defer exec("signal", path, hostprocess.SignalParams{Signal: "kill"}, hostprocess.TypeSignal)
		wkp, wpat, err := pIdentity()
		if err != nil {
			return FailCheck("generate W: " + err.Error())
		}
		wid, _ := wkp.IdentityEntity()
		defer func() { _ = pConfigure(ctx, client, wpat, []types.GrantEntry{}, nil) }()
		input := func(resource string) types.GrantEntry {
			return types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{hostprocess.HandlerPattern}},
				Resources:  types.CapabilityScope{Include: []string{resource}},
				Operations: types.CapabilityScope{Include: []string{"input"}},
			}
		}
		wildcard := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}
		// as is W under a token this peer issued from g, presenting a leaf W
		// delegates itself carrying leaf alone. W's token also carries this
		// peer's floor, which may cover every path; the leaf is what makes
		// the entry under test the one the core judges.
		as := func(g, leaf types.GrantEntry, in hostprocess.InputParams) answer {
			if err := pConfigure(ctx, client, wpat, []types.GrantEntry{g}, nil); err != nil {
				return answer{err: fmt.Errorf("configure W's entry: %w", err)}
			}
			cl, err := connectAsKeypair(ctx, client.addr, wkp)
			if err != nil {
				return answer{err: fmt.Errorf("authenticate W: %w", err)}
			}
			defer cl.Close()
			raw, err := ecf.Encode(in)
			if err != nil {
				return answer{err: err}
			}
			p, err := entity.NewEntity(hostprocess.TypeInput, cbor.RawMessage(raw))
			if err != nil {
				return answer{err: err}
			}
			target := &types.ResourceTarget{Targets: []string{path}}
			var env entity.Envelope
			link, err := hpDelegate(holdToken(cl), wkp, wid, wid.ContentHash, []types.GrantEntry{leaf})
			if err != nil {
				return answer{err: fmt.Errorf("W delegates itself %v: %w", leaf.Resources.Include, err)}
			}
			env, _, err = cl.SendExecuteWithCap(ctx, uri, "input", p, target, link.cap, link.sig, link.inc)
			if err != nil {
				return answer{err: err}
			}
			st, code, resp, err := extractStatusAndCode(env)
			return answer{st, code, resp, err}
		}
		accepted := func(x answer) (hostprocess.InputResult, bool) {
			var got hostprocess.InputResult
			if x.err != nil || x.status != 200 {
				return got, false
			}
			_, err := decodeResultData(x.resp, &got)
			return got, err == nil && got.Accepted
		}
		if !seqRow {
			// The deferred kill ends the process: closing it would lean on
			// 15.4's sequence, which is PROC-14's to judge.
			for seq, parent := range []types.GrantEntry{wildcard, input(ns + "*"), input(path)} {
				if got, ok := accepted(as(parent, input(path), hostprocess.InputParams{Seq: uint64(seq), Bytes: []byte("w")})); !ok || got.NextSeq != uint64(seq)+1 {
					return FailCheck(fmt.Sprintf("W's own leaf naming the path, under parent %d of (every handler/resource/operation, the namespace, the path), answered %+v, want accepted, next_seq %d (Am. 5 16.1)", seq, got, seq+1))
				}
			}
			return PassCheck("a leaf naming the process's path, delegated by its holder, was accepted under a parent of everything, of the namespace and of the path")
		}
		for _, in := range []hostprocess.InputParams{{Seq: 0, Bytes: []byte("a")}, {Seq: 1, Bytes: []byte("b")}} {
			if x := exec("input", path, in, hostprocess.TypeInput); x.status != 200 {
				return FailCheck(fmt.Sprintf("the starter's input seq %d answered %d %s %v", in.Seq, x.status, x.code, x.err))
			}
		}
		if got, ok := accepted(as(input(ns+"*"), input(ns+"*"), hostprocess.InputParams{Seq: 0, Bytes: []byte("w")})); !ok || got.NextSeq != 1 {
			return FailCheck(fmt.Sprintf("W, holding the namespace grant, sent its seq 0 to a process it did not start, after the starter's 0 and 1: answered %+v, want accepted, next_seq 1 (Am. 5 16.3; 15.4: a sequence is per caller)", got))
		}
		if x := as(input(ns+"elsewhere"), input(ns+"elsewhere"), hostprocess.InputParams{Seq: 1, Bytes: []byte("x")}); x.err != nil || x.status != 403 || x.code != "capability_denied" {
			return FailCheck(fmt.Sprintf("W, holding a grant naming another process's path, typed into this one: %d %s (%v), want 403 capability_denied", x.status, x.code, x.err))
		}
		if got, ok := accepted(as(input(path), input(path), hostprocess.InputParams{Seq: 1, Bytes: []byte("z")})); !ok || got.NextSeq != 2 {
			return FailCheck(fmt.Sprintf("W, holding a grant naming the path, sent its seq 1: answered %+v, want accepted, next_seq 2", got))
		}
		if x := exec("input", path, hostprocess.InputParams{Seq: 2, Close: true}, hostprocess.TypeInput); x.status != 200 {
			return FailCheck(fmt.Sprintf("the starter's close answered %d %s %v", x.status, x.code, x.err))
		}
		if _, err := waitEnded(id, 5*time.Second); err != nil {
			return FailCheck(err.Error())
		}
		out, err := output(id, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		if out != "abwz" {
			return FailCheck(fmt.Sprintf("output %q, want %q: W's input was not applied in its own sequence after the starter's (15.4)", out, "abwz"))
		}
		return PassCheck("a namespace grant reached a process its holder did not start; a grant naming another process's path was refused 403; each caller's seq was its own")
	}

	// startAs runs program as a fresh identity W that this peer grants g
	// through a policy entry, at resource (Am. 5 16.4: what W may start is
	// g's allowances). W's entry is written empty after.
	startAs := func(g types.GrantEntry, key, program string) answer {
		wkp, wpat, err := pIdentity()
		if err != nil {
			return answer{err: fmt.Errorf("generate W: %w", err)}
		}
		defer func() { _ = pConfigure(ctx, client, wpat, []types.GrantEntry{}, nil) }()
		if err := pConfigure(ctx, client, wpat, []types.GrantEntry{g}, nil); err != nil {
			return answer{err: fmt.Errorf("configure W's entry: %w", err)}
		}
		cl, err := connectAsKeypair(ctx, client.addr, wkp)
		if err != nil {
			return answer{err: fmt.Errorf("authenticate W: %w", err)}
		}
		defer cl.Close()
		raw, err := ecf.Encode(hostprocess.RunParams{IdempotencyKey: stamp + "-" + key, Program: program, Args: []string{"-c", ":"}, TimeoutMs: 10_000})
		if err != nil {
			return answer{err: err}
		}
		p, err := entity.NewEntity(hostprocess.TypeRun, cbor.RawMessage(raw))
		if err != nil {
			return answer{err: err}
		}
		env, _, err := cl.SendExecute(ctx, uri, "run", p, &types.ResourceTarget{Targets: []string{ns}})
		if err != nil {
			return answer{err: err}
		}
		st, code, resp, err := extractStatusAndCode(env)
		return answer{st, code, resp, err}
	}
	everything := func(programs ...string) types.GrantEntry {
		g := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}
		if programs != nil {
			g.Allowances, _ = ecf.Encode(map[string]any{"programs": programs})
		}
		return g
	}

	r.Run("proc_handler_present", func() CheckOutcome {
		return optionalManifestPresent(ctx, client, r, "system/handler/host/process", "host/process")
	})

	// PROC-2a as Am. 5 16.7 replaces it: a grant of everything reaches the
	// bridge like any covering grant (16.1), and what it starts is its
	// allowances (16.4). W, granted everything with no allowances by policy,
	// is refused run.
	r.Run("proc_2a_a_broad_grant_starts_what_its_allowances_name", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		if x := startAs(everything(), "all-none", "/bin/sh"); x.err != nil || x.status != 403 || x.code != "capability_denied" {
			return FailCheck(fmt.Sprintf("W's run under {*, /*/*, *} with no allowances answered %d %s (%v), want 403 capability_denied (16.4)", x.status, x.code, x.err))
		}
		return PassCheck("everything with no allowances was refused run")
	})
	// PROC-2c (Am. 7 18.1, core -P DRAFT 3): the authorizing entry is the
	// first that admits the program, so an entry of everything with no
	// allowances never hides the host/process entry naming it, in either
	// order. A program neither names is refused.
	r.Run("proc_2c_an_entry_that_starts_nothing_never_hides_one_that_does", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		params := func(key, program string) hostprocess.RunParams {
			return hostprocess.RunParams{IdempotencyKey: stamp + "-" + key, Program: program, TimeoutMs: 10_000}
		}
		for _, order := range []struct {
			name    string
			entries []types.GrantEntry
		}{{"broad-first", []types.GrantEntry{everything(), named}}, {"named-first", []types.GrantEntry{named, everything()}}} {
			h, err := child(order.entries...)
			if err != nil {
				return FailCheck("mint the " + order.name + " child: " + err.Error())
			}
			if x := execAs(h, "run", ns, params(order.name, "/bin/echo"), hostprocess.TypeRun); x.err != nil || x.status != 200 {
				return FailCheck(fmt.Sprintf("run under %s answered %d %s (%v), want 200: an entry that starts nothing never hides one that names the program (core -P)", order.name, x.status, x.code, x.err))
			}
			if x := execAs(h, "run", ns, params(order.name+"-unnamed", "/bin/cat"), hostprocess.TypeRun); x.err != nil || x.status != 403 || x.code != "capability_denied" {
				return FailCheck(fmt.Sprintf("run of a program neither entry names, under %s, answered %d %s (%v), want 403 capability_denied", order.name, x.status, x.code, x.err))
			}
		}
		return PassCheck("[everything, the host/process entry] ran the named program in either order, and refused one neither names")
	})
	r.Run("proc_18_unnamed_program_refused", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		_, a := run("unnamed", hostprocess.RunParams{Program: "/bin/cat"})
		if a.status != 403 || a.code != "capability_denied" {
			return FailCheck(fmt.Sprintf("run of a program the grant does not name answered %d %s, want 403 capability_denied", a.status, a.code))
		}
		if _, a := run("named", hostprocess.RunParams{Program: "/bin/echo"}); a.status != 200 {
			return FailCheck(fmt.Sprintf("control: a named program answered %d %s %v", a.status, a.code, a.err))
		}
		if star.Handlers.Include == nil {
			return FailCheck(`the connection grant carries no host/process entry with programs ["*"]; start the target with --host-process-grant <this identity>=* beside the named one`)
		}
		anyProgram, err := child(star)
		if err != nil {
			return FailCheck("mint the star child: " + err.Error())
		}
		if _, a := run("star-cat", hostprocess.RunParams{Program: "/bin/cat"}); a.status != 403 {
			return FailCheck(fmt.Sprintf("control: /bin/cat under the named entry answered %d %s", a.status, a.code))
		}
		if x := execAs(anyProgram, "run", ns, hostprocess.RunParams{IdempotencyKey: stamp + "-star", Program: "/bin/cat", TimeoutMs: 10_000}, hostprocess.TypeRun); x.err != nil || x.status != 200 {
			return FailCheck(fmt.Sprintf(`/bin/cat under the entry with programs ["*"] answered %d %s (%v), want 200 (Am. 5 16.4)`, x.status, x.code, x.err))
		}
		return PassCheck(`a program the grant does not name is refused; a named one runs; programs ["*"] runs any`)
	})

	var exit3 hostprocess.Result
	r.Run("proc_run_answer_shape", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		res, a := run("exit3", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", "printf out; exit 3"}})
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s %v", a.status, a.code, a.err))
		}
		exit3 = res
		if res.Record.ID == "" || res.Log == "" || res.Output == nil {
			return FailCheck(fmt.Sprintf("run's answer is %+v: want the record, log always, and output inline", res))
		}
		// One spelling: the absolute path at the serving peer. A suffix
		// match accepted the peer-relative form too, and a two-spelling value
		// handed to another peer names the reader's tree (rust G-13l-1).
		if want := "/" + peer + "/" + hostprocess.OutputPattern + "/" + res.Record.ID + "/output"; res.Log != want {
			return FailCheck(fmt.Sprintf("log %q, want %q: the output log's path, absolute at the serving peer", res.Log, want))
		}
		return PassCheck(fmt.Sprintf("run answered the record %s, log %s, %d inline items", res.Record.ID, res.Log, len(*res.Output)))
	})

	r.Run("proc_10_exit_code_is_the_programs", func() CheckOutcome {
		if out, ok := r.Require("proc_run_answer_shape"); !ok {
			return out
		}
		rec := exit3.Record
		if rec.State != hostprocess.StateExited || rec.ExitCode == nil || *rec.ExitCode != 3 || rec.EndedBy != hostprocess.EndedByProcess || rec.EndedAt == nil {
			return FailCheck(fmt.Sprintf("record %+v: want exited, exit_code 3, ended_by process", rec))
		}
		if got := string(stdout(exit3)); got != "out" {
			return FailCheck(fmt.Sprintf("stdout %q, want %q", got, "out"))
		}
		return PassCheck("exit_code 3 is the program's; ended_by process")
	})

	r.Run("proc_record_bound_in_the_tree", func() CheckOutcome {
		if out, ok := r.Require("proc_run_answer_shape"); !ok {
			return out
		}
		rec, err := record(exit3.Record.ID)
		if err != nil {
			return FailCheck("tree get of the record: " + err.Error())
		}
		if rec.ID != exit3.Record.ID || rec.State != hostprocess.StateExited || rec.Program != "/bin/sh" || rec.Author == "" || rec.Capability.IsZero() {
			return FailCheck(fmt.Sprintf("the bound record is %+v", rec))
		}
		return PassCheck("the ended record is bound at host/process/{id}, with its owner and capability")
	})

	r.Run("proc_3_repeated_key_starts_one", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		a1, x := run("repeat", hostprocess.RunParams{Program: "/bin/echo", Args: []string{"once"}})
		if x.status != 200 {
			return FailCheck(fmt.Sprintf("first run answered %d %s %v", x.status, x.code, x.err))
		}
		a2, y := run("repeat", hostprocess.RunParams{Program: "/bin/echo", Args: []string{"once"}})
		if y.status != 200 || a2.Record.ID != a1.Record.ID {
			return FailCheck(fmt.Sprintf("a resend of the key answered %d with record %q, the first %q", y.status, a2.Record.ID, a1.Record.ID))
		}
		_, z := run("repeat", hostprocess.RunParams{Program: "/bin/echo", Args: []string{"twice"}})
		if z.status != 400 || z.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("the key with other args answered %d %s, want 400 invalid_params", z.status, z.code))
		}
		return PassCheck("a resend of the key answers the record it caused; other params under it are invalid_params")
	})

	r.Run("proc_11_13_args_vector_and_bytes", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		// printf is the shell's builtin here; its own octal escapes write the
		// bytes that are not text (args are tstr).
		res, a := run("bytes", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", `printf '%s|%s|\377\376' "$1" "$2"`, "sh", "$HOME", "*"}})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s %v", a.status, a.code, a.err))
		}
		if got, want := stdout(res), []byte("$HOME|*|\xff\xfe"); !bytes.Equal(got, want) {
			return FailCheck(fmt.Sprintf("stdout %q, want %q", got, want))
		}
		return PassCheck("arguments arrive unexpanded and non-text bytes arrive byte-identical")
	})

	r.Run("proc_5_environment_is_declared", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		res, a := run("env", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", `printf '%s|%s' "$GIVEN" "${HOME:+home}"`}, Env: map[string]string{"GIVEN": "1"}})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s %v", a.status, a.code, a.err))
		}
		if got := string(stdout(res)); got != "1|home" {
			return FailCheck(fmt.Sprintf("stdout %q, want %q (the variable given, and HOME)", got, "1|home"))
		}
		if len(res.Record.EnvNames) != 1 || res.Record.EnvNames[0] != "GIVEN" {
			return FailCheck(fmt.Sprintf("env_names %v, want [GIVEN]", res.Record.EnvNames))
		}
		return PassCheck("the given variable and HOME reach the program; env_names names only what was given")
	})

	r.Run("proc_12_pipes_drained_concurrently", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		// The row reads stdout inline, so it states the bound it needs (Am. 4
		// 15.7): 280 KB of stderr fits under 1 MiB at any peer's default.
		limit := uint64(1 << 20)
		res, a := run("pipes", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", "i=0; while [ $i -lt 4000 ]; do echo 0123456789012345678901234567890123456789012345678901234567890123456789 >&2; i=$((i+1)); done; echo done"}, TimeoutMs: 20_000, MaxOutputBytes: &limit})
		if a.status != 200 || res.Record.EndedBy != hostprocess.EndedByProcess || string(stdout(res)) != "done\n" {
			return FailCheck(fmt.Sprintf("answered %d %s, ended by %q, stdout %q: a program filling its error pipe first must complete", a.status, a.code, res.Record.EndedBy, stdout(res)))
		}
		return PassCheck("280 KB on stderr before stdout: the program completed")
	})

	r.Run("proc_9_timeout_ends_the_process", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		start := time.Now()
		res, a := run("timeout", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", "sleep 30"}, TimeoutMs: 300})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s %v", a.status, a.code, a.err))
		}
		if took := time.Since(start); took > 8*time.Second {
			return FailCheck(fmt.Sprintf("a 300 ms timeout took %s", took))
		}
		if res.Record.EndedBy != hostprocess.EndedByTimeout || res.Record.State != hostprocess.StateSignalled {
			return FailCheck(fmt.Sprintf("record %+v, want signalled, ended_by timeout", res.Record))
		}
		return PassCheck("the timeout ended the process; recorded ended_by timeout")
	})

	r.Run("proc_6_os_refusal_is_not_a_capability_denial", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		_, a := run("refused", hostprocess.RunParams{Program: "/nonexistent/host-process-program"})
		if a.code != "os_refused" {
			return FailCheck(fmt.Sprintf("a program the OS cannot start answered %d %s, want os_refused", a.status, a.code))
		}
		return PassCheck(fmt.Sprintf("answered %d os_refused", a.status))
	})

	r.Run("proc_15_input_in_seq_order_applied_once", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		hangup := uint64(20_000)
		res, a := spawn("cat", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", "cat"}, IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn answered %d %s %v", a.status, a.code, a.err))
		}
		if res.Record.State != hostprocess.StateRunning || res.Log == "" {
			return FailCheck(fmt.Sprintf("spawn answered %+v: want the record running and its log", res))
		}
		path := ns + res.Record.ID
		// seq 0 twice, then seq 1 carrying nothing (a sequenced no-op, Am. 4
		// 15.4), then close at seq 2: each answer names the next seq.
		for i, in := range []hostprocess.InputParams{{Seq: 0, Bytes: []byte("a")}, {Seq: 0, Bytes: []byte("a")}, {Seq: 1}, {Seq: 2, Close: true}} {
			x := exec("input", path, in, hostprocess.TypeInput)
			if x.status != 200 {
				return FailCheck(fmt.Sprintf("input seq %d answered %d %s %v", in.Seq, x.status, x.code, x.err))
			}
			var got hostprocess.InputResult
			_, _ = decodeResultData(x.resp, &got)
			if want := []uint64{1, 1, 2, 3}[i]; i < 3 && (!got.Accepted || got.NextSeq != want) {
				return FailCheck(fmt.Sprintf("input seq %d answered %+v, want accepted, next_seq %d", in.Seq, got, want))
			}
		}
		if _, err := waitEnded(res.Record.ID, 5*time.Second); err != nil {
			return FailCheck(err.Error())
		}
		got, err := output(res.Record.ID, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		if got != "a" {
			return FailCheck(fmt.Sprintf("output %q, want %q: a repeated seq is applied once", got, "a"))
		}
		r.Store("ended_cat", res.Record.ID)
		return PassCheck("seq 0 twice, a seq-only no-op, and close: the bytes were applied once, the no-op took its place, the process ended")
	})

	r.Run("proc_input_to_an_ended_process_answers_its_state", func() CheckOutcome {
		if out, ok := r.Require("proc_15_input_in_seq_order_applied_once"); !ok {
			return out
		}
		id, _ := r.Load("ended_cat").(string)
		x := exec("input", ns+id, hostprocess.InputParams{Seq: 2, Bytes: []byte("b")}, hostprocess.TypeInput)
		var in hostprocess.InputResult
		if x.status == 200 {
			_, _ = decodeResultData(x.resp, &in)
		}
		if x.status != 200 || in.Accepted || in.State != hostprocess.StateExited {
			return FailCheck(fmt.Sprintf("input to an ended process answered %d %s %+v, want 200, accepted false, state exited", x.status, x.code, in))
		}
		if y := exec("input", ns+hpStamp(), hostprocess.InputParams{Seq: 0}, hostprocess.TypeInput); y.status != 404 {
			return FailCheck(fmt.Sprintf("input to an unknown id answered %d %s, want 404", y.status, y.code))
		}
		return PassCheck("an ended process answers not accepted with its state; an unknown id is 404")
	})

	r.Run("proc_pause_is_not_offered", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		pause := &hostprocess.Retain{MaxBytes: 65536, Overflow: "pause"}
		if _, a := spawn("pause", hostprocess.SpawnParams{Program: "/bin/echo", Retain: pause}); a.status != 400 || a.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("spawn under pause answered %d %s, want 400 invalid_params", a.status, a.code))
		}
		return PassCheck("spawn refuses retain pause")
	})

	r.Run("proc_terminal_size_and_resize", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		hangup := uint64(20_000)
		res, a := spawn("tty", hostprocess.SpawnParams{Program: "/bin/sh", Terminal: &hostprocess.Terminal{Cols: 80, Rows: 24, Term: "dumb"}, IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn with a terminal answered %d %s %v", a.status, a.code, a.err))
		}
		path := ns + res.Record.ID
		if x := exec("input", path, hostprocess.InputParams{Seq: 0, Bytes: []byte("stty size\n")}, hostprocess.TypeInput); x.status != 200 {
			return FailCheck(fmt.Sprintf("input answered %d %s", x.status, x.code))
		}
		time.Sleep(300 * time.Millisecond)
		x := exec("resize", path, hostprocess.ResizeParams{Cols: 100, Rows: 30}, hostprocess.TypeResize)
		if x.status != 200 {
			return FailCheck(fmt.Sprintf("resize answered %d %s", x.status, x.code))
		}
		var resized hostprocess.Record
		if ent, err := decodeResultData(x.resp, &resized); err != nil || ent.Type != hostprocess.TypeRecord || resized.ID != res.Record.ID {
			return FailCheck(fmt.Sprintf("resize answered a %q %+v (%v): want the record as it stands (Am. 4 15.7)", ent.Type, resized, err))
		}
		if x := exec("input", path, hostprocess.InputParams{Seq: 1, Bytes: []byte("stty size; echo TERM=$TERM; exit 4\n")}, hostprocess.TypeInput); x.status != 200 {
			return FailCheck(fmt.Sprintf("input answered %d %s", x.status, x.code))
		}
		rec, err := waitEnded(res.Record.ID, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		got, err := output(res.Record.ID, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, want := range []string{"24 80", "30 100", "TERM=dumb"} {
			if !strings.Contains(got, want) {
				return FailCheck(fmt.Sprintf("terminal output %q lacks %q", got, want))
			}
		}
		if rec.ExitCode == nil || *rec.ExitCode != 4 {
			return FailCheck(fmt.Sprintf("record %+v, want exit 4", rec))
		}
		return PassCheck("the terminal had the size spawn named, resize changed it and answered the record, TERM was given, exit 4 recorded")
	})

	r.Run("proc_29_a_resize_is_an_item_in_the_log", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		hangup := uint64(20_000)
		res, a := spawn("p29", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", "read x; stty size; read y"}, Terminal: terminal(80, 24), IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn with a terminal answered %d %s %v", a.status, a.code, a.err))
		}
		id := res.Record.ID
		path := ns + id
		defer exec("signal", path, hostprocess.SignalParams{Signal: "kill"}, hostprocess.TypeSignal)
		for i := 0; i < 2; i++ {
			x := exec("resize", path, hostprocess.ResizeParams{Cols: 100, Rows: 30}, hostprocess.TypeResize)
			if x.status != 200 {
				return FailCheck(fmt.Sprintf("resize %d answered %d %s %v", i+1, x.status, x.code, x.err))
			}
			var rec hostprocess.Record
			if _, err := decodeResultData(x.resp, &rec); err != nil || rec.Terminal == nil || rec.Terminal.Cols != 80 || rec.Terminal.Rows != 24 {
				return FailCheck(fmt.Sprintf("resize %d answered the record's terminal as %+v (%v), want 80x24 as spawn wrote it (22.1)", i+1, rec.Terminal, err))
			}
		}
		if x := exec("input", path, hostprocess.InputParams{Seq: 0, Bytes: []byte("go\n")}, hostprocess.TypeInput); x.status != 200 {
			return FailCheck(fmt.Sprintf("input answered %d %s", x.status, x.code))
		}
		var pages []hostprocess.OutputPage
		if !until(5*time.Second, func() bool {
			_, pages, _ = heldLog(id)
			return strings.Contains(bytesOf(pages), "30 100")
		}) {
			return FailCheck(fmt.Sprintf("the program never wrote its new size: log %q", bytesOf(pages)))
		}
		var resizes []hostprocess.OutputItem
		sizeAt, resizeAt, n := -1, -1, 0
		for _, p := range pages {
			for _, it := range p.Items {
				if it.IsResize() {
					resizes = append(resizes, it)
					resizeAt = n
				} else if sizeAt < 0 && bytes.Contains(it.Bytes, []byte("30 100")) {
					sizeAt = n
				}
				n++
			}
		}
		if len(resizes) != 1 {
			return FailCheck(fmt.Sprintf("the log holds %d resize items %+v, want one: a second resize to the size in effect appends nothing (22.2)", len(resizes), resizes))
		}
		if it := resizes[0]; it.Cols != 100 || it.Rows != 30 || len(it.Bytes) != 0 || it.Blob != nil {
			return FailCheck(fmt.Sprintf("the resize item is %+v, want {resize, 100, 30} and no bytes", it))
		}
		if resizeAt > sizeAt {
			return FailCheck(fmt.Sprintf("the resize item is item %d and the bytes written at the new size item %d: the item comes first (22.2)", resizeAt, sizeAt))
		}
		if rec, err := record(id); err != nil || rec.Terminal == nil || rec.Terminal.Cols != 80 || rec.Terminal.Rows != 24 {
			return FailCheck(fmt.Sprintf("the record's terminal is %+v (%v), want 80x24 throughout (22.1)", rec.Terminal, err))
		}
		return PassCheck("one resize item {100, 30}, before the bytes at the new size; the second resize appended nothing; the record kept 80x24")
	})

	r.Run("proc_30_the_bridge_answers_the_program_once", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		hangup := uint64(20_000)
		res, a := spawn("p30", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c",
			`stty raw -echo; printf '\033[3;5H\033[6n'; head -c 6 | od -An -tx1; timeout 1 head -c 1 | od -An -tx1; printf 'END'`},
			Terminal: terminal(80, 24), IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn with a terminal answered %d %s %v", a.status, a.code, a.err))
		}
		id := res.Record.ID
		defer exec("signal", ns+id, hostprocess.SignalParams{Signal: "kill"}, hostprocess.TypeSignal)
		var pages []hostprocess.OutputPage
		if !until(6*time.Second, func() bool {
			_, pages, _ = heldLog(id)
			return strings.Contains(bytesOf(pages), "END")
		}) {
			return FailCheck(fmt.Sprintf("the program read no answer to CSI 6 n: log %q (22.3: the bridge answers, with nothing subscribed)", bytesOf(pages)))
		}
		out := bytesOf(pages)
		const cpr = "1b 5b 33 3b 35 52"
		if c := strings.Count(out, cpr); c != 1 {
			return FailCheck(fmt.Sprintf("the program read %d reports %q, want one naming 3;5", c, out))
		}
		if tail := out[strings.Index(out, cpr)+len(cpr):]; strings.Contains(strings.TrimSuffix(strings.TrimSpace(tail), "END"), "1b") {
			return FailCheck(fmt.Sprintf("a second answer arrived: %q", tail))
		}
		return PassCheck("one reply ESC [ 3 ; 5 R, and no second within a second")
	})

	r.Run("proc_31_the_screen_rebuilds_what_a_drop_removed", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		tm, err := tmuxread.New("")
		if err != nil {
			return FailCheck(err.Error())
		}
		defer tm.Close()
		var b strings.Builder
		// An erase under a pen (23.2) on row 2, kept on the screen by a scroll
		// region the lines scroll inside.
		b.WriteString("\x1b]2;proc-31\x1b\\normal screen\r\n\x1b[?1049h\x1b[?2004h\x1b[1;44m top \x1b[0m\x1b[2;1H\x1b[4;41m\x1b[K\x1b[0m\x1b[5;20r\x1b[5;1H")
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&b, "\x1b[3%dmline %03d\x1b[0m of the alternate screen\r\n", i%8, i)
		}
		b.WriteString("\x1b[5;10Hlast")
		stream := b.String()
		hangup := uint64(20_000)
		res, a := spawn("p31", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", `stty raw -echo; printf '%s' "$1"; sleep 3`, "sh", stream},
			Terminal: terminal(60, 20), Cut: &hostprocess.Cut{MaxBytes: 512, MaxMs: 20}, Retain: &hostprocess.Retain{MaxBytes: 2048, Overflow: "drop-oldest"}, IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn with a terminal answered %d %s %v", a.status, a.code, a.err))
		}
		id := res.Record.ID
		defer exec("signal", ns+id, hostprocess.SignalParams{Signal: "kill"}, hostprocess.TypeSignal)
		// A reader polling head, then screen, during the drops never finds
		// the screen below the oldest it read (22.4 ①).
		var head hostprocess.OutputHead
		var pages []hostprocess.OutputPage
		var below, outside string
		if !until(8*time.Second, func() bool {
			h, ps, err := heldLog(id)
			if err != nil {
				return false
			}
			// A drop is oldest above 0 over a held range (Am. 13 section 24): rule
			// 10's empty head, current 0 and oldest 1, is no page and owes no screen.
			if sc, ok, _ := screenOf(id); ok {
				if h.Oldest > 0 && h.Oldest <= h.Current && sc.Page < h.Oldest && below == "" {
					below = fmt.Sprintf("screen at page %d, oldest %d", sc.Page, h.Oldest)
				}
				if err := tmuxread.InSet(sc.Bytes); err != nil && outside == "" {
					outside = fmt.Sprintf("a screen at (%d, %d): %v", sc.Page, sc.Item, err)
				}
			}
			head, pages = h, ps
			return strings.HasSuffix(bytesOf(ps), "last")
		}) {
			return FailCheck(fmt.Sprintf("the stream's last bytes never reached the log (head %+v)", head))
		}
		if below != "" {
			return FailCheck("a reader of the head and then the screen found the screen below oldest: " + below)
		}
		if outside != "" {
			return FailCheck("a screen's bytes leave the set (sections 23.1, 24): " + outside)
		}
		if !(head.Oldest > 0 && head.Oldest <= head.Current) {
			return FailCheck(fmt.Sprintf("the log dropped no page (head %+v): the row writes past a retain of 2048", head))
		}
		sc, ok, err := screenOf(id)
		if err != nil {
			return FailCheck(err.Error())
		}
		if !ok {
			return FailCheck(fmt.Sprintf("oldest is %d and no screen is bound (22.4 ①)", head.Oldest))
		}
		if sc.Page < head.Oldest {
			return FailCheck(fmt.Sprintf("the screen stands at page %d, below oldest %d", sc.Page, head.Oldest))
		}
		if err := tmuxread.InSet(sc.Bytes); err != nil {
			return FailCheck("the screen's bytes leave the set (sections 23.1, 24): " + err.Error())
		}
		if sc.Cols != 60 || sc.Rows != 20 {
			return FailCheck(fmt.Sprintf("the screen is %dx%d, want 60x20", sc.Cols, sc.Rows))
		}
		var fromScreen []byte
		fromScreen = append(fromScreen, sc.Bytes...)
		for _, p := range pages {
			for i, it := range p.Items {
				if p.Page > sc.Page || (p.Page == sc.Page && uint64(i) > sc.Item) {
					fromScreen = append(fromScreen, it.Bytes...)
				}
			}
		}
		probe := []byte("\x1b[?1049lX")
		want, err := tm.Read(60, 20, []byte(stream), probe)
		if err != nil {
			return FailCheck("tmux, given every byte: " + err.Error())
		}
		got, err := tm.Read(60, 20, fromScreen, probe)
		if err != nil {
			return FailCheck("tmux, given the screen: " + err.Error())
		}
		if d := tmuxread.Diff(want, got); d != "" {
			if len(sc.Omitted) > 0 {
				return FailCheck(fmt.Sprintf("rebuilt in tmux the terminal differs (omitted %v; this row does not yet discount an omitted item): %s", sc.Omitted, d))
			}
			return FailCheck("rebuilt in tmux from the screen and the items after it, the terminal differs from one given every byte: " + d)
		}
		if !got.Paste {
			return FailCheck("bracketed paste did not survive the drop")
		}
		return PassCheck(fmt.Sprintf("oldest %d, screen at (%d, %d), whole %v; rebuilt in tmux it shows what every byte does", head.Oldest, sc.Page, sc.Item, sc.Whole))
	})

	r.Run("proc_32_an_ended_terminal_shows_how_it_was_left", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		tm, err := tmuxread.New("")
		if err != nil {
			return FailCheck(err.Error())
		}
		defer tm.Close()
		// An erase under a pen (23.2), then a full row: the cursor is left
		// waiting to wrap (23.1, 23.3), and the probe's character wraps.
		stream := "hello \x1b[1;31mred\x1b[0m\r\n\x1b[4;41m\x1b[K\x1b[0m\r\n\x1b)0\x0elqk\x0f\r\n" + strings.Repeat("w", 40) + "\x1b[?25l"
		// A peer may run nothing detached (section 7's bounds): the row names
		// an idle hangup, as every terminal row here does.
		hangup := uint64(20_000)
		res, a := spawn("p32", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", `stty raw -echo; printf '%s' "$1"`, "sh", stream}, Terminal: terminal(40, 10), IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn with a terminal answered %d %s %v", a.status, a.code, a.err))
		}
		id := res.Record.ID
		if _, err := output(id, 5*time.Second); err != nil {
			return FailCheck(err.Error())
		}
		head, pages, err := heldLog(id)
		if err != nil || len(pages) == 0 {
			return FailCheck(fmt.Sprintf("the ended log reads %d pages (%v)", len(pages), err))
		}
		sc, ok, err := screenOf(id)
		if err != nil {
			return FailCheck(err.Error())
		}
		if !ok {
			return FailCheck("an ended terminal has no screen (22.4 ②)")
		}
		last := pages[len(pages)-1]
		if sc.Page != head.Current || sc.Item != uint64(len(last.Items)-1) {
			return FailCheck(fmt.Sprintf("the ended screen stands at (%d, %d), want the log's last item (%d, %d)", sc.Page, sc.Item, head.Current, len(last.Items)-1))
		}
		if err := tmuxread.InSet(sc.Bytes); err != nil {
			return FailCheck("the ended screen's bytes leave the set (sections 23.1, 24): " + err.Error())
		}
		want, err := tm.Read(40, 10, []byte(stream), []byte("q"))
		if err != nil {
			return FailCheck("tmux, given every byte: " + err.Error())
		}
		got, err := tm.Read(40, 10, sc.Bytes, []byte("q"))
		if err != nil {
			return FailCheck("tmux, given the screen: " + err.Error())
		}
		if d := tmuxread.Diff(want, got); d != "" {
			return FailCheck("the ended screen rebuilds otherwise: " + d)
		}
		if !strings.Contains(got.State, "cursor=0") {
			return FailCheck("rebuilt, the cursor is not left hidden: " + got.State)
		}
		return PassCheck(fmt.Sprintf("the ended screen names (%d, %d), the log's last item, and rebuilds in tmux as it was left, the cursor hidden", sc.Page, sc.Item))
	})

	r.Run("proc_2b_a_leaf_delegated_under_a_broad_parent_admits", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		return otherCaller(false)
	})
	r.Run("proc_14_a_grant_covering_the_path_reaches_the_process", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		return otherCaller(true)
	})
	// pfx is this run's own prefix, so records a repeated run left behind
	// never collide with this one's.
	pfx := "v" + stamp + "/"
	// under is the host/process entry narrowed to a prefix and operations:
	// a child of this validator's own entry, so its allowances are named's.
	under := func(prefix string, ops ...string) types.GrantEntry {
		g := named
		g.Resources = types.CapabilityScope{Include: []string{hostprocess.HandlerPattern + "/" + prefix + "*"}}
		g.Operations = types.CapabilityScope{Include: ops}
		return g
	}
	treeAs := func(h held, path string) answer {
		if h.cap.ContentHash.IsZero() {
			return answer{err: fmt.Errorf("no capability to present")}
		}
		params, resource, err := tree.CreateGetRequest(path, "entity")
		if err != nil {
			return answer{err: err}
		}
		env, _, err := client.SendExecuteWithCap(ctx, "entity://"+peer+"/system/tree", "get", params, resource, h.cap, h.sig, nil)
		if err != nil {
			return answer{err: err}
		}
		st, code, resp, err := extractStatusAndCode(env)
		return answer{st, code, resp, err}
	}
	runAt := func(prefix, key string) (hostprocess.Result, answer) {
		p := hostprocess.RunParams{IdempotencyKey: stamp + "-" + key, Program: "/bin/echo", Args: []string{key}, TimeoutMs: 10_000}
		a := exec("run", ns+prefix, p, hostprocess.TypeRun)
		var res hostprocess.Result
		if a.err == nil && a.status == 200 {
			if _, err := decodeResultData(a.resp, &res); err != nil {
				a.err = err
			}
		}
		return res, a
	}

	// PROC-21 (Am. 7 18.2): run's resource is a prefix. A path not ending in
	// / is covered by this validator's grant, so the core admits and the
	// bridge refuses; with no resource the core does not test dimension 3
	// (core §5.2), so the bridge answers that too. A prefix creates the
	// record beneath it.
	r.Run("proc_21_run_names_a_prefix", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		params := hostprocess.RunParams{IdempotencyKey: stamp + "-p21-under", Program: "/bin/echo", TimeoutMs: 10_000}
		if x := exec("run", ns+"p21", params, hostprocess.TypeRun); x.err != nil || x.status != 400 || x.code != "invalid_request" {
			return FailCheck(fmt.Sprintf("run at a path not ending in / answered %d %s (%v), want 400 invalid_request", x.status, x.code, x.err))
		}
		params.IdempotencyKey = stamp + "-p21-absent"
		if x := exec("run", "", params, hostprocess.TypeRun); x.err != nil || x.status != 400 || x.code != "invalid_request" {
			return FailCheck(fmt.Sprintf("run with no resource answered %d %s (%v), want 400 invalid_request", x.status, x.code, x.err))
		}
		res, a := runAt(pfx+"p21/", "p21-prefix")
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run naming %sp21/ answered %d %s (%v), want 200", pfx, a.status, a.code, a.err))
		}
		if _, err := record(pfx + "p21/" + res.Record.ID); err != nil {
			return FailCheck(fmt.Sprintf("no record at host/process/%sp21/%s: %v", pfx, res.Record.ID, err))
		}
		return PassCheck("run at a path not ending in / and run with no resource were each 400 invalid_request; run naming a prefix created its record beneath it")
	})
	// PROC-22 (Am. 7 18.2): a grant over host/process/{pfx}a/* starts and
	// drives under a/, and starts nothing at the namespace or under b/.
	r.Run("proc_22_a_grant_over_a_prefix_is_that_prefixs_processes", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		mine, err := child(under(pfx+"a/", "spawn", "input", "signal"))
		if err != nil {
			return FailCheck("mint the prefix child: " + err.Error())
		}
		hangup := uint64(20_000)
		sp := hostprocess.SpawnParams{IdempotencyKey: stamp + "-p22", Program: "/bin/sh", Args: []string{"-c", "cat"}, IdleHangupMs: &hangup}
		x := execAs(mine, "spawn", ns+pfx+"a/", sp, hostprocess.TypeSpawn)
		var res hostprocess.Result
		if x.err != nil || x.status != 200 {
			return FailCheck(fmt.Sprintf("spawn under a/ answered %d %s (%v), want 200", x.status, x.code, x.err))
		}
		if _, err := decodeResultData(x.resp, &res); err != nil {
			return FailCheck("decode spawn: " + err.Error())
		}
		path := ns + pfx + "a/" + res.Record.ID
		defer execAs(mine, "signal", path, hostprocess.SignalParams{Signal: "kill"}, hostprocess.TypeSignal)
		if y := execAs(mine, "input", path, hostprocess.InputParams{Seq: 0, Bytes: []byte("x")}, hostprocess.TypeInput); y.err != nil || y.status != 200 {
			return FailCheck(fmt.Sprintf("input to its own process answered %d %s (%v), want 200", y.status, y.code, y.err))
		}
		for _, at := range []string{ns, ns + pfx + "b/"} {
			sp.IdempotencyKey = stamp + "-p22-out-" + at[len(at)-2:]
			if y := execAs(mine, "spawn", at, sp, hostprocess.TypeSpawn); y.err != nil || y.status != 403 || y.code != "capability_denied" {
				return FailCheck(fmt.Sprintf("spawn at %s under a grant over a/ answered %d %s (%v), want 403 capability_denied", at, y.status, y.code, y.err))
			}
		}
		return PassCheck("a grant over a/ spawned and drove under a/, and started nothing at host/process/ or under b/")
	})
	// PROC-23 (Am. 8 19.2): a prefix at or under a record's path is refused.
	r.Run("proc_23_a_prefix_under_a_record_is_refused", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		res, a := runAt(pfx+"p23/", "p23")
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s (%v)", a.status, a.code, a.err))
		}
		params := hostprocess.RunParams{IdempotencyKey: stamp + "-p23-under", Program: "/bin/echo", TimeoutMs: 10_000}
		if x := exec("run", ns+pfx+"p23/"+res.Record.ID+"/", params, hostprocess.TypeRun); x.err != nil || x.status != 400 || x.code != "invalid_request" {
			return FailCheck(fmt.Sprintf("run under a record's path answered %d %s (%v), want 400 invalid_request", x.status, x.code, x.err))
		}
		return PassCheck("a prefix under a record's path was 400 invalid_request")
	})
	// PROC-24 (Am. 7 18.2): the prefix is one of the parameters 13.1 compares.
	r.Run("proc_24_a_repeated_key_compares_the_prefix", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		if _, a := runAt(pfx+"p24a/", "p24"); a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s (%v)", a.status, a.code, a.err))
		}
		if _, a := runAt(pfx+"p24b/", "p24"); a.err != nil || a.status != 400 || a.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("the key repeated under another prefix answered %d %s (%v), want 400 invalid_params", a.status, a.code, a.err))
		}
		return PassCheck("a repeated idempotency_key naming another prefix was 400 invalid_params")
	})
	// PROC-25 (Am. 8 19.1): get over host/process/* lists records and reads
	// nothing under host/process-output/.
	r.Run("proc_25_listing_records_reads_no_output", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		res, a := runAt(pfx+"p25/", "p25")
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run answered %d %s (%v)", a.status, a.code, a.err))
		}
		lister, err := child(types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
			Resources: types.CapabilityScope{Include: []string{hostprocess.HandlerPattern + "/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}})
		if err != nil {
			return FailCheck("mint the lister: " + err.Error())
		}
		if x := treeAs(lister, hostprocess.HandlerPattern+"/"+pfx+"p25/"+res.Record.ID); x.err != nil || x.status != 200 {
			return FailCheck(fmt.Sprintf("get of the record under get over host/process/* answered %d %s (%v), want 200", x.status, x.code, x.err))
		}
		if x := treeAs(lister, hostprocess.OutputPattern+"/"+pfx+"p25/"+res.Record.ID+"/output"); x.err != nil || x.status != 403 {
			return FailCheck(fmt.Sprintf("get of its output under get over host/process/* answered %d %s (%v), want 403", x.status, x.code, x.err))
		}
		return PassCheck("get over host/process/* read the record and was refused its output")
	})
	// PROC-26 (Am. 8 19.1): a grant over one process's output subtree reads
	// that output and not a sibling's.
	r.Run("proc_26_one_process_output_and_no_other", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		x1, a := runAt(pfx+"p26/", "p26x")
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run x answered %d %s (%v)", a.status, a.code, a.err))
		}
		y1, a := runAt(pfx+"p26/", "p26y")
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("run y answered %d %s (%v)", a.status, a.code, a.err))
		}
		watcher, err := child(types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
			Resources: types.CapabilityScope{Include: []string{hostprocess.OutputPattern + "/" + pfx + "p26/" + x1.Record.ID + "/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}})
		if err != nil {
			return FailCheck("mint the watcher: " + err.Error())
		}
		if x := treeAs(watcher, hostprocess.OutputPattern+"/"+pfx+"p26/"+x1.Record.ID+"/output"); x.err != nil || x.status != 200 {
			return FailCheck(fmt.Sprintf("get of x's output answered %d %s (%v), want 200", x.status, x.code, x.err))
		}
		if x := treeAs(watcher, hostprocess.OutputPattern+"/"+pfx+"p26/"+y1.Record.ID+"/output"); x.err != nil || x.status != 403 {
			return FailCheck(fmt.Sprintf("get of y's output answered %d %s (%v), want 403", x.status, x.code, x.err))
		}
		return PassCheck("a grant over one process's output subtree read it and was refused a sibling's")
	})
	// PROC-28 (Am. 9 20.1): spawn under a prefix answers a record whose id is
	// the one segment the bridge minted, never the prefix with it; the record
	// is listed at host/process/{prefix}{id}, and log names the prefix.
	r.Run("proc_28_a_record_id_is_the_minted_segment", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		prefix := pfx + "p28/"
		// An idle hangup, as every spawn row expecting 200 sets: without one
		// the spawn asks for a detached process, which §7 leaves to each
		// peer's declared bound, and a peer may refuse it (rust -15-c R-15c-1).
		hangup := uint64(20_000)
		p := hostprocess.SpawnParams{IdempotencyKey: stamp + "-p28", Program: "/bin/echo", Args: []string{"p28"}, IdleHangupMs: &hangup}
		a := exec("spawn", ns+prefix, p, hostprocess.TypeSpawn)
		var res hostprocess.Result
		if a.err == nil && a.status == 200 {
			if _, err := decodeResultData(a.resp, &res); err != nil {
				a.err = err
			}
		}
		if a.err != nil || a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn under %s answered %d %s (%v)", prefix, a.status, a.code, a.err))
		}
		id := res.Record.ID
		if id == "" || strings.Contains(id, "/") {
			return FailCheck(fmt.Sprintf("the record's id is %q, want one segment with no / (the prefix is the path's, not the id's)", id))
		}
		if _, err := record(prefix + id); err != nil {
			return FailCheck(fmt.Sprintf("no record listed at host/process/%s%s: %v", prefix, id, err))
		}
		if want := "/" + peer + "/" + hostprocess.OutputPattern + "/" + prefix + id + "/output"; res.Log != want {
			return FailCheck(fmt.Sprintf("log is %q, want %q", res.Log, want))
		}
		return PassCheck("id " + id + " is one segment, listed at host/process/" + prefix + id + ", log under the prefix")
	})
	r.Run("proc_signal_ends_the_group", func() CheckOutcome {
		if out, ok := r.Require("proc_handler_present"); !ok {
			return out
		}
		hangup := uint64(20_000)
		// The shell starts a background child that would outlive it, named by
		// a marker in its argv ($0 of an inner sh that cannot exec away). After
		// terminate, a second run scans /proc for the marker. The scan builds
		// the marker from two halves, so its own command lines never hold it.
		marker := "hpgrp" + hpStamp()[:12]
		half := len(marker) / 2
		res, a := spawn("group", hostprocess.SpawnParams{Program: "/bin/sh", Args: []string{"-c", `/bin/sh -c "sleep 30; :" ` + marker + ` & sleep 30`}, IdleHangupMs: &hangup})
		if a.status != 200 {
			return FailCheck(fmt.Sprintf("spawn answered %d %s %v", a.status, a.code, a.err))
		}
		time.Sleep(300 * time.Millisecond)
		x := exec("signal", ns+res.Record.ID, hostprocess.SignalParams{Signal: "terminate"}, hostprocess.TypeSignal)
		if x.status != 200 {
			return FailCheck(fmt.Sprintf("signal answered %d %s %v", x.status, x.code, x.err))
		}
		rec, err := waitEnded(res.Record.ID, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		if rec.EndedBy != hostprocess.EndedByCaller {
			return FailCheck(fmt.Sprintf("record %+v, want ended_by caller", rec))
		}
		time.Sleep(300 * time.Millisecond)
		scan := `a=` + marker[:half] + `; b=` + marker[half:] + `; m="$a$b"; for f in /proc/[0-9]*/cmdline; do c=$(tr '\0' ' ' < "$f" 2>/dev/null); case "$c" in *"$m"*) echo alive;; esac; done; echo scanned`
		out, y := run("group-scan", hostprocess.RunParams{Program: "/bin/sh", Args: []string{"-c", scan}})
		if y.status != 200 || !strings.Contains(string(stdout(out)), "scanned") {
			return FailCheck(fmt.Sprintf("the /proc scan answered %d %s, stdout %q", y.status, y.code, stdout(out)))
		}
		if strings.Contains(string(stdout(out)), "alive") {
			return FailCheck("a background child of the signalled process outlived it: signal reached the leader, not the process group (§5.4)")
		}
		return PassCheck("terminate ended the shell and its background child; ended_by caller")
	})

	return r.Results()
}

// hostProcessNotGranted is why the category does not run.
const hostProcessNotGranted = "the connection grant has no entry covering host/process whose allowances name programs; start the target with --host-process --host-process-grant <this identity>=/bin/sh,/bin/echo,/nonexistent/host-process-program:terminal"

// hostProcessEntries is the connection grant's host/process entries whose
// allowances name programs: named, the first naming them by path, and star,
// the first whose programs are ["*"]. An entry is one whose handlers cover
// host/process (capability.MatchesPattern: a wildcard covers it, Am. 5
// 16.1). Either is the zero entry when the grant has none.
func hostProcessEntries(grants []types.GrantEntry) (named, star types.GrantEntry) {
	for _, g := range grants {
		covers := false
		for _, h := range g.Handlers.Include {
			covers = covers || capability.MatchesPattern(hostprocess.HandlerPattern, h)
		}
		for _, x := range g.Handlers.Exclude {
			covers = covers && !capability.MatchesPattern(hostprocess.HandlerPattern, x)
		}
		var a struct {
			Programs []string `cbor:"programs"`
		}
		if !covers || len(g.Allowances) == 0 || ecf.Decode(g.Allowances, &a) != nil || len(a.Programs) == 0 {
			continue
		}
		if len(a.Programs) == 1 && a.Programs[0] == "*" {
			if star.Handlers.Include == nil {
				star = g
			}
		} else if named.Handlers.Include == nil {
			named = g
		}
	}
	return named, star
}

// hostProcessGranted reports whether the connection grant carries a
// host/process entry naming programs: the rows start programs, and an entry
// with none starts nothing (16.4).
func hostProcessGranted(grants []types.GrantEntry) bool {
	named, _ := hostProcessEntries(grants)
	return named.Handlers.Include != nil
}

// hpDelegate is a link under parent, granted by its holder (gkp, gid) to
// grantee, carrying grants, with what presenting it needs.
func hpDelegate(parent heldToken, gkp crypto.Keypair, gid entity.Entity, grantee hash.Hash, grants []types.GrantEntry) (fLink, error) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60_000
	ph := parent.cap.ContentHash
	c, sig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: grantee,
		Parent: &ph, CreatedAt: now - 1000, ExpiresAt: &exp,
	}, gkp, gid)
	if err != nil {
		return fLink{}, err
	}
	inc := map[hash.Hash]entity.Entity{ph: parent.cap, gid.ContentHash: gid, c.ContentHash: c, sig.ContentHash: sig}
	for h, e := range parent.included {
		inc[h] = e
	}
	return fLink{cap: c, sig: sig, inc: inc}, nil
}

// hpStamp is a fresh 128-bit hex, so a run's keys never repeat a prior run's.
func hpStamp() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
