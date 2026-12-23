package hostprocess

import (
	"errors"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
)

func (h *Handler) handleSpawn(req *handler.Request) *handler.Response {
	var p SpawnParams
	if err := fromEntity(req.Params, &p); err != nil {
		return refusal(400, "invalid_params", "host/process: spawn params: "+err.Error())
	}
	if p.Terminal != nil && !terminalSupported {
		return refusal(501, "unsupported_operation", "host/process: this host opens no terminal")
	}
	// A terminal names its size and type; there is no default for two seats
	// to disagree on (rust -13-i §2).
	if t := p.Terminal; t != nil && (t.Cols == 0 || t.Rows == 0 || t.Cols > 65535 || t.Rows > 65535 || t.Term == "") {
		return refusal(400, "invalid_params", "host/process: terminal needs cols and rows in 1..65535, and term")
	}
	// Nothing in the text releases a paused log: §5.1 defines no operation a
	// reader can release it with, and a spawned process is no instance that
	// would (append log rule 8). A process under pause with a reader would
	// stall at the bound for good, so pause is refused until that is ruled
	// (R-13i-2), before any record is written.
	if p.Retain != nil && p.Retain.Overflow == "pause" {
		return refusal(400, "invalid_params", "host/process: retain.overflow pause is not offered: nothing releases a paused log (R-13i-2)")
	}
	rec, _, repeat, resp := h.begin(req, "spawn", startReq{key: p.IdempotencyKey, program: p.Program, args: p.Args, cwd: p.Cwd, env: p.Env, terminal: p.Terminal})
	if resp != nil {
		return resp
	}
	if repeat { // the record it caused
		return h.spawnAnswer(rec)
	}
	cut, retain := pipeCut, pipeRetain
	if p.Terminal != nil {
		cut, retain = terminalCut, termRetain
	}
	if p.Cut != nil {
		// A request's cut is honored within the peer's bounds (§5.2).
		if p.Cut.MaxMs > 0 && p.Cut.MaxMs < cut.MaxMs {
			cut.MaxMs = p.Cut.MaxMs
		}
		if p.Cut.MaxBytes > 0 && p.Cut.MaxBytes < cut.MaxBytes {
			cut.MaxBytes = p.Cut.MaxBytes
		}
	}
	if p.Retain != nil && p.Retain.MaxBytes > 0 && p.Retain.MaxBytes <= retain.MaxBytes && p.Retain.Overflow == "drop-oldest" {
		retain = *p.Retain
	}
	r, resp := h.launch(rec, cut, &retain, nil, func(env []string, s sink) (*proc, error) {
		cmd, err := command(rec.Program, rec.Args, rec.Cwd, env)
		if err != nil {
			return nil, err
		}
		if p.Terminal != nil {
			return startTerminal(cmd, *p.Terminal, s)
		}
		return startPiped(cmd, s.out)
	}, p.Env)
	if resp != nil {
		return resp
	}
	go func() {
		<-r.proc.done()
		h.settle(r)
	}()
	if p.IdleHangupMs != nil && *p.IdleHangupMs > 0 {
		go h.idleHangup(r, time.Duration(*p.IdleHangupMs)*time.Millisecond)
	}
	r.inMu.Lock()
	rec = r.rec
	r.inMu.Unlock()
	return h.spawnAnswer(rec)
}

// spawnAnswer is spawn's answer: the record, and where its output is.
func (h *Handler) spawnAnswer(rec Record) *handler.Response {
	ent, err := toEntity(TypeResult, Result{Record: rec, Log: h.logPath(rec.key)})
	if err != nil {
		return refusal(500, "internal_error", err.Error())
	}
	return &handler.Response{Status: 200, Result: ent}
}

// idleHangup sends hangup to a spawned process that has had no input and no
// live subscription on its output for d (§5.4). A watcher keeps a process
// running; it grants nothing (R-13i-4 item 2). Absent a watch probe (no
// subscription engine wired) nothing can be watching, and input alone counts.
func (h *Handler) idleHangup(r *running, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-r.proc.done():
			return
		case <-r.arrived:
			if !t.Stop() {
				<-t.C
			}
			t.Reset(d)
		case <-t.C:
			if h.watched(r.rec.key) {
				t.Reset(d)
				continue
			}
			r.proc.mu.Lock()
			if r.proc.endedBy == "" {
				r.proc.endedBy = EndedByHangup
			}
			r.proc.mu.Unlock()
			_ = r.proc.signalGroup(signalNames["hangup"])
			return
		}
	}
}

// handleInput applies input in the caller's own seq order (§5.3, Am. 4 15.4:
// one sequence per caller per process; callers interleave by arrival): a
// repeated seq is accepted and not applied again, one ahead of the next
// expected is held for a bounded time and then refused input_gap naming the
// expected seq. An input carrying neither bytes nor close is a sequenced
// no-op, which is how a caller that lost its count learns next_seq.
func (h *Handler) handleInput(req *handler.Request) *handler.Response {
	r, ended, resp := h.process(req)
	if resp != nil {
		return resp
	}
	var p InputParams
	if err := fromEntity(req.Params, &p); err != nil {
		return refusal(400, "invalid_params", "host/process: input params: "+err.Error())
	}
	caller := authorOf(req.Context)
	if r == nil { // ended: not accepted, and its state (§5.1)
		return inputAnswer(false, h.endedSeq(ended.key, caller), ended.State)
	}
	if p.Close && r.proc.tty != nil {
		// §5.3: a terminal has no end of input apart from its bytes.
		return refusal(400, "invalid_params", "host/process: close does not apply to a terminal; end-of-file is a byte")
	}
	select {
	case r.arrived <- struct{}{}:
	default:
	}
	deadline := time.Now().Add(inputGapHold)
	r.inMu.Lock()
	defer r.inMu.Unlock()
	q := r.seqOf(caller)
	for p.Seq > q.next {
		q.held[p.Seq] = p
		r.inMu.Unlock()
		time.Sleep(10 * time.Millisecond)
		r.inMu.Lock()
		if _, still := q.held[p.Seq]; !still {
			return inputAnswer(true, q.next, "") // applied by its predecessor
		}
		if time.Now().After(deadline) {
			delete(q.held, p.Seq)
			return refusal(409, "input_gap", "host/process: input seq "+itoa(p.Seq)+" is ahead; expected "+itoa(q.next)+" (§5.3)")
		}
	}
	if p.Seq < q.next {
		return inputAnswer(true, q.next, "") // a repeat: accepted, not applied again
	}
	for {
		if err := r.apply(p); err != nil {
			return inputAnswer(false, q.next, r.rec.State)
		}
		q.next++
		next, ok := q.held[q.next]
		if !ok {
			break
		}
		delete(q.held, q.next)
		p = next
	}
	return inputAnswer(true, q.next, "")
}

// apply writes one input's bytes, then closes standard input when asked. A
// terminal has no end of input apart from its bytes (§5.3). The caller holds
// r.inMu.
func (r *running) apply(p InputParams) error {
	if len(p.Bytes) > 0 {
		var err error
		if r.proc.term != nil {
			err = r.proc.term.write(p.Bytes)
		} else if r.proc.stdin != nil {
			_, err = r.proc.stdin.Write(p.Bytes)
		}
		if err != nil {
			return err
		}
	}
	if p.Close && r.proc.tty == nil && r.proc.stdin != nil {
		err := r.proc.stdin.Close()
		r.proc.stdin = nil
		return err
	}
	return nil
}

func inputAnswer(accepted bool, next uint64, state string) *handler.Response {
	ent, err := toEntity(TypeInputResult, InputResult{Accepted: accepted, NextSeq: next, State: state})
	if err != nil {
		return refusal(500, "internal_error", err.Error())
	}
	return &handler.Response{Status: 200, Result: ent}
}

// handleResize sets a terminal's size and answers the record as spawn wrote
// it (Am. 4 15.7; Am. 11 22.1: the record's terminal is the size it started
// at). The size is applied by the terminal's reader and logged as a resize
// item where it took effect (22.2); the size already in effect applies and
// logs nothing. An ended terminal has nothing to resize and answers its
// record; a process with no terminal is refused.
func (h *Handler) handleResize(req *handler.Request) *handler.Response {
	r, ended, resp := h.process(req)
	if resp != nil {
		return resp
	}
	var p ResizeParams
	if err := fromEntity(req.Params, &p); err != nil {
		return refusal(400, "invalid_params", "host/process: resize params: "+err.Error())
	}
	rec := ended
	if r != nil {
		r.inMu.Lock()
		rec = r.rec
		r.inMu.Unlock()
	}
	if rec.Terminal == nil {
		return refusal(400, "invalid_params", "host/process: the process has no terminal")
	}
	if p.Cols == 0 || p.Rows == 0 || p.Cols > 65535 || p.Rows > 65535 {
		return refusal(400, "invalid_params", "host/process: resize needs cols and rows in 1..65535")
	}
	if r != nil && r.proc.term != nil {
		if err := r.proc.term.resize(p.Cols, p.Rows); err != nil && !errors.Is(err, errTerminalEnded) {
			return refusal(403, "os_refused", "host/process: "+err.Error())
		}
	}
	ent, err := toEntity(TypeRecord, rec)
	if err != nil {
		return refusal(500, "internal_error", err.Error())
	}
	return &handler.Response{Status: 200, Result: ent}
}

func itoa(n uint64) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = digits[n%10]
		n /= 10
	}
	return string(b[i:])
}
