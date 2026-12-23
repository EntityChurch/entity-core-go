package hostprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"reflect"
	"strings"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Bounds a peer allows a caller to request (§7). Go's defaults, its readings.
const (
	maxTimeoutMs          = 10 * 60 * 1000
	defaultMaxOutputBytes = 1 << 20
	inputGapHold          = 2 * time.Second
)

var (
	pipeCut     = Cut{MaxBytes: 64 << 10, MaxMs: 1000}
	terminalCut = Cut{MaxBytes: 64 << 10, MaxMs: 50}
	// Nothing releases a paused log (R-13i-2), so no default pauses: a run
	// that printed past the bound would wait for its timeout. run keeps more,
	// since its log is where output past max_output_bytes is read.
	pipeRetain = Retain{MaxBytes: 4 << 20, Overflow: "drop-oldest"}
	runRetain  = Retain{MaxBytes: 64 << 20, Overflow: "drop-oldest"}
	termRetain = Retain{MaxBytes: 4 << 20, Overflow: "drop-oldest"}
)

// Handler is the host/process bridge.
type Handler struct {
	logger *log.Logger

	mu    sync.Mutex
	own   *handler.OwnCode
	cs    store.ContentStore
	li    store.LocationIndex
	live  map[string]*running // by record id
	byKey map[string]string   // idempotency key, scoped by owner → record id
	local crypto.PeerID
	// ended is, per ended process, the next input seq each caller's
	// sequence expected, for the answer §5.1 gives an ended process's input
	// (Am. 4 15.4). Not kept across a restart.
	ended map[string]map[string]uint64
	// watching reports whether a live subscription on this peer covers a
	// qualified path (§5.4's idle hangup). Nil: nothing is watching.
	watching func(path string) bool
}

// SetWatchProbe gives the bridge the peer's question "does a live
// subscription cover this path?" (the subscription engine's Watching), so
// idle hangup spares a process someone is watching (§5.4).
func (h *Handler) SetWatchProbe(f func(path string) bool) {
	h.mu.Lock()
	h.watching = f
	h.mu.Unlock()
}

// watched reports whether a live subscription covers process id's output:
// its head or a page beneath it.
func (h *Handler) watched(id string) bool {
	h.mu.Lock()
	f, local := h.watching, h.local
	h.mu.Unlock()
	if f == nil {
		return false
	}
	prefix := "/" + string(local) + "/" + outputPrefix(id)
	return f(prefix) || f(prefix+"/0")
}

// endedSeq is the next seq caller's sequence on an ended process expected; 0
// when the bridge no longer knows (a process that ended before this bridge
// started) or the caller never sent one.
func (h *Handler) endedSeq(id, caller string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ended[id][caller]
}

// running is a process this bridge holds.
type running struct {
	rec  Record
	proc *proc
	log  *logWriter

	inMu    sync.Mutex
	seqs    map[string]*inputSeq // by caller (Am. 4 15.4: one sequence per caller per process)
	arrived chan struct{}
}

// inputSeq is one caller's input sequence on one process: the next seq it
// expects, and inputs that arrived ahead of it.
type inputSeq struct {
	next uint64
	held map[uint64]InputParams
}

// seqOf is caller's sequence on r, made on its first input. The caller holds
// r.inMu.
func (r *running) seqOf(caller string) *inputSeq {
	q, ok := r.seqs[caller]
	if !ok {
		q = &inputSeq{held: map[uint64]InputParams{}}
		r.seqs[caller] = q
	}
	return q
}

// NewHandler is the bridge, installed by the peer's owner (Am. 1): nothing
// runs until Bind gives it the peer's store and tree, and a grant names it.
func NewHandler(logger *log.Logger) *Handler {
	return &Handler{logger: logger, live: map[string]*running{}, byKey: map[string]string{}, ended: map[string]map[string]uint64{}}
}

func (h *Handler) Name() string { return "host-process" }

// Manifest declares the operations and the bridge's own grant: it writes its
// records under host/process/ and their output logs under
// host/process-output/ (Am. 8 19.1), and nothing else.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: HandlerPattern,
		Name:    "host-process",
		Operations: map[string]types.HandlerOperationSpec{
			"run":    {InputType: TypeRun, OutputType: TypeResult},
			"spawn":  {InputType: TypeSpawn, OutputType: TypeResult},
			"input":  {InputType: TypeInput, OutputType: TypeInputResult},
			"resize": {InputType: TypeResize, OutputType: TypeRecord},
			"signal": {InputType: TypeSignal, OutputType: TypeRecord},
		},
		InternalScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{HandlerPattern + "/*", OutputPattern + "/*"}},
		}},
	}
}

// RegisterTypes registers nothing: the types are this extension's own tags.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

// Bind gives the bridge the peer's store and tree, and marks every record it
// does not hold that never ended as lost (§5.4): after a restart it cannot
// account for them, and asserts nothing more.
func (h *Handler) Bind(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, identity hash.Hash) {
	h.mu.Lock()
	h.cs, h.li, h.local = cs, li, local
	h.own = handler.NewOwnCode(cs, li, local, identity, HandlerPattern)
	h.mu.Unlock()
	for _, e := range li.List(HandlerPattern + "/") {
		// A record sits at any depth under a prefix (Am. 7 18.2); whatever
		// else is bound here (an output log of the layout before Am. 8) is
		// not a record and readRecord passes it over.
		id := strings.TrimPrefix(e.Path[strings.Index(e.Path, HandlerPattern+"/"):], HandlerPattern+"/")
		rec, ok := h.readRecord(id)
		if !ok || rec.Ended() {
			continue
		}
		h.mu.Lock()
		_, held := h.live[id]
		h.mu.Unlock()
		if held {
			continue
		}
		// §5.4: nothing is asserted about the process after this, so no
		// ended_at and no ended_by; its log head is left open (rule 7).
		rec.State = StateLost
		if err := h.bindRecord(rec); err != nil {
			h.logf("record %s could not be marked lost: %v", id, err)
		}
		if rec.IdempotencyKey != "" {
			h.mu.Lock()
			h.byKey[rec.Author+"\x00"+rec.IdempotencyKey] = id
			h.mu.Unlock()
		}
	}
}

// Handle dispatches an operation.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	h.mu.Lock()
	bound := h.own != nil
	h.mu.Unlock()
	if !bound {
		return refusal(503, "service_unavailable", "host/process: the bridge is not bound to the peer's store"), nil
	}
	switch req.Operation {
	case "run":
		return h.handleRun(ctx, req), nil
	case "spawn":
		return h.handleSpawn(req), nil
	case "input":
		return h.handleInput(req), nil
	case "resize":
		return h.handleResize(req), nil
	case "signal":
		return h.handleSignal(req), nil
	}
	return refusal(501, "unsupported_operation", "host/process does not support operation: "+req.Operation), nil
}

// start is what run and spawn share: the resource, the program the grant
// admits, the idempotency key, the record written before the process starts.
type startReq struct {
	key, program string
	args         []string
	cwd          string
	env          map[string]string
	terminal     *Terminal
}

// begin admits a start request and returns the record it wrote, or for a
// repeated key the record that key caused (repeat true, and the process if it
// is still held), or a refusal. A repeat is known by the key, never by the
// record's state: a start the OS refused stays starting.
func (h *Handler) begin(req *handler.Request, op string, s startReq) (rec Record, r *running, repeat bool, _ *handler.Response) {
	hctx := req.Context
	if s.key == "" {
		return Record{}, nil, false, refusal(400, "invalid_params", "host/process: "+op+" requires idempotency_key (Am. 2 13.1)")
	}
	if s.program == "" {
		return Record{}, nil, false, refusal(400, "invalid_params", "host/process: "+op+" requires program")
	}
	prefix, resp := h.startTarget(hctx, op)
	if resp != nil {
		return Record{}, nil, false, resp
	}
	// Am. 7 18.1: the authorizing entry is the first passing one that admits
	// the program and, for a terminal, allows one. Only that entry's
	// allowances apply (core §5.2), so they never combine across entries.
	if _, ok := authorizing(hctx, s.program, s.terminal != nil); !ok {
		first := readAllowances(firstPassing(hctx))
		if !first.admits(s.program) {
			return Record{}, nil, false, refusal(403, "capability_denied", "host/process: no grant entry that passed admits "+fmt.Sprintf("%q", s.program)+" in allowances.programs (Am. 7 18.1)")
		}
		return Record{}, nil, false, refusal(403, "capability_denied", "host/process: no grant entry that passed admits "+fmt.Sprintf("%q", s.program)+" with allowances.terminal (Am. 7 18.1)")
	}
	_, envNames := buildEnv(s.env, s.terminal)
	rec = Record{
		IdempotencyKey: s.key,
		Author:         authorOf(hctx),
		Capability:     authorityHash(hctx),
		Program:        s.program,
		Args:           nonNil(s.args),
		Cwd:            s.cwd,
		EnvNames:       envNames,
		Terminal:       s.terminal,
		State:          StateStarting,
	}
	// A repeated key starts nothing and answers the record it caused; a repeat
	// with other parameters is invalid_params (Am. 2 13.1).
	h.mu.Lock()
	id, seen := h.byKey[rec.Author+"\x00"+s.key]
	h.mu.Unlock()
	if seen {
		prior, ok := h.readRecord(id)
		if !ok {
			return Record{}, nil, false, refusal(500, "storage_error", "host/process: the record a key caused is unreadable")
		}
		if !sameStart(prior, rec) || prefixOf(prior) != prefix {
			return Record{}, nil, false, refusal(400, "invalid_params", "host/process: idempotency_key already started a different process (Am. 2 13.1; the prefix is compared, Am. 7 18.2)")
		}
		h.mu.Lock()
		r = h.live[id]
		h.mu.Unlock()
		return prior, r, true, nil
	}
	rec.ID = h.mintID(prefix)
	rec.key = prefix + rec.ID
	rec.StartedAt = nowMs()
	if err := h.bindRecord(rec); err != nil {
		// A host that cannot write the record does not start the process (§4.5).
		return Record{}, nil, false, refusal(500, "storage_error", "host/process: the record could not be written: "+err.Error())
	}
	h.mu.Lock()
	h.byKey[rec.Author+"\x00"+s.key] = rec.key
	h.mu.Unlock()
	return rec, nil, false, nil
}

func (h *Handler) handleRun(ctx context.Context, req *handler.Request) *handler.Response {
	var p RunParams
	if err := fromEntity(req.Params, &p); err != nil {
		return refusal(400, "invalid_params", "host/process: run params: "+err.Error())
	}
	if p.TimeoutMs == 0 || p.TimeoutMs > maxTimeoutMs {
		return refusal(400, "invalid_params", fmt.Sprintf("host/process: run requires timeout_ms, at most %d (§5.4)", maxTimeoutMs))
	}
	rec, r, repeat, resp := h.begin(req, "run", startReq{key: p.IdempotencyKey, program: p.Program, args: p.Args, cwd: p.Cwd, env: p.Env})
	if resp != nil {
		return resp
	}
	if repeat { // the record it caused
		if r != nil && r.proc != nil {
			<-r.proc.done()
			rec, _ = h.readRecord(rec.key)
		}
		return h.runAnswer(rec, nil, false)
	}
	maxOut := uint64(defaultMaxOutputBytes)
	if p.MaxOutputBytes != nil {
		maxOut = *p.MaxOutputBytes
	}
	var inline []OutputItem
	var total uint64
	var collect sync.Mutex
	retain := runRetain
	r, resp = h.launch(rec, pipeCut, &retain, func(channel string, b []byte) {
		collect.Lock()
		total += uint64(len(b))
		if total <= maxOut {
			inline = append(inline, OutputItem{Channel: channel, Bytes: append([]byte(nil), b...)})
		}
		collect.Unlock()
	}, func(cmdEnv []string, s sink) (*proc, error) {
		cmd, err := command(rec.Program, rec.Args, rec.Cwd, cmdEnv)
		if err != nil {
			return nil, err
		}
		return startPiped(cmd, s.out)
	}, p.Env)
	if resp != nil {
		return resp
	}
	timer := time.AfterFunc(time.Duration(p.TimeoutMs)*time.Millisecond, func() { r.proc.end(EndedByTimeout) })
	select {
	case <-r.proc.done():
	case <-ctx.Done():
		// The caller left; the process runs to its timeout, recorded.
		<-r.proc.done()
	}
	timer.Stop()
	h.settle(r)
	rec, _ = h.readRecord(rec.key)
	collect.Lock()
	defer collect.Unlock()
	return h.runAnswer(rec, inline, total <= maxOut)
}

func (h *Handler) runAnswer(rec Record, inline []OutputItem, whole bool) *handler.Response {
	res := Result{Record: rec, Log: h.logPath(rec.key)}
	if whole {
		if inline == nil {
			inline = []OutputItem{}
		}
		res.Output = &inline
	}
	ent, err := toEntity(TypeResult, res)
	if err != nil {
		return refusal(500, "internal_error", err.Error())
	}
	return &handler.Response{Status: 200, Result: ent}
}

// launch opens the record's output log, starts the program, and marks the
// record running. A start the OS refuses ends the record and answers
// os_refused (§4.2): the bridge's own error, never a capability denial.
func (h *Handler) launch(rec Record, cut Cut, retain *Retain, tap func(string, []byte), start func(env []string, s sink) (*proc, error), env map[string]string) (*running, *handler.Response) {
	lw := newLogWriter(outputPrefix(rec.key), cut, retain, h.bindEntity)
	var answers chan []byte
	if rec.Terminal != nil {
		// A terminal has one screen, kept here, and the program's questions
		// are answered from it, once (Am. 11 22.3, 22.4).
		answers = make(chan []byte, 64)
		lw.screen = newKeeper(screenPath(rec.key), *rec.Terminal, answers)
	}
	if err := lw.open(); err != nil {
		return nil, refusal(500, "storage_error", "host/process: the output log could not be opened: "+err.Error())
	}
	r := &running{rec: rec, log: lw, seqs: map[string]*inputSeq{}, arrived: make(chan struct{}, 1)}
	h.mu.Lock()
	h.live[rec.key] = r
	h.mu.Unlock()
	cmdEnv, _ := buildEnv(env, rec.Terminal)
	out := func(channel string, b []byte) {
		if tap != nil {
			tap(channel, b)
		}
		lw.write(channel, b)
	}
	pr, err := start(cmdEnv, sink{out: out, resized: lw.resize, answers: answers})
	if err != nil {
		h.mu.Lock()
		delete(h.live, rec.key)
		h.mu.Unlock()
		// The program never ran, so §5.1 has no state for it and the OS
		// reported no exit: the record stays starting, ended by the bridge,
		// with no exit_code (§4.5: end fields are what the OS reports;
		// nothing is invented). A reading, R-13h-4.
		now := nowMs()
		rec.EndedAt, rec.EndedBy = &now, EndedByBridge
		_ = h.bindRecord(rec)
		_ = lw.end(rec)
		var refused osRefusal
		if errors.As(err, &refused) {
			return nil, refusal(403, "os_refused", "host/process: the host refused to start the program: "+refused.Error())
		}
		return nil, refusal(500, "internal_error", err.Error())
	}
	r.proc = pr
	r.rec.State = StateRunning
	if err := h.bindRecord(r.rec); err != nil {
		h.logf("record %s could not be marked running: %v", rec.key, err)
	}
	return r, nil
}

// settle writes a process's end: the record's end fields from what the OS
// reported (§4.5), then the log's end with them (§5.2).
func (h *Handler) settle(r *running) {
	r.inMu.Lock()
	rec := r.rec
	r.inMu.Unlock()
	r.proc.finish(&rec)
	if err := h.bindRecord(rec); err != nil {
		h.logf("record %s end could not be written: %v", rec.key, err)
	}
	if err := r.log.end(rec); err != nil {
		h.logf("output of %s could not be ended: %v", rec.key, err)
	}
	r.inMu.Lock()
	r.rec = rec
	next := make(map[string]uint64, len(r.seqs))
	for caller, q := range r.seqs {
		next[caller] = q.next
	}
	r.inMu.Unlock()
	h.mu.Lock()
	delete(h.live, rec.key)
	h.ended[rec.key] = next
	h.mu.Unlock()
}

func (h *Handler) handleSignal(req *handler.Request) *handler.Response {
	r, ended, resp := h.process(req)
	if resp != nil {
		return resp
	}
	var p SignalParams
	if err := fromEntity(req.Params, &p); err != nil {
		return refusal(400, "invalid_params", "host/process: signal params: "+err.Error())
	}
	sig, ok := signalNames[p.Signal]
	if !ok {
		return refusal(400, "invalid_params", "host/process: signal is one of interrupt, terminate, hangup, kill")
	}
	if r == nil { // ended: nothing to signal; the answer is its state (§5.1)
		ent, _ := toEntity(TypeRecord, ended)
		return &handler.Response{Status: 200, Result: ent}
	}
	r.proc.mu.Lock()
	if r.proc.endedBy == "" {
		r.proc.endedBy = EndedByCaller
	}
	r.proc.mu.Unlock()
	if err := r.proc.signalGroup(sig); err != nil {
		return refusal(403, "os_refused", "host/process: "+err.Error())
	}
	r.inMu.Lock()
	rec := r.rec
	r.inMu.Unlock()
	ent, _ := toEntity(TypeRecord, rec)
	return &handler.Response{Status: 200, Result: ent}
}

// process is the process input, resize and signal name. The core admitted
// the request by a grant covering host/process/{id}, whoever started the
// process (Am. 5 16.3); the bridge adds no rule. Each is an ordinary authored
// request; a connection never authorizes one. It answers the process held
// here, or nil and the record when the process has ended: each operation
// answers an ended process with its state (§5.1), never with an error code no
// specification defines.
func (h *Handler) process(req *handler.Request) (*running, Record, *handler.Response) {
	hctx := req.Context
	id, resp := recordID(hctx)
	if resp != nil {
		return nil, Record{}, resp
	}
	h.mu.Lock()
	r, live := h.live[id]
	h.mu.Unlock()
	rec, ok := h.readRecord(id)
	if !ok {
		return nil, Record{}, refusal(404, "not_found", "host/process: no process "+id)
	}
	if !live || r.proc == nil {
		return nil, rec, nil
	}
	return r, rec, nil
}

// recordID is the record the request's resource names:
// host/process/{prefix}{id}, answered as its key, {prefix}{id} (Am. 7 18.2).
// A path ending in "/" or holding an empty segment names no record.
func recordID(hctx *handler.HandlerContext) (string, *handler.Response) {
	subject, resp := hctx.ResourceSubject("host/process")
	if resp != nil {
		return "", resp
	}
	i := strings.Index(subject, HandlerPattern+"/")
	if i < 0 {
		return "", refusal(400, "invalid_resource", "host/process: the resource names no process")
	}
	key := subject[i+len(HandlerPattern)+1:]
	if key == "" || strings.HasSuffix(key, "/") || strings.Contains(key, "//") {
		return "", refusal(400, "invalid_resource", "host/process: the resource names no process")
	}
	return key, nil
}

// --- the record and the log, in the tree -----------------------------------

// OutputPattern is the namespace the output logs sit under (Am. 8 19.1): a
// subtree of its own, so a grant that lists records reads no output.
const OutputPattern = "host/process-output"

// outputPrefix is the output log of the record at host/process/{key}:
// host/process-output/{key}/output.
func outputPrefix(key string) string { return OutputPattern + "/" + key + "/output" }

// screenPath is a terminal's screen, beside its log (Am. 11 22.4, 22.7):
// host/process-output/{key}/screen, so a grant that reads the output reads
// the screen, and no other grant does.
func screenPath(key string) string { return OutputPattern + "/" + key + "/screen" }

// logPath is the `log` an answer carries: the output log's path in absolute
// form, /{this peer}/host/process-output/{prefix}{id}/output (Am. 8 19.1;
// invariant 4; rust G-13l-1). The
// answer is handed on, to a pane on another peer or across a relay, and a
// peer-relative path would name the reader's own tree.
func (h *Handler) logPath(id string) string {
	h.mu.Lock()
	local := h.local
	h.mu.Unlock()
	return "/" + string(local) + "/" + outputPrefix(id)
}

func (h *Handler) bindRecord(rec Record) error {
	ent, err := toEntity(TypeRecord, rec)
	if err != nil {
		return err
	}
	return h.bindEntity(HandlerPattern+"/"+rec.key, ent)
}

// bindEntity binds e at path through the bridge's own grant (core -C Am. 8
// §14), never the caller's.
func (h *Handler) bindEntity(path string, e entity.Entity) error {
	h.mu.Lock()
	own, cs := h.own, h.cs
	h.mu.Unlock()
	if _, err := cs.Put(e); err != nil {
		return err
	}
	return own.Index().Set(path, e.ContentHash)
}

func (h *Handler) readRecord(id string) (Record, bool) {
	h.mu.Lock()
	cs, li := h.cs, h.li
	h.mu.Unlock()
	hv, ok := li.Get(HandlerPattern + "/" + id)
	if !ok {
		return Record{}, false
	}
	e, ok := cs.Get(hv)
	if !ok || e.Type != TypeRecord {
		return Record{}, false
	}
	var rec Record
	if err := fromEntity(e, &rec); err != nil {
		return Record{}, false
	}
	rec.key = id
	return rec, true
}

// --- small things -----------------------------------------------------------

// authorOf is who asked: the request's author (core §4.2a), by its peer id
// when the identity resolves to one, else by its identity hash, never the
// connection that carried the request. It records and scopes; it authorizes
// nothing (Am. 5 16.3).
func authorOf(hctx *handler.HandlerContext) string {
	if hctx.Author != "" {
		return string(hctx.Author)
	}
	return hctx.AuthorHash.String()
}

func authorityHash(hctx *handler.HandlerContext) hash.Hash {
	a, _ := hctx.ActAuthority()
	return a.ContentHash
}

func sameStart(a, b Record) bool {
	return a.Program == b.Program && reflect.DeepEqual(nonNil(a.Args), nonNil(b.Args)) && a.Cwd == b.Cwd &&
		reflect.DeepEqual(a.EnvNames, b.EnvNames) && reflect.DeepEqual(a.Terminal, b.Terminal)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// mintID is a new id under prefix that is no segment in use as a prefix at
// that level (Am. 8 19.2): a record's output subtree must never hold
// another's.
func (h *Handler) mintID(prefix string) string {
	h.mu.Lock()
	li := h.li
	h.mu.Unlock()
	for {
		id := newID()
		if len(li.List(HandlerPattern+"/"+prefix+id+"/")) == 0 {
			return id
		}
	}
}

// prefixOf is the prefix a record was started under: its key without its id.
func prefixOf(rec Record) string { return strings.TrimSuffix(rec.key, rec.ID) }

// newID is an id of 128 random bits, never the host's process id (§6 q6).
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func (h *Handler) logf(format string, args ...any) {
	if h.logger != nil {
		h.logger.Printf("[host/process] "+format, args...)
	}
}

// Close ends every process the bridge holds, recorded as ended by the bridge,
// and waits for their ends to be written: at shutdown nothing is left running
// that a restart would have to call lost.
func (h *Handler) Close() error {
	h.endAll()
	return nil
}

func (h *Handler) endAll() {
	h.mu.Lock()
	held := make([]*running, 0, len(h.live))
	for _, r := range h.live {
		if r.proc != nil {
			held = append(held, r)
		}
	}
	h.mu.Unlock()
	var wg sync.WaitGroup
	for _, r := range held {
		wg.Add(1)
		go func(r *running) {
			defer wg.Done()
			r.proc.end(EndedByBridge)
			r.log.abandonPause()
			<-r.proc.done()
		}(r)
	}
	wg.Wait()
	// settle runs on each process's own goroutine; give it the moment it takes.
	for deadline := time.Now().Add(killGrace); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		h.mu.Lock()
		n := len(h.live)
		h.mu.Unlock()
		if n == 0 {
			return
		}
	}
}
