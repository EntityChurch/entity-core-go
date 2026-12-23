// Package hostprocess is EXTENSION-HOST-PROCESS (the process proposal DRAFT 1
// with Amendments 2 and 3): a host's processes and terminals, reached by
// grant. The bridge starts programs directly, as the host account it runs as,
// for a caller whose grant names this extension literally; every run is
// recorded at host/process/{id}, and a process's output is an append log
// beneath it.
//
// The names this package gives where the text gives none are go's readings,
// recorded before the first build's were read:
// docs/status/HOST-PROCESS-GO-READINGS-2026-12-13.md.
package hostprocess

import (
	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// HandlerPattern is the namespace this extension serves (§3).
const HandlerPattern = "host/process"

// Type tags. The append log leaves its tags to the instance (append log §2).
// The output tags and the one answer for run and spawn are the names both
// builds now use (Band C, settled by the builds; rust -13-i §2): FEED's
// precedent is app/feed/index-head, and a tag with /output/head reads as a
// path beneath the record.
const (
	TypeRecord      = "host/process/record"
	TypeOutputHead  = "host/process/output-head"
	TypeOutputPage  = "host/process/output-page"
	TypeRun         = "host/process/run"
	TypeSpawn       = "host/process/spawn"
	TypeInput       = "host/process/input"
	TypeResize      = "host/process/resize"
	TypeSignal      = "host/process/signal"
	TypeResult      = "host/process/result"
	TypeInputResult = "host/process/input-result"
	TypeScreen      = "host/process/screen"
)

// Process states (§5.1).
const (
	StateStarting  = "starting"
	StateRunning   = "running"
	StateExited    = "exited"
	StateSignalled = "signalled"
	StateLost      = "lost"
)

// What ended a process (§5.1).
const (
	EndedByProcess = "process"
	EndedByTimeout = "timeout"
	EndedByCaller  = "caller"
	EndedByHangup  = "hangup"
	EndedByBridge  = "bridge"
)

// Output channels (§5.2).
const (
	ChannelStdout   = "stdout"
	ChannelStderr   = "stderr"
	ChannelTerminal = "terminal"
	// ChannelResize is a terminal log's resize item (Am. 11 22.2): the size
	// the bridge applied, ordered with the bytes it read.
	ChannelResize = "resize"
)

// Terminal is a pseudo-terminal's size and type (§5.1).
type Terminal struct {
	Cols uint64 `cbor:"cols"`
	Rows uint64 `cbor:"rows"`
	Term string `cbor:"term"`
}

// Record is the process record at host/process/{id} (§5.1, Am. 2 13.1, 13.2).
type Record struct {
	ID             string    `cbor:"id"`
	IdempotencyKey string    `cbor:"idempotency_key"`
	Author         string    `cbor:"author"` // who asked (Am. 5 16.3); authorizes nothing
	Capability     hash.Hash `cbor:"capability"`
	Program        string    `cbor:"program"`
	Args           []string  `cbor:"args"`
	Cwd            string    `cbor:"cwd,omitempty"`
	EnvNames       []string  `cbor:"env_names"`
	Terminal       *Terminal `cbor:"terminal,omitempty"`
	Within         string    `cbor:"within,omitempty"`
	StartedAt      uint64    `cbor:"started_at"`
	State          string    `cbor:"state"`
	EndedAt        *uint64   `cbor:"ended_at,omitempty"`
	ExitCode       *int64    `cbor:"exit_code,omitempty"`
	Signal         string    `cbor:"signal,omitempty"`
	EndedBy        string    `cbor:"ended_by,omitempty"`

	// key is where the record sits under host/process/: {prefix}{id} (Am. 7
	// 18.2). The bridge keeps it beside the record; it never travels, and
	// `id` stays the id the bridge minted.
	key string
}

// Key is the record's place under host/process/: {prefix}{id}.
func (r Record) Key() string { return r.key }

// Ended reports whether the record's state is terminal, or it carries end
// fields: a program the OS refused to start stays starting with ended_at and
// ended_by (R-13h-4), and a restart must not call it lost.
func (r Record) Ended() bool {
	return r.State == StateExited || r.State == StateSignalled || r.State == StateLost || r.EndedAt != nil
}

// OutputItem is one item of output (§5.2, Am. 11 22.2): a byte item, its
// bytes inline or a blob by hash beyond the page's inline bound; or, in a
// terminal's log, a resize item naming the size applied from there on. A
// reader of bytes takes a resize item as one with none.
type OutputItem struct {
	Channel string     `cbor:"channel"`
	Bytes   []byte     `cbor:"bytes,omitempty"`
	Blob    *hash.Hash `cbor:"blob,omitempty"`
	Cols    uint64     `cbor:"cols,omitempty"` // a resize item's
	Rows    uint64     `cbor:"rows,omitempty"`
}

// IsResize reports a resize item (Am. 11 22.2).
func (it OutputItem) IsResize() bool { return it.Channel == ChannelResize }

// Screen is a terminal's screen at host/process-output/{prefix}{id}/screen
// (Am. 11 22.4, Am. 12 23.1–23.3): the state after item `Item` of page
// `Page`, as VT bytes from §23.1's set that rebuild it in a fresh terminal
// of Cols × Rows. Rebound in place; an older screen is not kept.
type Screen struct {
	Page       uint64   `cbor:"page"`
	Item       uint64   `cbor:"item"`
	Cols       uint64   `cbor:"cols"`
	Rows       uint64   `cbor:"rows"`
	Bytes      []byte   `cbor:"bytes"`
	Scrollback uint64   `cbor:"scrollback"`
	Omitted    []string `cbor:"omitted,omitempty"` // go's emulator carries every item of 22.5 and 23.3: absent
	Whole      bool     `cbor:"whole"`
	WrittenAt  uint64   `cbor:"written_at"`
}

// Cut is when a page closes (append log §2).
type Cut struct {
	MaxBytes uint64 `cbor:"max_bytes"`
	MaxMs    uint64 `cbor:"max_ms"`
}

// Retain bounds the log's pages (append log §3.1 rule 8).
type Retain struct {
	MaxBytes uint64 `cbor:"max_bytes"`
	Overflow string `cbor:"overflow"` // "drop-oldest" / "pause"
}

// OutputHead is the append log's head at host/process-output/{prefix}{id}/output.
type OutputHead struct {
	Current   uint64  `cbor:"current"`
	Oldest    uint64  `cbor:"oldest,omitempty"`
	State     string  `cbor:"state"` // "open" / "ended"
	Cut       Cut     `cbor:"cut"`
	Retain    *Retain `cbor:"retain,omitempty"`
	End       *Record `cbor:"end,omitempty"`
	UpdatedAt uint64  `cbor:"updated_at"`
}

// OutputPage is page N of the log, at host/process-output/{prefix}{id}/output/N.
type OutputPage struct {
	Page      uint64       `cbor:"page"`
	Items     []OutputItem `cbor:"items"`
	WrittenAt uint64       `cbor:"written_at"`
}

// RunParams is `run`'s params (§5.1, Am. 2 13.1).
type RunParams struct {
	IdempotencyKey string            `cbor:"idempotency_key"`
	Program        string            `cbor:"program"`
	Args           []string          `cbor:"args"`
	Cwd            string            `cbor:"cwd,omitempty"`
	Env            map[string]string `cbor:"env,omitempty"`
	TimeoutMs      uint64            `cbor:"timeout_ms"`
	MaxOutputBytes *uint64           `cbor:"max_output_bytes,omitempty"`
}

// SpawnParams is `spawn`'s params (§5.1, Am. 2 13.1).
type SpawnParams struct {
	IdempotencyKey string            `cbor:"idempotency_key"`
	Program        string            `cbor:"program"`
	Args           []string          `cbor:"args"`
	Cwd            string            `cbor:"cwd,omitempty"`
	Env            map[string]string `cbor:"env,omitempty"`
	Terminal       *Terminal         `cbor:"terminal,omitempty"`
	Cut            *Cut              `cbor:"cut,omitempty"`
	Retain         *Retain           `cbor:"retain,omitempty"`
	IdleHangupMs   *uint64           `cbor:"idle_hangup_ms,omitempty"`
}

// InputParams is `input`'s params (§5.1, §5.3).
type InputParams struct {
	Seq   uint64 `cbor:"seq"`
	Bytes []byte `cbor:"bytes,omitempty"`
	Close bool   `cbor:"close,omitempty"`
}

// ResizeParams is `resize`'s params (§5.1).
type ResizeParams struct {
	Cols uint64 `cbor:"cols"`
	Rows uint64 `cbor:"rows"`
}

// SignalParams is `signal`'s params (§5.1).
type SignalParams struct {
	Signal string `cbor:"signal"` // interrupt · terminate · hangup · kill
}

// Result is run's and spawn's answer: the record, and its output log's prefix,
// always (the log always exists). run adds its output inline when the total
// is within max_output_bytes; absent means not inline, and an empty list is a
// program that wrote nothing.
type Result struct {
	Record Record        `cbor:"record"`
	Log    string        `cbor:"log"`
	Output *[]OutputItem `cbor:"output,omitempty"`
}

// InputResult is `input`'s answer (§5.1).
type InputResult struct {
	Accepted bool   `cbor:"accepted"`
	NextSeq  uint64 `cbor:"next_seq"`
	State    string `cbor:"state,omitempty"`
}

// toEntity encodes v under typ.
func toEntity(typ string, v any) (entity.Entity, error) {
	raw, err := ecf.Encode(v)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(typ, cbor.RawMessage(raw))
}

// fromEntity decodes e's data into v.
func fromEntity(e entity.Entity, v any) error {
	return ecf.Decode(e.Data, v)
}
