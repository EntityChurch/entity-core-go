package hostprocess

import (
	"strconv"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// logWriter is one process's output as an append log (§5.2; the append-log
// proposal §2–§3): pages written once, numbered densely from 0, each closed at
// the cut, and a head that ends the log with the record's end fields.
//
// It has one writer, the process's drain, so rule 1 holds by construction.
// An empty log, one whose process wrote nothing, has no page: its head says
// oldest 1 and current 0, the lowest page held above the highest written.
type logWriter struct {
	prefix string // host/process/{id}/output
	bind   func(path string, e entity.Entity) error
	cut    Cut
	retain *Retain

	mu       sync.Mutex
	pending  []OutputItem
	pendingN uint64
	timer    *time.Timer
	next     uint64   // the page number the next flush binds
	oldest   uint64   // the lowest page still held
	sizes    []uint64 // bytes of each page from oldest to next-1
	held     uint64   // bytes of the pages held
	ended    bool
	failed   error // the first bind that failed; the log stays open
	released *sync.Cond
}

func newLogWriter(prefix string, cut Cut, retain *Retain, bind func(string, entity.Entity) error) *logWriter {
	w := &logWriter{prefix: prefix, bind: bind, cut: cut, retain: retain}
	w.released = sync.NewCond(&w.mu)
	return w
}

// open binds the head before any page, so a watcher can find the log from the
// moment the process starts.
func (w *logWriter) open() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bindHeadLocked("open", nil)
}

// write appends one segment. Under `pause` it blocks while the pages held
// reach retain.max_bytes, which stops the drain and so fills the OS pipe: the
// program waits (§5.2). It returns once the log is ended.
func (w *logWriter) write(channel string, b []byte) {
	if len(b) == 0 {
		return
	}
	item := OutputItem{Channel: channel, Bytes: append([]byte(nil), b...)}
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.pausedLocked() {
		w.released.Wait()
	}
	if w.ended {
		return
	}
	if len(w.pending) == 0 && w.cut.MaxMs > 0 {
		w.timer = time.AfterFunc(time.Duration(w.cut.MaxMs)*time.Millisecond, w.flushOnTimer)
	}
	w.pending = append(w.pending, item)
	w.pendingN += uint64(len(item.Bytes))
	if w.pendingN >= w.cut.MaxBytes {
		w.flushLocked()
	}
}

func (w *logWriter) pausedLocked() bool {
	return !w.ended && w.retain != nil && w.retain.Overflow == "pause" && w.held >= w.retain.MaxBytes
}

func (w *logWriter) flushOnTimer() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.ended {
		w.flushLocked()
	}
}

// flushLocked closes the page being filled (rule 4): binds it under the next
// number (rules 2, 3), then the head, then applies retention (rule 8).
func (w *logWriter) flushLocked() {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if len(w.pending) == 0 || w.failed != nil {
		return
	}
	page := OutputPage{Page: w.next, Items: w.pending, WrittenAt: nowMs()}
	ent, err := toEntity(TypeOutputPage, page)
	if err == nil {
		err = w.bind(w.prefix+"/"+strconv.FormatUint(w.next, 10), ent)
	}
	if err != nil {
		w.failed = err
		return
	}
	w.sizes = append(w.sizes, w.pendingN)
	w.held += w.pendingN
	w.next++
	w.pending, w.pendingN = nil, 0
	if w.retain != nil && w.retain.Overflow == "drop-oldest" {
		for w.held > w.retain.MaxBytes && len(w.sizes) > 1 {
			w.held -= w.sizes[0]
			w.sizes = w.sizes[1:]
			w.oldest++
		}
	}
	if err := w.bindHeadLocked("open", nil); err != nil {
		w.failed = err
	}
}

// end closes the last page, then ends the log with the record as its end
// record (rule 6). Nothing is written under the prefix after it.
func (w *logWriter) end(rec Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ended {
		return nil
	}
	w.flushLocked()
	w.ended = true
	w.released.Broadcast()
	if w.failed != nil {
		return w.failed
	}
	return w.bindHeadLocked("ended", &rec)
}

// abandon stops writing and leaves the log open (rule 7): the bridge can no
// longer account for the process.
func (w *logWriter) abandon() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
	}
	w.ended = true
	w.released.Broadcast()
}

func (w *logWriter) bindHeadLocked(state string, end *Record) error {
	head := OutputHead{Oldest: w.oldest, State: state, Cut: w.cut, Retain: w.retain, End: end, UpdatedAt: nowMs()}
	if w.next == 0 {
		head.Current, head.Oldest = 0, 1 // no page yet
	} else {
		head.Current = w.next - 1
	}
	ent, err := toEntity(TypeOutputHead, head)
	if err != nil {
		return err
	}
	return w.bind(w.prefix, ent)
}

func nowMs() uint64 { return uint64(time.Now().UnixMilli()) }

// abandonPause releases a writer held at a `pause` bound, so a process being
// ended can drain to its end. What it writes past the bound is kept.
func (w *logWriter) abandonPause() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.retain = nil
	w.released.Broadcast()
}
