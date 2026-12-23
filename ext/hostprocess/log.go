package hostprocess

import (
	"strconv"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/ext/hostprocess/internal/vt"
)

// screenScrollback is how many lines above the screen a screen carries
// (Am. 11 22.5: the bridge's configuration; rust's is the same).
const screenScrollback = 1000

// keeper is a terminal's emulator and its screen (Am. 11 22.3, 22.4). It is
// fed under the log's lock as each item is appended, so after a flush it
// stands after the last item of the page just bound: the point ① names.
type keeper struct {
	path  string // host/process-output/{prefix}{id}/screen
	term  *vt.Terminal
	bound bool   // a screen is bound
	page  uint64 // where the screen bound last stands
	item  uint64
}

func newKeeper(path string, t Terminal, answers chan<- []byte) *keeper {
	answer := func(b []byte) {
		if mutNoAnswer {
			return
		}
		// A program not reading its input reads no answer either: one
		// the queue cannot take is dropped, never waited on, so the drain
		// never stops on the program's input.
		select {
		case answers <- b:
		default:
		}
	}
	return &keeper{path: path, term: vt.New(int(t.Cols), int(t.Rows), screenScrollback, answer)}
}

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

	screen    *keeper // a terminal's; nil for pipes
	lastItems uint64  // items in the newest page bound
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
	w.mu.Lock()
	defer w.mu.Unlock()
	// A page is never larger than cut.max_bytes (append log Am. 2 §10.1:
	// a reader relies on that bound), so a read longer than the room left
	// in the page is cut across items, and a page closes at the bound.
	for len(b) > 0 {
		for w.pausedLocked() {
			w.released.Wait()
		}
		if w.ended {
			return
		}
		n := len(b)
		if w.cut.MaxBytes > 0 && !mutPageOverCut {
			if room := w.cut.MaxBytes - w.pendingN; w.pendingN < w.cut.MaxBytes && uint64(n) > room {
				n = int(room)
			}
			// A page that cannot close (a bind failed, so the log stays
			// where it is) leaves no room: the rest goes with it.
		}
		item := OutputItem{Channel: channel, Bytes: append([]byte(nil), b[:n]...)}
		b = b[n:]
		if w.screen != nil {
			w.screen.term.Feed(item.Bytes)
		}
		w.appendLocked(item)
	}
}

// resize appends a terminal's resize item (Am. 11 22.2), taking the size
// into the emulator at the same place in the log.
func (w *logWriter) resize(cols, rows uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ended {
		return
	}
	if w.screen != nil {
		w.screen.term.Resize(int(cols), int(rows))
	}
	if mutNoResizeItem {
		return
	}
	w.appendLocked(OutputItem{Channel: ChannelResize, Cols: cols, Rows: rows})
}

func (w *logWriter) appendLocked(item OutputItem) {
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
	w.lastItems = uint64(len(w.pending))
	w.pending, w.pendingN = nil, 0
	if w.retain != nil && w.retain.Overflow == "drop-oldest" {
		for w.held > w.retain.MaxBytes && len(w.sizes) > 1 {
			w.held -= w.sizes[0]
			w.sizes = w.sizes[1:]
			w.oldest++
		}
	}
	// ① (Am. 11 22.4): before the head raises oldest past the screen's page,
	// a screen at the last item of the page just bound. After the page,
	// which a drop never takes; before the head, so a reader of the head
	// and then the screen never finds the screen below the oldest it read.
	drop := w.screen != nil && w.oldest > 0 && (!w.screen.bound || w.screen.page < w.oldest) && !mutNoScreenAtDrop
	if drop && !mutScreenAfterHead {
		if err := w.bindScreenLocked(); err != nil {
			w.failed = err
			return
		}
	}
	if err := w.bindHeadLocked("open", nil); err != nil {
		w.failed = err
		return
	}
	if drop && mutScreenAfterHead {
		if err := w.bindScreenLocked(); err != nil {
			w.failed = err
		}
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
	// ② (Am. 11 22.4): before the head's end, a screen at the log's last
	// item, so an ended terminal shows how it was left. A log with no item
	// has no screen.
	if k := w.screen; k != nil && !mutNoScreenAtEnd && w.next > 0 && !(k.bound && k.page == w.next-1 && k.item == w.lastItems-1) {
		if err := w.bindScreenLocked(); err != nil {
			return err
		}
	}
	return w.bindHeadLocked("ended", &rec)
}

// bindScreenLocked binds the screen as the emulator stands: after the last
// item of the newest page bound. It is rebound in place.
func (w *logWriter) bindScreenLocked() error {
	k := w.screen
	snap := k.term.Snapshot()
	sc := Screen{
		Page:       w.next - 1,
		Item:       w.lastItems - 1,
		Cols:       uint64(snap.Cols),
		Rows:       uint64(snap.Rows),
		Bytes:      snap.Bytes,
		Scrollback: uint64(snap.Scrollback),
		// This bridge never re-adopts a running process (15.6): its
		// emulator read from the first byte.
		Whole:     true,
		WrittenAt: nowMs(),
	}
	ent, err := toEntity(TypeScreen, sc)
	if err != nil {
		return err
	}
	if err := w.bind(k.path, ent); err != nil {
		return err
	}
	k.bound, k.page, k.item = true, sc.Page, sc.Item
	return nil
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
