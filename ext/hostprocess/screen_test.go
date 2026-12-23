//go:build linux

package hostprocess

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/ext/hostprocess/internal/tmuxread"
)

// The rows of Am. 11 §22.10 at the bridge, with §23.4's PROC-31.

func (r *rig) spawnTerminal(key string, cols, rows uint64, cut *Cut, retain *Retain, args ...string) Result {
	r.t.Helper()
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		r.t.Fatalf("no /dev/ptmx: a terminal row cannot run here: %v", err)
	}
	g := r.grant(literal(true, "/bin/sh"))
	resp := r.call(g, "spawn", HandlerPattern+"/", SpawnParams{IdempotencyKey: key, Program: "/bin/sh", Args: args,
		Terminal: &Terminal{Cols: cols, Rows: rows, Term: "xterm-256color"}, Cut: cut, Retain: retain}, TypeSpawn)
	if resp.Status != 200 {
		r.t.Fatalf("spawn: %d %s", resp.Status, code(resp))
	}
	var res Result
	_ = fromEntity(resp.Result, &res)
	return res
}

// pages is the log's pages held, oldest to current.
func (r *rig) pages(id string) (OutputHead, []OutputPage) {
	r.t.Helper()
	head := r.head(id)
	var out []OutputPage
	for n := head.Oldest; n <= head.Current && head.Oldest <= head.Current; n++ {
		hv, ok := r.li.Get(outputPrefix(id) + "/" + itoa(n))
		if !ok {
			continue // dropped since the head was read
		}
		e, _ := r.cs.Get(hv)
		var page OutputPage
		if err := fromEntity(e, &page); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, page)
	}
	return head, out
}

func (r *rig) screen(id string) (Screen, bool) {
	r.t.Helper()
	hv, ok := r.li.Get(screenPath(id))
	if !ok {
		return Screen{}, false
	}
	e, _ := r.cs.Get(hv)
	if e.Type != TypeScreen {
		r.t.Fatalf("the screen holds a %q, want %q", e.Type, TypeScreen)
	}
	var sc Screen
	if err := fromEntity(e, &sc); err != nil {
		r.t.Fatal(err)
	}
	return sc, true
}

func itemsText(pages []OutputPage) string {
	var b strings.Builder
	for _, p := range pages {
		for _, it := range p.Items {
			b.Write(it.Bytes)
		}
	}
	return b.String()
}

func (r *rig) waitFor(within time.Duration, what string, ok func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%s did not happen within %s", what, within)
		}
	}
}

// PROC-29 (22.1, 22.2): a terminal spawned at 80×24 and resized to 100×30 has
// one resize item {100, 30} in its log, before the bytes the program writes
// once it reads its new size; a second resize to 100×30 appends nothing; the
// record's terminal is 80×24 throughout. Mutations: mut_noresizeitem → no
// item, red; mut_samesizelogged → two items, red.
func TestPROC29_AResizeIsAnItemInTheLog(t *testing.T) {
	r := newRig(t)
	res := r.spawnTerminal("p29", 80, 24, nil, nil, "-c", "read x; stty size; read y")
	id := res.Record.ID
	path := HandlerPattern + "/" + id
	g := r.grant(literal(true, "/bin/sh"))
	for i := 0; i < 2; i++ {
		resp := r.call(g, "resize", path, ResizeParams{Cols: 100, Rows: 30}, TypeResize)
		if resp.Status != 200 {
			t.Fatalf("resize %d: %d %s", i, resp.Status, code(resp))
		}
		var rec Record
		_ = fromEntity(resp.Result, &rec)
		if rec.Terminal == nil || rec.Terminal.Cols != 80 || rec.Terminal.Rows != 24 {
			t.Fatalf("resize answered the record's terminal as %+v, want 80×24 as spawn wrote it (22.1)", rec.Terminal)
		}
	}
	r.call(g, "input", path, InputParams{Seq: 0, Bytes: []byte("go\n")}, TypeInput)
	r.waitFor(5*time.Second, "the program's size", func() bool {
		_, pages := r.pages(id)
		return strings.Contains(itemsText(pages), "30 100")
	})
	r.call(g, "input", path, InputParams{Seq: 1, Bytes: []byte("\n")}, TypeInput)
	rec := r.waitEnded(id)
	if rec.Terminal == nil || rec.Terminal.Cols != 80 || rec.Terminal.Rows != 24 {
		t.Fatalf("the record's terminal is %+v, want 80×24 throughout", rec.Terminal)
	}
	_, pages := r.pages(id)
	var resizes []OutputItem
	sizeAt, resizeAt := -1, -1
	n := 0
	for _, p := range pages {
		for _, it := range p.Items {
			if it.IsResize() {
				resizes = append(resizes, it)
				resizeAt = n
			} else if bytes.Contains(it.Bytes, []byte("30 100")) && sizeAt < 0 {
				sizeAt = n
			}
			n++
		}
	}
	if len(resizes) != 1 {
		t.Fatalf("the log holds %d resize items %+v, want one: a second resize to the size in effect appends nothing", len(resizes), resizes)
	}
	if it := resizes[0]; it.Cols != 100 || it.Rows != 30 || len(it.Bytes) != 0 || it.Blob != nil {
		t.Fatalf("the resize item is %+v, want {resize, 100, 30}", it)
	}
	if sizeAt < 0 || resizeAt > sizeAt {
		t.Fatalf("the resize item is item %d and the program's new size item %d: the item must come first", resizeAt, sizeAt)
	}
}

// PROC-30 (22.3): a program writes CSI 6 n and prints what it reads back.
// With nothing subscribed to its output, one reply arrives, naming the
// cursor position, and no second follows. Mutation: mut_noanswer → the
// program waits for an answer that never comes, red.
func TestPROC30_TheBridgeAnswersTheProgramOnce(t *testing.T) {
	r := newRig(t)
	res := r.spawnTerminal("p30", 80, 24, nil, nil, "-c",
		`stty raw -echo; printf '\033[3;5H\033[6n'; head -c 6 | od -An -tx1; timeout 1 head -c 1 | od -An -tx1; printf 'END'`)
	id := res.Record.ID
	defer r.call(r.grant(literal(true, "/bin/sh")), "signal", HandlerPattern+"/"+id, SignalParams{Signal: "kill"}, TypeSignal)
	r.waitFor(6*time.Second, "the program's END after its one answer", func() bool {
		_, pages := r.pages(id)
		return strings.Contains(itemsText(pages), "END")
	})
	_, pages := r.pages(id)
	out := itemsText(pages)
	if got := strings.Count(out, "1b 5b 33 3b 35 52"); got != 1 {
		t.Fatalf("the program read %d cursor reports %q, want one naming 3;5", got, out)
	}
	tail := out[strings.Index(out, "1b 5b 33 3b 35 52")+len("1b 5b 33 3b 35 52"):]
	if strings.Contains(strings.TrimSuffix(strings.TrimSpace(tail), "END"), "1b") {
		t.Fatalf("a second answer arrived: %q", tail)
	}
}

// stream is a fixture's every byte: the program writes exactly these, raw.
func shPrintf(stream string) []string {
	return []string{"-c", `stty raw -echo; printf '%s' "$1"; sleep 2`, "sh", stream}
}

// PROC-31 (22.4, Am. 12 23.4): a terminal with a small retain switches to the
// alternate screen, turns on bracketed paste, then writes past the bound.
// Once oldest is above 0 a screen is bound with its page at or above
// oldest, and in a terminal other than the bridge's own (tmux) a fresh one
// given the screen's bytes and then the items after its position shows the
// same cells, cursor and modes as one given every byte. Mutation:
// mut_noscreenatdrop → no screen, red. (§23.4's three are the emulator's:
// internal/vt.)
func TestPROC31_TheScreenRebuildsWhatADropRemoved(t *testing.T) {
	tm := tmuxread.New(t)
	r := newRig(t)
	var b strings.Builder
	// An erase under a pen (23.2) on row 2, kept on the screen by a scroll
	// region the lines scroll inside.
	b.WriteString("\x1b]2;proc-31\x1b\\normal screen\r\n\x1b[?1049h\x1b[?2004h\x1b[1;44m top \x1b[0m\x1b[2;1H\x1b[4;41m\x1b[K\x1b[0m\x1b[5;20r\x1b[5;1H")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "\x1b[3%dmline %03d\x1b[0m of the alternate screen\r\n", i%8, i)
	}
	b.WriteString("\x1b[5;10Hlast")
	stream := b.String()
	res := r.spawnTerminal("p31", 60, 20, &Cut{MaxBytes: 512, MaxMs: 20}, &Retain{MaxBytes: 2048, Overflow: "drop-oldest"}, shPrintf(stream)...)
	id := res.Record.ID
	r.waitFor(5*time.Second, "the stream's last bytes in the log", func() bool {
		_, pages := r.pages(id)
		return strings.HasSuffix(itemsText(pages), "last")
	})
	head, pages := r.pages(id)
	if !(head.Oldest > 0 && head.Oldest <= head.Current) { // a drop: Am. 13 section 24
		t.Fatalf("the log never dropped a page (head %+v): the row writes past retain", head)
	}
	sc, ok := r.screen(id)
	if !ok {
		t.Fatalf("oldest is %d and no screen is bound (22.4 ①)", head.Oldest)
	}
	if sc.Page < head.Oldest {
		t.Fatalf("the screen stands at page %d, below oldest %d", sc.Page, head.Oldest)
	}
	if !sc.Whole || len(sc.Omitted) != 0 || sc.Cols != 60 || sc.Rows != 20 {
		t.Fatalf("the screen is %+v, want whole, nothing omitted, 60×20", sc)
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
	want := tm.Read(60, 20, []byte(stream), []byte("\x1b[?1049lX"))
	got := tm.Read(60, 20, fromScreen, []byte("\x1b[?1049lX"))
	want.Answers, got.Answers = "", ""
	if want != got {
		t.Fatalf("rebuilt in tmux from the screen and the items after it, the terminal differs from one given every byte:\n%s", tmuxread.Diff(want, got))
	}
	if !got.Paste {
		t.Fatalf("bracketed paste did not survive the drop")
	}
}

// PROC-32 (22.4 ②): an ended terminal's screen names the log's last item,
// and rebuilds how it was left, the cursor hidden. Mutation:
// mut_noscreenatend → no screen, red.
func TestPROC32_AnEndedTerminalShowsHowItWasLeft(t *testing.T) {
	tm := tmuxread.New(t)
	r := newRig(t)
	// An erase under a pen (23.2), then a full row: the cursor is left
	// waiting to wrap (23.1, 23.3), and the probe's character wraps.
	stream := "hello \x1b[1;31mred\x1b[0m\r\n\x1b[4;41m\x1b[K\x1b[0m\r\n\x1b)0\x0elqk\x0f\r\n" + strings.Repeat("w", 40) + "\x1b[?25l"
	res := r.spawnTerminal("p32", 40, 10, nil, nil, "-c", `stty raw -echo; printf '%s' "$1"`, "sh", stream)
	id := res.Record.ID
	r.waitEnded(id)
	r.waitFor(2*time.Second, "the log's end", func() bool { return r.head(id).State == "ended" })
	head, pages := r.pages(id)
	sc, ok := r.screen(id)
	if !ok {
		t.Fatalf("an ended terminal has no screen (22.4 ②)")
	}
	last := pages[len(pages)-1]
	if sc.Page != head.Current || sc.Item != uint64(len(last.Items)-1) {
		t.Fatalf("the ended screen stands at (%d, %d), want the log's last item (%d, %d)", sc.Page, sc.Item, head.Current, len(last.Items)-1)
	}
	want := tm.Read(40, 10, []byte(stream), []byte("q"))
	got := tm.Read(40, 10, sc.Bytes, []byte("q"))
	want.Answers, got.Answers = "", ""
	if want != got {
		t.Fatalf("the ended screen rebuilds otherwise:\n%s", tmuxread.Diff(want, got))
	}
	if !strings.Contains(got.State, "cursor=0") {
		t.Fatalf("the cursor is not left hidden: %s", got.State)
	}
}

// 22.4 ①'s order, as a value (rust -20-c §4: the wire never sees the window
// between two binds): at a flush that raises oldest past the screen's page,
// the page, then the screen, then the head. A log with no item binds no
// screen at its end. Mutation: mut_screenafterhead → red.
func TestTheScreenIsBoundBetweenThePageAndTheHead(t *testing.T) {
	var mu sync.Mutex
	var binds []string
	bind := func(path string, e entity.Entity) error {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(path, "/screen"):
			binds = append(binds, "screen")
		case strings.HasSuffix(path, "/output"):
			var h OutputHead
			_ = fromEntity(e, &h)
			binds = append(binds, fmt.Sprintf("head(oldest %d)", h.Oldest))
		default:
			binds = append(binds, "page")
		}
		return nil
	}
	w := newLogWriter("host/process-output/x/output", Cut{MaxBytes: 10}, &Retain{MaxBytes: 15, Overflow: "drop-oldest"}, bind)
	w.screen = newKeeper("host/process-output/x/screen", Terminal{Cols: 20, Rows: 4}, make(chan []byte, 1))
	_ = w.open()
	for i := 0; i < 3; i++ {
		w.write(ChannelTerminal, []byte("0123456789"))
	}
	got := strings.Join(binds, " ")
	want := "head(oldest 1) page head(oldest 0) page screen head(oldest 1) page screen head(oldest 2)"
	if got != want {
		t.Fatalf("binds were %q, want %q", got, want)
	}

	binds = nil
	empty := newLogWriter("host/process-output/y/output", Cut{MaxBytes: 10}, nil, bind)
	empty.screen = newKeeper("host/process-output/y/screen", Terminal{Cols: 20, Rows: 4}, make(chan []byte, 1))
	_ = empty.open()
	_ = empty.end(Record{})
	if strings.Contains(strings.Join(binds, " "), "screen") {
		t.Fatalf("a log with no item bound a screen: %v", binds)
	}
}

// Append log Am. 2 §10.1: no page is larger than cut.max_bytes, however long
// one read is: a read past the room left is cut across items. Mutation:
// mut_pageovercut (a read is one item) → red.
func TestAPageIsNeverLargerThanItsCut(t *testing.T) {
	var mu sync.Mutex
	var pages []OutputPage
	bind := func(path string, e entity.Entity) error {
		if e.Type == TypeOutputPage {
			var p OutputPage
			_ = fromEntity(e, &p)
			mu.Lock()
			pages = append(pages, p)
			mu.Unlock()
		}
		return nil
	}
	w := newLogWriter("host/process-output/x/output", Cut{MaxBytes: 512}, nil, bind)
	_ = w.open()
	w.write(ChannelTerminal, bytes.Repeat([]byte("x"), 100))
	w.write(ChannelTerminal, bytes.Repeat([]byte("y"), 2000)) // one read, four pages' worth
	_ = w.end(Record{})
	var all []byte
	for _, p := range pages {
		var n int
		for _, it := range p.Items {
			n += len(it.Bytes)
			all = append(all, it.Bytes...)
		}
		if n > 512 {
			t.Fatalf("page %d holds %d bytes, over its cut of 512", p.Page, n)
		}
	}
	if want := string(bytes.Repeat([]byte("x"), 100)) + string(bytes.Repeat([]byte("y"), 2000)); string(all) != want {
		t.Fatalf("the pages do not hold the bytes in order (%d bytes)", len(all))
	}
	if len(pages) != 5 {
		t.Fatalf("%d pages, want 5 (2100 bytes at 512 a page)", len(pages))
	}
}
