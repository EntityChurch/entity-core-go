package hostprocess

import (
	"errors"
	"os"
	"sync"
	"time"
)

// sink is where a started program's output goes: its bytes, and for a
// terminal the sizes applied (Am. 11 22.2) and the bridge's answers to the
// program's questions (22.3).
type sink struct {
	out     func(channel string, b []byte)
	resized func(cols, rows uint64)
	answers <-chan []byte
}

// answerWriteBound is how long one answer may wait to be written: a program
// that reads no input reads no answer either.
const answerWriteBound = time.Second

// errTerminalEnded is a resize that reached a terminal whose reader has
// stopped: the process has ended, and the record answers.
var errTerminalEnded = errors.New("host/process: the terminal has ended")

// ptyState is what a terminal adds to a process: its controlling side, read
// by one reader that also applies every size (22.2), and written one write
// at a time by callers' input and the bridge's answers (22.3, 15.4).
type ptyState struct {
	f *os.File

	writeMu sync.Mutex

	resizeMu  sync.Mutex // one resize in flight
	resizeCh  chan resizeReq
	drainDone chan struct{}
	cols      uint64 // the size applied; the reader's alone
	rows      uint64
}

type resizeReq struct {
	cols, rows uint64
	done       chan error
}

func newPTYState(f *os.File, t Terminal) *ptyState {
	return &ptyState{f: f, resizeCh: make(chan resizeReq, 1), drainDone: make(chan struct{}), cols: t.Cols, rows: t.Rows}
}

// resize hands the reader a size and waits for it to be applied. The reader
// applies it between two reads, so every byte read before it precedes its
// item in the log and every byte read after follows (22.2): a size applied
// anywhere else lets bytes already read land after the item.
func (s *ptyState) resize(cols, rows uint64) error {
	s.resizeMu.Lock()
	defer s.resizeMu.Unlock()
	req := resizeReq{cols: cols, rows: rows, done: make(chan error, 1)}
	select {
	case s.resizeCh <- req:
	case <-s.drainDone:
		return errTerminalEnded
	}
	// Wake the reader from its read. The request is queued before the
	// deadline is set, and the reader clears the deadline before it looks,
	// so a wakeup never finds an empty queue it then sleeps past.
	_ = s.f.SetReadDeadline(time.Now())
	select {
	case err := <-req.done:
		return err
	case <-s.drainDone:
		select {
		case err := <-req.done:
			return err
		default:
			return errTerminalEnded
		}
	}
}

// read is the terminal's reader: bytes in the order its reads complete, and
// each size applied between two reads. The same size applies nothing and
// logs nothing (22.2).
func (s *ptyState) read(out func(string, []byte), resized func(cols, rows uint64), drained *sync.WaitGroup) {
	drained.Add(1)
	go func() {
		defer drained.Done()
		defer close(s.drainDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := s.f.Read(buf)
			if n > 0 {
				out(ChannelTerminal, buf[:n])
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				_ = s.f.SetReadDeadline(time.Time{})
				err = nil
			}
			select {
			case req := <-s.resizeCh:
				req.done <- s.apply(req, resized)
			default:
			}
			if err != nil {
				return
			}
		}
	}()
}

func (s *ptyState) apply(req resizeReq, resized func(cols, rows uint64)) error {
	if req.cols == s.cols && req.rows == s.rows && !mutSameSizeLogged {
		return nil
	}
	if err := setSize(s.f, req.cols, req.rows); err != nil {
		return err
	}
	s.cols, s.rows = req.cols, req.rows
	if resized != nil {
		resized(req.cols, req.rows)
	}
	return nil
}

// write is one write to the terminal, as its program's input.
func (s *ptyState) write(b []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.f.Write(b)
	return err
}

// answer writes the bridge's answers to the program's questions, each once,
// beside callers' input and ordered with it by arrival (22.3). It is no
// caller's input: no seq, no grant.
func (s *ptyState) answer(answers <-chan []byte, done <-chan struct{}) {
	if answers == nil {
		return
	}
	go func() {
		for {
			select {
			case <-done:
				return
			case a := <-answers:
				s.writeMu.Lock()
				_ = s.f.SetWriteDeadline(time.Now().Add(answerWriteBound))
				_, _ = s.f.Write(a)
				_ = s.f.SetWriteDeadline(time.Time{})
				s.writeMu.Unlock()
			}
		}
	}()
}
