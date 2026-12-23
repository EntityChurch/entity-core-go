//go:build unix

package hostprocess

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// killGrace is how long a terminated process group has before it is killed
// (§5.4 "a bounded grace period").
const killGrace = 2 * time.Second

// drainGrace is how long the drain waits for output after the process group
// is gone. A descendant that left the group can hold a pipe open; after this
// the pipe is closed and what it held is lost.
const drainGrace = time.Second

// proc is one started program.
type proc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser // nil once closed, and for a terminal (its input goes to tty)
	tty   *os.File       // the terminal's controlling side, when it has one
	term  *ptyState      // with it, its reader, sizes and writes (term.go)
	pipes []io.Closer    // the read ends the drain holds

	mu       sync.Mutex
	endedBy  string // set by whoever ends it, first wins
	drained  sync.WaitGroup
	waitDone chan struct{}
	state    *os.ProcessState
	waitErr  error
}

// command builds the program's command: run directly with args as its
// argument vector, never through a shell (§4.3), in its own process group so
// a timeout or signal reaches what it started.
func command(program string, args []string, cwd string, env []string) (*exec.Cmd, error) {
	path, err := exec.LookPath(program)
	if err != nil {
		return nil, osRefusal{err}
	}
	cmd := &exec.Cmd{Path: path, Args: append([]string{program}, args...), Dir: cwd, Env: env}
	if cmd.Dir == "" {
		cmd.Dir, _ = os.UserHomeDir()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}

// startPiped starts cmd with its standard streams on pipes and drains stdout
// and stderr concurrently into out, each as it fills (§5.2): a program that
// fills its error pipe first is never stalled by an unread one.
func startPiped(cmd *exec.Cmd, out func(channel string, b []byte)) (*proc, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, osRefusal{err}
	}
	p := &proc{cmd: cmd, stdin: stdin, pipes: []io.Closer{stdout, stderr}, waitDone: make(chan struct{})}
	p.drain(stdout, ChannelStdout, out)
	p.drain(stderr, ChannelStderr, out)
	go p.wait()
	return p, nil
}

// drain copies r to out in the order its reads complete. Bytes, never lines:
// a read is passed on as it arrived (§5.2).
func (p *proc) drain(r io.Reader, channel string, out func(string, []byte)) {
	p.drained.Add(1)
	go func() {
		defer p.drained.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				out(channel, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
}

// wait reaps the program after its output is drained; exec.Cmd.Wait closes the
// pipes, so it must follow the reads. A descendant still holding a pipe after
// the program's group is gone gets drainGrace, then its pipe is closed.
func (p *proc) wait() {
	drained := make(chan struct{})
	go func() { p.drained.Wait(); close(drained) }()
	exited := make(chan struct{})
	go func() {
		// Process.Wait reaps without touching the pipes.
		st, err := p.cmd.Process.Wait()
		p.mu.Lock()
		p.state, p.waitErr = st, err
		p.mu.Unlock()
		close(exited)
	}()
	<-exited
	select {
	case <-drained:
	case <-time.After(drainGrace):
		for _, c := range p.pipes {
			_ = c.Close()
		}
		<-drained
	}
	close(p.waitDone)
}

// done is closed once the program is reaped and its output drained.
func (p *proc) done() <-chan struct{} { return p.waitDone }

// end ends the program's process group: terminate, then kill after the grace
// (§5.4). by records why, unless something already ended it.
func (p *proc) end(by string) {
	p.mu.Lock()
	if p.endedBy == "" {
		p.endedBy = by
	}
	p.mu.Unlock()
	p.signalGroup(syscall.SIGTERM)
	select {
	case <-p.waitDone:
	case <-time.After(killGrace):
		p.signalGroup(syscall.SIGKILL)
	}
}

func (p *proc) signalGroup(sig syscall.Signal) error {
	if p.cmd.Process == nil {
		return errors.New("not started")
	}
	// The group is the program's own (Setpgid): its pgid is its pid.
	if err := syscall.Kill(-p.cmd.Process.Pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// signalNames maps §5.1's signals, named by meaning, to the OS's.
var signalNames = map[string]syscall.Signal{
	"interrupt": syscall.SIGINT,
	"terminate": syscall.SIGTERM,
	"hangup":    syscall.SIGHUP,
	"kill":      syscall.SIGKILL,
}

func signalMeaning(s syscall.Signal) string {
	for name, sig := range signalNames {
		if sig == s {
			return name
		}
	}
	return fmt.Sprintf("signal %d", int(s))
}

// finish fills rec's end fields from what the OS reported (§4.5).
func (p *proc) finish(rec *Record) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := nowMs()
	rec.EndedAt = &now
	rec.EndedBy = p.endedBy
	if rec.EndedBy == "" {
		rec.EndedBy = EndedByProcess
	}
	if p.state == nil {
		rec.State = StateLost
		return
	}
	if ws, ok := p.state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		rec.State = StateSignalled
		rec.Signal = signalMeaning(ws.Signal())
		return
	}
	code := int64(p.state.ExitCode())
	rec.State, rec.ExitCode = StateExited, &code
}
