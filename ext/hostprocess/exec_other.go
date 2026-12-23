//go:build !unix

package hostprocess

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Off Unix this slice starts nothing: every start is the host's refusal.

const killGrace = 2 * time.Second

var errNoProcesses = errors.New("host/process: this host starts no processes")

type proc struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	tty      *os.File
	term     *ptyState
	mu       sync.Mutex
	endedBy  string
	waitDone chan struct{}
}

var signalNames = map[string]syscall.Signal{}

func command(program string, args []string, cwd string, env []string) (*exec.Cmd, error) {
	return nil, osRefusal{errNoProcesses}
}

func startPiped(cmd *exec.Cmd, out func(string, []byte)) (*proc, error) {
	return nil, osRefusal{errNoProcesses}
}

func (p *proc) done() <-chan struct{}                { return p.waitDone }
func (p *proc) end(by string)                        {}
func (p *proc) signalGroup(sig syscall.Signal) error { return errNoProcesses }
func (p *proc) finish(rec *Record)                   { rec.State = StateLost }
