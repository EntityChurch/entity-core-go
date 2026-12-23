//go:build linux

package hostprocess

import (
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const terminalSupported = true

// startTerminal starts cmd attached to a new pseudo-terminal (§1: a terminal
// is a mode of starting a process): its standard streams are the terminal's,
// it leads its own session with the terminal as its controlling terminal, and
// the terminal's output is one channel, drained as it fills (§5.2), by a
// reader that also applies each size (Am. 11 22.2).
func startTerminal(cmd *exec.Cmd, t Terminal, s sink) (*proc, error) {
	master, slave, err := openPTY()
	if err != nil {
		return nil, osRefusal{err}
	}
	if err := setSize(master, t.Cols, t.Rows); err != nil {
		master.Close()
		slave.Close()
		return nil, osRefusal{err}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// A session leader is its own process group, so the group signals of
	// end and signal reach what the terminal runs.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		master.Close()
		slave.Close()
		return nil, osRefusal{err}
	}
	slave.Close()
	p := &proc{cmd: cmd, tty: master, term: newPTYState(master, t), pipes: []io.Closer{master}, waitDone: make(chan struct{})}
	p.term.read(s.out, s.resized, &p.drained)
	p.term.answer(s.answers, p.waitDone)
	go p.wait()
	return p, nil
}

// openPTY opens a pseudo-terminal. The controlling side is non-blocking, so
// Go's poller holds it and a read can be woken by a deadline (term.go).
func openPTY() (master, slave *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	master = os.NewFile(uintptr(fd), "/dev/ptmx")
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	name := "/dev/pts/" + strconv.Itoa(n)
	sfd, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, os.NewFile(uintptr(sfd), name), nil
}

// setSize sets the terminal's size (§5.1 resize).
func setSize(tty *os.File, cols, rows uint64) error {
	return unix.IoctlSetWinsize(int(tty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)})
}
