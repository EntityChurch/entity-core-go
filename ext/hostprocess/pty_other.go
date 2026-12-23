//go:build !linux

package hostprocess

import (
	"errors"
	"os"
	"os/exec"
)

// terminalSupported is false off Linux in this slice: spawn with a terminal
// answers 501 unsupported_operation.
const terminalSupported = false

func startTerminal(cmd *exec.Cmd, t Terminal, out func(string, []byte)) (*proc, error) {
	return nil, errors.New("host/process: no terminal on this host")
}

func setSize(tty *os.File, cols, rows uint64) error {
	return errors.New("host/process: no terminal on this host")
}
