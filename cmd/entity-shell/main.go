// Command entity-shell is an interactive REPL for exploring and operating
// peers by hand.
//
// -identity selects a named identity from ~/.entity/identities/ (default: an
// ephemeral keypair).
package main

import (
	"flag"
	"fmt"
	"os"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
)

func main() {
	identity := flag.String("identity", "", "identity name from ~/.entity/identities/ (default: ephemeral)")
	channel := flag.String("channel", "ecs", validate.ChannelUsage)
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	sh := NewShell(*identity)

	if err := sh.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
