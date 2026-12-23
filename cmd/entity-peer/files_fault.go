package main

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/store"
)

// dropModifiedFileEvents is -files-event-drop-modified, a test fault
// injection for HFS-26 (HOST-FILESYSTEM Am. 14 A14-2): it stands between the
// core's fan-out and the reverse write's sink and loses the first n events
// that modify a binding under host/filesystem/, reporting each as the core
// reports a loss (lost). Creates and everything else pass, so a baseline
// built of new files lands, and an edit pull after it loses n files. It
// closes out when in is closed, as the fan-out closes a sink.
func dropModifiedFileEvents(out chan store.TreeChangeEvent, n int, lost func()) chan<- store.TreeChangeEvent {
	in := make(chan store.TreeChangeEvent, cap(out))
	go func() {
		defer close(out)
		for evt := range in {
			if n > 0 && evt.ChangeType == store.ChangeModified {
				if _, bare := store.SplitNamespace(evt.Path); strings.HasPrefix(bare, "host/filesystem/") {
					n--
					lost()
					continue
				}
			}
			out <- evt
		}
	}()
	return in
}
