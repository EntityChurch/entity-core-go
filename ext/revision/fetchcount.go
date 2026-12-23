//go:build spike_perfile || fetchcount

package revision

import (
	"sync"
	"sync/atomic"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// FetchCounts is what this process's fetch responders served, counted for
// arch -16-n A-16n-1 (the `since` a responder cannot place, §12.4 site 2).
// Exported only in a counting build.
type FetchCounts struct {
	Fetches      int64 // fetch requests answered 200 with a walk
	Pages        int64 // of those, continuation pages (frontier given)
	SinceGiven   int64 // first pages carrying a since
	SinceDropped int64 // of those, a since the responder could not place
	Versions     int64 // versions served, every page
	DroppedVers  int64 // versions served on first pages whose since was dropped
	Received     int64 // versions followers received, every page
	AlreadyHeld  int64 // of those, versions the follower already held
	Bytes        int64 // bytes of the entities fetch pages included
	HeldBytes    int64 // of those, bytes of entities the follower already held
}

var fc struct{ fetches, pages, given, dropped, versions, droppedVers, received, held, bytes, heldBytes atomic.Int64 }

func init() {
	fetchReceived = func(served, alreadyHeld, bytes, heldBytes int) {
		fc.received.Add(int64(served))
		fc.held.Add(int64(alreadyHeld))
		fc.bytes.Add(int64(bytes))
		fc.heldBytes.Add(int64(heldBytes))
	}
	fetchObserved = func(page, sinceGiven, sinceDropped bool, served int) {
		fc.fetches.Add(1)
		fc.versions.Add(int64(served))
		if page {
			fc.pages.Add(1)
			return
		}
		if sinceGiven {
			fc.given.Add(1)
		}
		if sinceDropped {
			fc.dropped.Add(1)
			fc.droppedVers.Add(int64(served))
		}
	}
}

// ReadFetchCounts returns the counts since the last reset and resets them.
func ReadFetchCounts() FetchCounts {
	return FetchCounts{
		Fetches: fc.fetches.Swap(0), Pages: fc.pages.Swap(0), SinceGiven: fc.given.Swap(0),
		SinceDropped: fc.dropped.Swap(0), Versions: fc.versions.Swap(0), DroppedVers: fc.droppedVers.Swap(0),
		Received: fc.received.Swap(0), AlreadyHeld: fc.held.Swap(0),
		Bytes: fc.bytes.Swap(0), HeldBytes: fc.heldBytes.Swap(0),
	}
}

// DropWhy is a diagnostic tally of why a since was dropped.
var DropWhy = map[string]int{}

func init() {
	fetchDropWhy = func(hctx *handler.HandlerContext, ph string, since hash.Hash, held bool) {
		k := "not held"
		if held {
			v, _ := loadVersion(hctx, since)
			k = "held, unreachable"
			if v.Derived {
				k += ", derived"
			}
			if len(v.Parents) > 1 {
				k += ", merge"
			}
			if head, ok := hctx.LocationIndex.Get(headPath(ph)); ok && reachableFrom(hctx, []hash.Hash{since}, head) {
				k += ", head below since"
			}
		}
		dmu.Lock()
		DropWhy[k]++
		dmu.Unlock()
	}
}

var dmu sync.Mutex
