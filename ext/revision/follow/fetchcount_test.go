//go:build spike_perfile || fetchcount

package follow

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/ext/revision"
)

func init() {
	fetchCountReport = func() string {
		c := revision.ReadFetchCounts()
		first := c.Fetches - c.Pages
		per := 0.0
		if first > 0 {
			per = float64(c.Versions) / float64(first)
		}
		defer func() { revision.DropWhy = map[string]int{} }()
		return fmt.Sprintf("why %v; ", revision.DropWhy) + fmt.Sprintf("%d fetches (%d first pages, %d continuation pages), %d versions served (%.1f per first page); "+
			"%d first pages carried a since, %d dropped as unplaceable, serving %d versions on those first pages; "+
			"followers received %d versions and already held %d of them; pages included %d bytes, %d of them already held",
			c.Fetches, first, c.Pages, c.Versions, per, c.SinceGiven, c.SinceDropped, c.DroppedVers, c.Received, c.AlreadyHeld, c.Bytes, c.HeldBytes)
	}
}
