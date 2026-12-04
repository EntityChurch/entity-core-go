package revision

import (
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// stagedEnvelope holds the bytes a merge's source_envelope carried, for that
// operation alone (PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-
// COULD-ALREADY-READ §13.1, the REVISION `merge` `source_envelope` row
// [MUST]): supplied bytes are staged, and the peer persists only what the
// operation binds and the nodes it computes. A dry_run and a refused merge
// persist nothing.
//
// The operation reads through a store.RequestOverlay holding the carried
// entities, so admission, ancestry and the three-way merge see them; writes
// pass through to the peer's own store, so a trie node the merge computes is
// persisted by being computed. When the merge commits to a head, persist
// writes the carried entities that head reaches — the versions of its history
// and every node and leaf of their tries (a kept version keeps every byte it
// names) — and nothing else. A carried entity no bound version reaches is
// dropped with the request.
type stagedEnvelope struct {
	overlay *store.RequestOverlay
	held    map[hash.Hash]entity.Entity
	durable store.ContentStore
}

// stageEnvelope stages env's root and every included entity, each keyed by
// the hash the peer computes (never the map key), and returns a context whose
// Store reads them. The caller's context is not modified.
func stageEnvelope(hctx *handler.HandlerContext, env entity.Envelope) (*stagedEnvelope, *handler.HandlerContext) {
	s := &stagedEnvelope{
		overlay: store.NewRequestOverlay(string(hctx.LocalPeerID)),
		held:    make(map[hash.Hash]entity.Entity, len(env.Included)+1),
		durable: hctx.Store,
	}
	hold := func(e entity.Entity) {
		if e.Validate() != nil {
			return
		}
		s.overlay.Hold(e)
		s.held[e.ContentHash] = e
	}
	for _, ie := range env.Included {
		hold(ie)
	}
	hold(env.Root)
	staged := *hctx
	staged.Store = s.overlay.Content(hctx.Store)
	return s, &staged
}

// persist writes, to the peer's own store, the staged entities reachable from
// version v: v itself if it was carried, every node and leaf of its trie, and
// its parents in turn. The walk descends only through carried entities — what
// the peer already held was persisted before this operation, with its own
// closure — so its cost is bounded by what was carried. Nil-safe.
func (s *stagedEnvelope) persist(v hash.Hash) error {
	if s == nil {
		return nil
	}
	seen := make(map[hash.Hash]bool)
	// carried reports whether h was carried and is not yet the peer's, and
	// persists it if so.
	carried := func(h hash.Hash) (entity.Entity, bool, error) {
		if seen[h] {
			return entity.Entity{}, false, nil
		}
		seen[h] = true
		e, ok := s.held[h]
		if !ok {
			return entity.Entity{}, false, nil
		}
		if s.durable.Has(h) {
			return e, true, nil
		}
		if _, err := s.durable.Put(e); err != nil {
			return entity.Entity{}, false, err
		}
		return e, true, nil
	}
	var walkTrie func(node hash.Hash) error
	walkTrie = func(node hash.Hash) error {
		ent, ok, err := carried(node)
		if err != nil || !ok {
			return err
		}
		nd, derr := types.SnapshotNodeDataFromEntity(ent)
		if derr != nil {
			return nil
		}
		for _, entry := range nd.Data {
			if entry.IsBucket() {
				for _, t := range entry.Bucket {
					if _, _, err := carried(t.ValueHash); err != nil {
						return err
					}
				}
			} else if entry.Link != nil {
				if err := walkTrie(*entry.Link); err != nil {
					return err
				}
			}
		}
		return nil
	}
	queue := []hash.Hash{v}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		ent, ok, err := carried(cur)
		if err != nil {
			return err
		}
		if !ok {
			// v itself may be a version the merge computed (durable, not
			// carried) whose parents were carried.
			if cur != v {
				continue
			}
			if ent, ok = s.durable.Get(cur); !ok {
				continue
			}
		}
		if ent.Type != types.TypeRevisionEntry {
			continue
		}
		ver, derr := types.RevisionEntryDataFromEntity(ent)
		if derr != nil {
			continue
		}
		if err := walkTrie(ver.Root); err != nil {
			return err
		}
		queue = append(queue, ver.Parents...)
	}
	return nil
}
