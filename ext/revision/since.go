package revision

import (
	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// fetch's `since` is a list under per-file DRAFT 5 §12.4: a pull passes its
// remote pointer's cover, because a version whose parents are its cover is
// no ancestor of the one that replaces it, and a responder that cannot place
// a single `since` serves the whole history (§12.4 site 2). A responder
// reads either form in every build: one hash (REVISION 3.21) or a list. A
// requester sends a list only under the spike, so the default build's bytes
// on the wire are 3.21's.

// fetchParamsList is `system/revision/fetch-params` with `since` a list.
type fetchParamsList struct {
	Prefix       string      `cbor:"prefix"`
	RemotePrefix string      `cbor:"remote_prefix,omitempty"`
	Remote       string      `cbor:"remote,omitempty"`
	Since        []hash.Hash `cbor:"since,omitempty"`
	Depth        *uint64     `cbor:"depth,omitempty"`
	Frontier     []hash.Hash `cbor:"frontier,omitempty"`
}

// decodeFetchParams reads fetch-params with `since` in either form. The
// returned params' Since is zero; the list carries it.
func decodeFetchParams(data []byte) (types.RevisionFetchParamsData, []hash.Hash, error) {
	var one types.RevisionFetchParamsData
	if err := ecf.Decode(data, &one); err == nil {
		since := sinceOf(one.Since)
		one.Since = hash.Hash{}
		return one, since, nil
	}
	var list fetchParamsList
	if err := ecf.Decode(data, &list); err != nil {
		return types.RevisionFetchParamsData{}, nil, err
	}
	return types.RevisionFetchParamsData{
		Prefix: list.Prefix, RemotePrefix: list.RemotePrefix, Remote: list.Remote,
		Depth: list.Depth, Frontier: list.Frontier,
	}, list.Since, nil
}

// encodeFetchParams is fetch-params as this build sends them: `since` a list
// under the spike, one hash otherwise. A list of more than one member is
// sent as a list in any build; only the spike makes one.
func encodeFetchParams(p types.RevisionFetchParamsData, since []hash.Hash) (entity.Entity, error) {
	if !perFile && len(since) <= 1 {
		if len(since) == 1 {
			p.Since = since[0]
		}
		return p.ToEntity()
	}
	raw, err := ecf.Encode(fetchParamsList{
		Prefix: p.Prefix, RemotePrefix: p.RemotePrefix, Remote: p.Remote,
		Since: since, Depth: p.Depth, Frontier: p.Frontier,
	})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(types.TypeRevisionFetchParams, cbor.RawMessage(raw))
}

// pointerCover is what a pull passes as `since` for a remote pointer at v:
// v's cover (§12.4). That is v's parents when v is a derived version, whose
// parents are its cover (§10.4), and v itself otherwise.
func pointerCover(hctx *handler.HandlerContext, v hash.Hash) []hash.Hash {
	if v.IsZero() {
		return nil
	}
	if perFile && !mutSinceOne {
		if e, ok := loadVersion(hctx, v); ok && e.Derived && len(e.Parents) > 0 {
			return append([]hash.Hash(nil), e.Parents...)
		}
	}
	return []hash.Hash{v}
}
