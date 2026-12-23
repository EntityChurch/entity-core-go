package revision

import (
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// fetch's `since` is a list (FOLLOWING Am. 15 §26; per-file DRAFT 5 §12.4):
// a pull passes the content versions under its remote pointer, because a
// cross-link or a derived version the remote has replaced is no ancestor of
// what replaced it, and a responder that cannot place a lone `since` serves
// the whole history. types.SinceList carries it: an array both ways; 3.20's
// one hash is refused 400 invalid_params.

// decodeFetchParams reads fetch-params; the returned params' Since is
// cleared, and the list carries it.
func decodeFetchParams(data []byte) (types.RevisionFetchParamsData, []hash.Hash, error) {
	var p types.RevisionFetchParamsData
	if err := ecf.Decode(data, &p); err != nil {
		return types.RevisionFetchParamsData{}, nil, err
	}
	since := []hash.Hash(p.Since)
	p.Since = nil
	return p, since, nil
}

// encodeFetchParams is fetch-params with `since` the list.
func encodeFetchParams(p types.RevisionFetchParamsData, since []hash.Hash) (entity.Entity, error) {
	p.Since = types.SinceList(since)
	return p.ToEntity()
}

// contentUnder is the content versions under v (FOLLOWING §26.3; per-file
// §12.4): a derived version's parents under the spike (its cover, §10.4),
// a cross-link's under() (§21.3), and v itself for any other version. ok is
// false where a version the classification reads is not held; the caller
// then reads v by ancestry, as before §26.
func contentUnder(cs store.ContentStore, v hash.Hash) (members []hash.Hash, ok bool) {
	if perFile {
		if e, held := loadVersionFromStore(cs, v); held && e.Derived && len(e.Parents) > 0 {
			return append([]hash.Hash(nil), e.Parents...), true
		}
	}
	cw := newCoverWalk(cs)
	u := cw.under(v)
	if !cw.shallow.IsZero() || len(u) == 0 {
		return nil, false
	}
	return u, true
}

// pointerCover is what a pull passes as `since` for a remote pointer at v:
// the content versions under it (§26.3), or v itself where they cannot be
// read. The mutation (REV-SINCE-IS-UNDER) passes the pointer alone.
func pointerCover(hctx *handler.HandlerContext, v hash.Hash) []hash.Hash {
	if v.IsZero() {
		return nil
	}
	if !mutSinceOne {
		if u, ok := contentUnder(hctx.Store, v); ok {
			return u
		}
	}
	return []hash.Hash{v}
}
