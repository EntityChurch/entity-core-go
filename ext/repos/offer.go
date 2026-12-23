package repos

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// Offered is what an offered head is to the version a consumer holds
// (§3.2.1, C4): descent, not recency. A publication time is not evidence.
type Offered int

const (
	// Held: the offer is the version held.
	Held Offered = iota
	// Newer: the offer descends from the version held, an update.
	Newer
	// AlreadyHeld: the offer is an ancestor of the version held, already
	// integrated, and not a rollback to take (§3.2.1; REVISION §7.2).
	AlreadyHeld
	// Different: neither descends from the other. DIFFERENT, NOT NEWER:
	// shown as another line of history, never as an update.
	Different
	// CannotTell: the walk reached a version whose parents are not held
	// before it could tell. Fetch past Boundary and ask again; never read as
	// any of the above.
	CannotTell
)

// IsUpdate reports whether the offer may be presented as an update. Spelled
// positively.
func (o Offered) IsUpdate() bool { return o == Newer }

func (o Offered) String() string {
	return [...]string{"held", "newer", "already held", "different, not newer", "cannot tell"}[o]
}

// Judge judges offered against held over the versions cs holds (C4). The
// question is the revision DAG's (REVISION §3.4), answered by its own
// check_relationship; this only says what each answer means to a person
// holding held. boundary is set for CannotTell.
func Judge(cs store.ContentStore, held, offered hash.Hash) (o Offered, boundary hash.Hash) {
	rel, shallow := revision.Relationship(cs, held, offered)
	switch rel {
	case "in_sync":
		return Held, hash.Hash{}
	case "behind":
		// The held version is behind the offer: the offer descends from it.
		return Newer, hash.Hash{}
	case "ahead":
		return AlreadyHeld, hash.Hash{}
	case "diverged":
		return Different, hash.Hash{}
	default:
		return CannotTell, shallow
	}
}
