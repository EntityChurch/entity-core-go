package store

// ListReader is a LocationIndex whose listing can say it could not list. A
// non-nil error is a store failure: the read did not complete, and the entries
// returned beside it (possibly some, possibly none) are NOT the bindings under
// prefix. A listing answered from them is an answer of absence for a read that
// did not happen (core -K DRAFT 2 §11.1: "never a listing missing what the
// store could not read").
//
// Every LocationIndex in this package implements it (list_checked_test.go
// asserts that at compile time). List stays for the ~135 call sites that have
// not moved yet (workbench-go K-3); each one that answers a caller moves to
// ListChecked.
type ListReader interface {
	ListErr(prefix string) ([]LocationEntry, error)
}

// ListChecked lists prefix through li's error channel. An index that is not a
// ListReader cannot fail to list (an in-memory test double, a wrapper outside
// this package that embeds a LocationIndex): its List is the whole answer.
func ListChecked(li LocationIndex, prefix string) ([]LocationEntry, error) {
	if li == nil {
		return nil, nil
	}
	if r, ok := li.(ListReader); ok {
		return r.ListErr(prefix)
	}
	return li.List(prefix), nil
}
