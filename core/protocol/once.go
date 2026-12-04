package protocol

import (
	"fmt"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Carried-request proposal DRAFT 2 §6 (§4.2b): at-most-once, at the author's
// request. A request with once: true executes at most once at its audience
// before its expires_at, or is refused. The author knows which requests need
// it, so nothing is recorded for a request that did not ask.

const (
	// DefaultOncePerAuthor bounds one author's live records, so one author
	// cannot fill the record for everyone (§6 item 4, keystone O-5).
	DefaultOncePerAuthor = 1024
	// DefaultOnceTotal bounds the whole record.
	DefaultOnceTotal = 65536
)

type onceKey struct {
	author    hash.Hash
	requestID string
}

// OnceRecord is the record a peer that offers once keeps: (author,
// request_id) until each request's expires_at + S. It is in memory and does
// not survive a restart, so it takes §4.2b item 5's other road: it refuses
// every once request until the largest once_max_ms it has declared, plus 3S,
// has passed since it was created (core -39-B B2), measured on the process's
// monotonic clock, which does not step. Its once_max_ms is fixed for the
// process, so the largest declared before a restart is this one whenever the
// configuration did not change.
//
// Why 3S and a clock that does not step: a lost record stands until its
// expires_at + S on the wall clock, and that clock may be S fast when the
// request was admitted and S slow after the restart. A quiet period of
// L + S judged against a wall reading has no margin for any backward step.
type OnceRecord struct {
	mu        sync.Mutex
	maxMs     uint64
	perAuthor int
	total     int
	quietMs   uint64
	// elapsed is ms since the record was created, on a clock that does not
	// step. Tests replace it.
	elapsed  func() uint64
	entries  map[onceKey]uint64 // the record's deadline: expires_at + S
	byAuthor map[hash.Hash]int
}

// NewOnceRecord is a record whose longest accepted lifetime is maxMs, created
// now under skew s. Its quiet period, maxMs + 3s, starts now.
func NewOnceRecord(maxMs uint64, perAuthor, total int, s uint64) *OnceRecord {
	started := time.Now() // carries Go's monotonic reading; Since uses it
	return &OnceRecord{
		maxMs: maxMs, perAuthor: perAuthor, total: total,
		quietMs:  maxMs + 3*s,
		elapsed:  func() uint64 { return uint64(time.Since(started).Milliseconds()) },
		entries:  map[onceKey]uint64{}, byAuthor: map[hash.Hash]int{},
	}
}

// QuietMs is the quiet period after a start: once_max_ms + 3S (-39-B B2).
func (o *OnceRecord) QuietMs() uint64 { return o.quietMs }

// MaxMs is the longest expires_at − now this record accepts: the value a hello
// declares as once_max_ms (§6 item 7).
func (o *OnceRecord) MaxMs() uint64 { return o.maxMs }

// Admit is §6 item 3's check-and-insert, called once a request is fully
// verified and authorized and before its handler runs. It is one atomic step
// across every session. Status 0 admits; the record is then in place.
func (o *OnceRecord) Admit(author hash.Hash, requestID string, expiresAt, now, s uint64) (uint, string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if el := o.elapsed(); el < o.quietMs {
		return 503, "once_record_full", fmt.Sprintf("once is refused for another %d ms: the record does not survive a restart, and a request admitted before one may still be live until once_max_ms + 3S have passed since this peer started (§4.2b item 5, -39-B B2)", o.quietMs-el)
	}
	k := onceKey{author, requestID}
	if dl, ok := o.entries[k]; ok {
		if now < dl {
			return 409, "duplicate_request_id", "this (author, request_id) was admitted before its expires_at; once is at most once (§6 item 3)"
		}
		o.drop(k)
	}
	if len(o.entries) >= o.total || o.byAuthor[author] >= o.perAuthor {
		o.sweep(now)
		if len(o.entries) >= o.total || o.byAuthor[author] >= o.perAuthor {
			return 503, "once_record_full", "the once record is at its bound; a live record is never evicted (§6 item 4)"
		}
	}
	o.entries[k] = expiresAt + s
	o.byAuthor[author]++
	return 0, "", ""
}

func (o *OnceRecord) drop(k onceKey) {
	delete(o.entries, k)
	if o.byAuthor[k.author]--; o.byAuthor[k.author] <= 0 {
		delete(o.byAuthor, k.author)
	}
}

// sweep drops every record whose deadline has passed.
func (o *OnceRecord) sweep(now uint64) {
	for k, dl := range o.entries {
		if now >= dl {
			o.drop(k)
		}
	}
}

// OnceStructuralRefusal is §6's refusals that come where §3 places the
// structural ones, before the signature and the capability: once with no
// author, or no expires_at, is 400 invalid_request; at a peer that offers
// once, an expires_at past its longest lifetime is 400. A peer that does not
// offer it (rec nil) passes here: its 501 is the once step (onceStep), after
// check_permission (DRAFT 3, F110).
func OnceStructuralRefusal(execData types.ExecuteData, rec *OnceRecord, now uint64) (uint, string, string) {
	if execData.Once == nil || !*execData.Once {
		return 0, "", ""
	}
	if execData.Author.IsZero() {
		return 400, "invalid_request", "once on an EXECUTE with no author has no key (§6 item 1)"
	}
	if execData.ExpiresAt == nil {
		return 400, "invalid_request", "once requires expires_at (§6 item 1)"
	}
	if rec != nil && *execData.ExpiresAt > now && *execData.ExpiresAt-now > rec.maxMs {
		return 400, "invalid_request", fmt.Sprintf("expires_at is %d ms ahead; this peer accepts once requests up to %d ms (§6 item 4)", *execData.ExpiresAt-now, rec.maxMs)
	}
	return 0, "", ""
}

// OnceUnsupportedRefusal is the once step at a peer that does not offer once
// (rec nil): 501 once_unsupported, never executed as if the field were absent
// (§6 item 2).
func OnceUnsupportedRefusal(execData types.ExecuteData, rec *OnceRecord) (uint, string, string) {
	if execData.Once == nil || !*execData.Once || rec != nil {
		return 0, "", ""
	}
	return 501, "once_unsupported", "this peer does not offer once; it refuses rather than run the request without it (§6 item 2)"
}

// onceStep is §3's last step before the handler for a once request: 501 at
// a peer that does not offer once, else the record's admission (409, 503).
func (d *Dispatcher) onceStep(execData types.ExecuteData) (uint, string, string) {
	if st, code, msg := OnceUnsupportedRefusal(execData, d.Once); st != 0 {
		return st, code, msg
	}
	return d.Once.Admit(execData.Author, execData.RequestID, *execData.ExpiresAt, capability.FreshnessNow(), capability.Skew())
}
