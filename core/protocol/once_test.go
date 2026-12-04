package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// onceOver is o with its quiet period long over.
func onceOver(o *OnceRecord) *OnceRecord {
	o.elapsed = func() uint64 { return o.quietMs }
	return o
}

// onceAt is a record whose clock since start reads *elapsed.
func onceAt(maxMs uint64, perAuthor, total int, s uint64, elapsed *uint64) *OnceRecord {
	o := NewOnceRecord(maxMs, perAuthor, total, s)
	o.elapsed = func() uint64 { return *elapsed }
	return o
}

// TestOnceRecord drives carried-request DRAFT 2 §6 items 3–5 on the record.
// Mutations: drop the quiet-period check → "within the quiet period" admits;
// evict instead of refusing at the bound → "at the per-author bound" admits;
// drop the deadline comparison on a found entry → "after expires_at + S"
// stays 409.
func TestOnceRecord(t *testing.T) {
	const maxMs, s = 10_000, 1_000
	start := uint64(1_000_000)
	alice := hash.Hash{Digest: [64]byte{1}}
	bob := hash.Hash{Digest: [64]byte{2}}
	open := start + maxMs + 3*s // a wall reading after the quiet period
	past := uint64(maxMs + 3*s) // elapsed since start, quiet period over

	t.Run("within the quiet period", func(t *testing.T) {
		el := uint64(maxMs + 3*s - 1)
		o := onceAt(maxMs, 4, 16, s, &el)
		if st, code, _ := o.Admit(alice, "r", open+5_000, open, s); st != 503 || code != "once_record_full" {
			t.Fatalf("got (%d, %q), want (503, once_record_full)", st, code)
		}
		el = maxMs + 3*s
		if st, _, _ := o.Admit(alice, "r", open+5_000, open, s); st != 0 {
			t.Fatalf("at the end of the quiet period: refused %d", st)
		}
	})
	t.Run("a second admission, then after expires_at + S", func(t *testing.T) {
		o := onceAt(maxMs, 4, 16, s, &past)
		exp := open + 5_000
		if st, _, _ := o.Admit(alice, "r", exp, open, s); st != 0 {
			t.Fatalf("first: refused %d", st)
		}
		if st, code, _ := o.Admit(alice, "r", exp, open+1, s); st != 409 || code != "duplicate_request_id" {
			t.Fatalf("second: got (%d, %q), want (409, duplicate_request_id)", st, code)
		}
		if st, _, _ := o.Admit(bob, "r", exp, open+1, s); st != 0 {
			t.Fatalf("another author's same request_id: refused %d", st)
		}
		if st, code, _ := o.Admit(alice, "r", exp, exp+s-1, s); st != 409 {
			t.Fatalf("just before expires_at + S: got (%d, %q), want 409", st, code)
		}
		if st, _, _ := o.Admit(alice, "r", exp+maxMs, exp+s, s); st != 0 {
			t.Fatalf("at expires_at + S the record has lapsed: refused %d", st)
		}
	})
	t.Run("at the per-author bound", func(t *testing.T) {
		o := onceAt(maxMs, 2, 16, s, &past)
		for _, id := range []string{"a", "b"} {
			if st, _, _ := o.Admit(alice, id, open+5_000, open, s); st != 0 {
				t.Fatalf("%s: refused %d", id, st)
			}
		}
		if st, code, _ := o.Admit(alice, "c", open+5_000, open, s); st != 503 || code != "once_record_full" {
			t.Fatalf("over the per-author bound: got (%d, %q), want (503, once_record_full)", st, code)
		}
		if st, code, _ := o.Admit(alice, "a", open+5_000, open, s); st != 409 {
			t.Fatalf("a live record was evicted: re-admitting it answered (%d, %q)", st, code)
		}
		if st, _, _ := o.Admit(bob, "c", open+5_000, open, s); st != 0 {
			t.Fatalf("another author under its own bound: refused %d", st)
		}
	})
	t.Run("at the total bound, records that lapsed are swept", func(t *testing.T) {
		o := onceAt(maxMs, 4, 2, s, &past)
		o.Admit(alice, "a", open+100, open, s)
		o.Admit(bob, "b", open+5_000, open, s)
		if st, _, _ := o.Admit(bob, "c", open+5_000, open+1, s); st != 503 {
			t.Fatalf("at the total bound: got %d, want 503", st)
		}
		if st, _, _ := o.Admit(bob, "c", open+5_000, open+100+s, s); st != 0 {
			t.Fatalf("alice's record lapsed and should have been swept: refused %d", st)
		}
	})
}

func TestOnceStructuralRefusal(t *testing.T) {
	yes := true
	no := false
	now := uint64(1_000_000)
	ahead := now + 5_000
	far := now + 60_000
	author := hash.Hash{Digest: [64]byte{1}}
	rec := NewOnceRecord(10_000, 4, 16, 0)
	for _, r := range []struct {
		name     string
		ed       types.ExecuteData
		rec      *OnceRecord
		wantSt   uint
		wantCode string
	}{
		{"no once", types.ExecuteData{Author: author}, nil, 0, ""},
		{"once false", types.ExecuteData{Author: author, Once: &no}, nil, 0, ""},
		{"no author", types.ExecuteData{Once: &yes, ExpiresAt: &ahead}, rec, 400, "invalid_request"},
		{"no expires_at", types.ExecuteData{Author: author, Once: &yes}, rec, 400, "invalid_request"},
		{"not offered: its 501 is the once step, not this one", types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &ahead}, nil, 0, ""},
		{"not offered, past what an offering peer would take: still not this step's", types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &far}, nil, 0, ""},
		{"past the longest lifetime", types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &far}, rec, 400, "invalid_request"},
		{"within it", types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &ahead}, rec, 0, ""},
	} {
		st, code, _ := OnceStructuralRefusal(r.ed, r.rec, now)
		if st != r.wantSt || code != r.wantCode {
			t.Errorf("%s: got (%d, %q), want (%d, %q)", r.name, st, code, r.wantSt, r.wantCode)
		}
	}
	// The once step at a peer that does not offer once (§6 item 2).
	if st, code, _ := OnceUnsupportedRefusal(types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &ahead}, nil); st != 501 || code != "once_unsupported" {
		t.Errorf("not offered, once step: got (%d, %q), want (501, once_unsupported)", st, code)
	}
	if st, _, _ := OnceUnsupportedRefusal(types.ExecuteData{Author: author, Once: &yes, ExpiresAt: &ahead}, rec); st != 0 {
		t.Errorf("offered, once step: refused %d", st)
	}
	if st, _, _ := OnceUnsupportedRefusal(types.ExecuteData{Author: author}, nil); st != 0 {
		t.Errorf("no once, once step: refused %d", st)
	}
}

// TestB2_TheQuietPeriodCoversAClockWithinSOfTrueTime is core -39-B B2 at go:
// a record lost in a restart stood until its expires_at + S on the wall clock,
// and the quiet period, measured in true time on a clock that does not step,
// must not end before that wall reading has passed — for every admission, any
// number of restarts, and a wall clock anywhere within S of true time on each
// side. Worst case: S fast at admission (expires_at is L past a reading S
// ahead), S slow when the period ends. The period the record uses is checked
// against that closed form, and one ms less must be violated, so the bound is
// tight rather than merely large. Mutations: L + S (today's) and L + 2S
// (DRAFT 1) both fail the first half.
func TestB2_TheQuietPeriodCoversAClockWithinSOfTrueTime(t *testing.T) {
	for _, c := range []struct{ L, S uint64 }{{5_000, 30_000}, {10_000, 1_000}, {1, 1}, {60_000, 0}} {
		q := NewOnceRecord(c.L, 1, 1, c.S).QuietMs()
		// Both clocks start from true time T0; the request is admitted at
		// true time ta, the restart is at tr ≥ ta, and the period ends at
		// tr + q. Every error the text allows, at every wall-clock side.
		const T0 = 1 << 40
		reAdmits := func(q uint64) bool {
			for _, e1 := range []int64{-int64(c.S), 0, int64(c.S)} {
				for _, e2 := range []int64{-int64(c.S), 0, int64(c.S)} {
					ta := uint64(T0)
					expiresAt := uint64(int64(ta)+e1) + c.L
					deadline := expiresAt + c.S // §5.5: expired at expires_at + S
					for _, tr := range []uint64{ta, ta + c.L/2} {
						wallAtEnd := uint64(int64(tr+q) + e2)
						if wallAtEnd < deadline {
							return true
						}
					}
				}
			}
			return false
		}
		if reAdmits(q) {
			t.Errorf("L=%d S=%d: a quiet period of %d ms ends while a lost record is still live at the wall clock (-39-B B2: L + 3S)", c.L, c.S, q)
		}
		if q > 0 && !reAdmits(q-1) {
			t.Errorf("L=%d S=%d: %d ms is not the tight bound; one ms less still holds, so the closed form is not what the record uses", c.L, c.S, q)
		}
	}
}
