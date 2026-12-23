package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
)

// §4.2 list pages: ascending by the bytes of each name, the page after the
// cursor (compared, never resolved), at most limit, total the count
// admitted, a cursor iff entries remain. §3.4: limit 0 is 400; above
// LIST_MAX_LIMIT reads as it. §4.0: a path that is not a directory is 404
// directory_not_found.
//
// Mutations: sort case-insensitively → the first page is not [C, a]; resolve
// the cursor as an entry (skip when the named entry is gone) → the gone-cursor
// arm is empty; omit total → red; emit a cursor on the last page → red;
// read limit 0 as the default → red.
func TestListPagesInByteOrder(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	for _, n := range []string{"b", "a", "C", "é", "d"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list := func(p *ListRequestData, target string) (*handler.Response, DirectoryData) {
		t.Helper()
		var params entity.Entity
		if p != nil {
			e, err := p.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			params = e
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "list", Params: params, Context: withResource(hctx, target)})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			return resp, DirectoryData{}
		}
		d, err := DirectoryDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return resp, d
	}
	names := func(d DirectoryData) []string {
		var out []string
		for _, c := range d.Children {
			out = append(out, c.Name)
		}
		return out
	}
	str := func(s string) *string { return &s }
	u := func(n uint64) *uint64 { return &n }
	same := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	root := "host/filesystem/test/"

	_, d := list(&ListRequestData{Limit: u(2)}, root)
	if !same(names(d), []string{"C", "a"}) || d.Total == nil || *d.Total != 5 || d.Cursor == nil || *d.Cursor != "a" {
		t.Fatalf("page 1: %v total=%v cursor=%v; want [C a], 5, \"a\"", names(d), d.Total, d.Cursor)
	}
	_, d = list(&ListRequestData{Limit: u(2), Cursor: d.Cursor}, root)
	if !same(names(d), []string{"b", "d"}) || d.Cursor == nil || *d.Cursor != "d" {
		t.Fatalf("page 2: %v cursor=%v; want [b d], \"d\"", names(d), d.Cursor)
	}
	_, d = list(&ListRequestData{Limit: u(2), Cursor: d.Cursor}, root)
	if !same(names(d), []string{"é"}) || d.Cursor != nil {
		t.Fatalf("page 3: %v cursor=%v; want [é] and no cursor", names(d), d.Cursor)
	}

	// A cursor naming an entry that has gone still works: compared, not resolved.
	_, d = list(&ListRequestData{Cursor: str("bb")}, root)
	if !same(names(d), []string{"d", "é"}) {
		t.Errorf("gone cursor: %v, want [d é]", names(d))
	}

	// Absent params: the first page at the default limit, every entry, no cursor.
	_, d = list(nil, root)
	if len(d.Children) != 5 || d.Cursor != nil || d.Total == nil || *d.Total != 5 {
		t.Errorf("no params: %d children cursor=%v total=%v; want 5, none, 5", len(d.Children), d.Cursor, d.Total)
	}
	// Above LIST_MAX_LIMIT reads as it.
	if _, d = list(&ListRequestData{Limit: u(1 << 40)}, root); len(d.Children) != 5 || d.Cursor != nil {
		t.Errorf("huge limit: %d children cursor=%v; want 5, none", len(d.Children), d.Cursor)
	}
	if resp, _ := list(&ListRequestData{Limit: u(0)}, root); resp.Status != 400 {
		t.Errorf("limit 0: %d, want 400 invalid_params", resp.Status)
	}
	if resp, _ := list(nil, root+"a/"); resp.Status != 404 {
		t.Errorf("a file listed as a directory: %d, want 404 directory_not_found", resp.Status)
	}
	// handle_list's order: the root before the params, so a path under no
	// root is 404 whatever it asks.
	if resp, _ := list(&ListRequestData{Limit: u(0)}, "host/filesystem/nosuchroot/"); resp.Status != 404 {
		t.Errorf("limit 0 under no root: %d, want 404 root_mapping_not_found", resp.Status)
	}
	// Params of another type are refused, never read as the first page: a
	// cursor sent that way would page 1 forever.
	other, _ := entity.NewEntity("primitive/map", []byte{0xa0})
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "list", Params: other, Context: withResource(hctx, root)})
	if err != nil || resp.Status != 400 {
		t.Errorf("params of another type: %v %d, want 400 invalid_params", err, resp.Status)
	}
}

// LIST_MAX_LIMIT bounds a page: 1,001 entries, an unbounded ask, returns
// 1,000 and a cursor naming the 1,000th.
func TestListAPageIsAtMostTheMaxLimit(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	for i := 0; i < listMaxLimit+1; i++ {
		n := filepath.Join(dir, "f"+itoa4(i))
		if err := os.WriteFile(n, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lim := uint64(5000)
	p, _ := ListRequestData{Limit: &lim}.ToEntity()
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "list", Params: p, Context: withResource(hctx, "host/filesystem/test/")})
	if err != nil || resp.Status != 200 {
		t.Fatalf("list: %v %v", err, resp)
	}
	d, _ := DirectoryDataFromEntity(resp.Result)
	if len(d.Children) != listMaxLimit || d.Cursor == nil || *d.Cursor != "f"+itoa4(listMaxLimit-1) {
		t.Fatalf("%d children cursor=%v; want %d and f%s", len(d.Children), d.Cursor, listMaxLimit, itoa4(listMaxLimit-1))
	}
}

func itoa4(i int) string {
	b := []byte("0000")
	for p := 3; p >= 0; p-- {
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b)
}
