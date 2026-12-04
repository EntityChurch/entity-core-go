package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// §6.1's required excludes are judged against the prefix AS THIS PEER RESOLVES
// IT. config set resolves every relative prefix to /{local}/… before V2 runs,
// so a check that reads the absolute string sees a first segment of {local},
// which "encompasses" no system/… path — and every relative system/ prefix, as
// well as /{local}/ and /{local}, was accepted with no excludes at all. Only
// "/" was ever held. (Row 8 of arch's 11-06-e addendum; rust's case was
// /{peer}/ alone, go's reached every relative spelling.)
func TestConfigSet_ALocalSystemEncompassingPrefixIsHeldToTheRequiredExcludes(t *testing.T) {
	trueVal := true
	for _, tc := range []struct {
		name   string
		prefix func(local string) string
	}{
		{"relative system/", func(string) string { return "system/" }},
		{"relative system/revision/", func(string) string { return "system/revision/" }},
		{"absolute /{local}/", func(l string) string { return "/" + l + "/" }},
		{"absolute /{local}/system/", func(l string) string { return "/" + l + "/system/" }},
		{"universal /", func(string) string { return "/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler()
			hctx := newTestContext()
			prefix := tc.prefix(string(hctx.LocalPeerID))
			req := makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
				Name:   "av",
				Action: "set",
				Config: &types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal},
			})
			resp, err := h.Handle(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 400 {
				t.Fatalf("prefix %q with auto_version and no excludes: status %d, want 400 config/missing-required-exclude", prefix, resp.Status)
			}
			var errData types.ErrorData
			if err := ecf.Decode(resp.Result.Data, &errData); err != nil {
				t.Fatalf("decode error: %v", err)
			}
			if errData.Code != "config/missing-required-exclude" {
				t.Fatalf("prefix %q: code %q, want config/missing-required-exclude", prefix, errData.Code)
			}
			if _, ok := hctx.LocationIndex.Get(configPath(PrefixHash(resolvePrefix(prefix, string(hctx.LocalPeerID))))); ok {
				t.Fatalf("prefix %q: a refused config was bound", prefix)
			}
		})
	}
}

// The controls: a local prefix that encompasses no protected path needs no
// excludes in either spelling, and a foreign namespace's prefix is not this
// peer's system tree (auto-version writes only under the local system/revision/).
func TestConfigSet_APrefixOutsideTheLocalSystemTreeNeedsNoExcludes(t *testing.T) {
	trueVal := true
	for _, tc := range []struct {
		name   string
		prefix func(local string) string
	}{
		{"relative data/", func(string) string { return "data/" }},
		{"absolute /{local}/data/", func(l string) string { return "/" + l + "/data/" }},
		{"relative system/other/", func(string) string { return "system/other/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler()
			hctx := newTestContext()
			prefix := tc.prefix(string(hctx.LocalPeerID))
			req := makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
				Name:   "av",
				Action: "set",
				Config: &types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal},
			})
			resp, err := h.Handle(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 200 {
				var errData types.ErrorData
				_ = ecf.Decode(resp.Result.Data, &errData)
				t.Fatalf("prefix %q: status %d (%s), want 200", prefix, resp.Status, errData.Code)
			}
		})
	}
}

// The loader applies the same judgement: a stored config that arrived without
// passing config set (a sync, a direct put) is not cached.
func TestAutoVersion_RejectsALocalSystemPrefixWithoutExcludes(t *testing.T) {
	f := newAutoVersionFixture(t)
	trueVal := true
	prefix := resolvePrefix("system/", f.nsID)
	cfg := types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal}
	f.putEntity(t, configPath(f.prefixHash("system/")), types.TypeRevisionConfig, cfg)

	if _, ok := f.av.configs[prefix]; ok {
		t.Fatal("a system/ auto-version config with no excludes was cached")
	}
}

// §2.4: exclude patterns are "relative to `prefix`", and the runtime matches
// them that way (OnTreeChange strips the prefix first). So for a system/
// prefix, §6.1's required system/history/* is history/* in the config's own
// frame. A validator that demands the root-framed spelling accepts a config
// whose excludes then exclude nothing: every history write is versioned.
// (py ROUTING-2026-11-07-a §6, half (b) of its row 8.)
func TestAutoVersion_AValidatedSystemPrefixExcludesTheHistoryItWasValidatedFor(t *testing.T) {
	trueVal := true
	for _, tc := range []struct {
		name   string
		prefix func(local string) string
	}{
		{"relative system/", func(string) string { return "system/" }},
		{"absolute /{local}/system/", func(l string) string { return "/" + l + "/system/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler()
			hctx := newTestContext()
			prefix := tc.prefix(string(hctx.LocalPeerID))
			rootFramed := []string{"system/revision/*", "system/tree/root/*", "system/tree/tracking-config/*", "system/history/*", "system/clock/*"}
			resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
				Name: "av", Action: "set",
				Config: &types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal, Exclude: rootFramed},
			}))
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status == 200 {
				t.Fatalf("prefix %q: root-framed excludes were accepted, and in the prefix's frame they exclude nothing under it (§2.4)", prefix)
			}
			prefixFramed := []string{"revision/*", "tree/root/*", "tree/tracking-config/*", "history/*", "clock/*"}
			resp, err = h.Handle(context.Background(), makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
				Name: "av", Action: "set",
				Config: &types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal, Exclude: prefixFramed},
			}))
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != 200 {
				var e types.ErrorData
				_ = ecf.Decode(resp.Result.Data, &e)
				t.Fatalf("prefix %q: the prefix-framed required excludes were refused: %d %s", prefix, resp.Status, e.Code)
			}
		})
	}
}

// The runtime half: a system/ config carrying the prefix-framed excludes does
// not version a history write.
func TestAutoVersion_ASystemPrefixDoesNotVersionAHistoryWrite(t *testing.T) {
	f := newAutoVersionFixture(t)
	f.enableTracking(t, "system/")
	f.enableAutoVersion(t, "system/", []string{"revision/*", "tree/root/*", "tree/tracking-config/*", "history/*", "clock/*"})
	if _, ok := f.av.configs[resolvePrefix("system/", f.nsID)]; !ok {
		t.Fatal("a system/ config carrying the prefix-framed required excludes was not loaded")
	}
	f.putEntity(t, "system/history/x", "primitive/string", "h")
	if _, ok := f.head("system/"); ok {
		t.Fatal("a write under system/history/ was versioned by a system/ config that excludes history/* (§6.1)")
	}
}

// A prefix INSIDE a protected subtree (rust ROUTING-2026-11-07-a §2, row 8's
// third spelling) encompasses no protected path, yet every path under it is
// one: the required exclude in its frame is "*".
func TestConfigSet_APrefixInsideAProtectedSubtreeNeedsStar(t *testing.T) {
	trueVal := true
	for _, prefix := range []string{"system/history/sub/", "system/clock/x/", "system/tree/root/sub/"} {
		t.Run(prefix, func(t *testing.T) {
			for _, tc := range []struct {
				exclude []string
				want    uint
			}{{nil, 400}, {[]string{"*"}, 200}} {
				h := NewHandler()
				hctx := newTestContext()
				resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
					Name: "av", Action: "set",
					Config: &types.RevisionConfigData{Prefix: prefix, AutoVersion: &trueVal, Exclude: tc.exclude},
				}))
				if err != nil {
					t.Fatal(err)
				}
				if resp.Status != tc.want {
					t.Fatalf("prefix %q exclude %v: status %d, want %d", prefix, tc.exclude, resp.Status, tc.want)
				}
			}
		})
	}
}

// REVISION 3.17 DRAFT 3 H-6 (arch ROUTING-2026-11-07-b Q2, cut B B-4′): under
// "/" the required excludes are in the prefix's frame too. Every address
// begins with a peer id, so a local history write's subject is
// {local}/system/history/x, and §6.1's literal system/* matches nothing there.
// go accepted system/* under "/" until cut B. Rows REV-REQEXCL-UNIVERSAL and
// -FOREIGN; -PREFIX-FRAME and -INSIDE are the two tests above.
func TestConfigSet_UnderTheUniversalPrefixTheRequiredExcludesNameTheLocalNamespace(t *testing.T) {
	trueVal := true
	for _, tc := range []struct {
		exclude func(local string) []string
		want    uint
	}{
		{func(string) []string { return []string{"system/*"} }, 400},
		{func(string) []string {
			return []string{"system/revision/*", "system/tree/root/*", "system/tree/tracking-config/*", "system/history/*", "system/clock/*"}
		}, 400},
		{func(l string) []string { return []string{l + "/system/*"} }, 200},
		{func(l string) []string { return []string{l + "/*"} }, 200},
		{func(string) []string { return []string{"*"} }, 200},
	} {
		h := NewHandler()
		hctx := newTestContext()
		ex := tc.exclude(string(hctx.LocalPeerID))
		resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
			Name: "av", Action: "set",
			Config: &types.RevisionConfigData{Prefix: "/", AutoVersion: &trueVal, Exclude: ex},
		}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != tc.want {
			var e types.ErrorData
			_ = ecf.Decode(resp.Result.Data, &e)
			t.Fatalf("prefix / exclude %v: %d %s, want %d", ex, resp.Status, e.Code, tc.want)
		}
	}
}

// The runtime half of REV-REQEXCL-UNIVERSAL: the config the validator accepted
// is the config the runtime runs (H-6 rule 3). A put at
// /{local}/system/history/x does not advance the head, and the control — a
// put under the same "/" config outside the excluded subtree — does, so a "/"
// that never fires cannot pass this.
func TestAutoVersion_TheUniversalPrefixDoesNotVersionALocalHistoryWrite(t *testing.T) {
	f := newAutoVersionFixture(t)
	f.enableTracking(t, "/")
	f.enableAutoVersion(t, "/", []string{f.nsID + "/system/*"})
	if _, ok := f.av.configs["/"]; !ok {
		t.Fatal("a / config excluding {local}/system/* was not loaded")
	}
	f.putEntity(t, "system/history/x", "primitive/string", "h")
	if _, ok := f.head("/"); ok {
		t.Fatal("a write under /{local}/system/history/ was versioned by a / config excluding {local}/system/*")
	}
	f.putEntity(t, "data/x", "primitive/string", "d")
	if _, ok := f.head("/"); !ok {
		t.Fatal("control: a write under /{local}/data/ was not versioned by the same / config")
	}
}

// REV-REQEXCL-FOREIGN: a prefix in another namespace encompasses none of the
// local subtrees, so it needs no required exclude.
func TestConfigSet_AForeignPrefixNeedsNoRequiredExcludes(t *testing.T) {
	trueVal := true
	other, _ := crypto.Generate()
	h := NewHandler()
	hctx := newTestContext()
	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "config", types.RevisionConfigParamsData{
		Name: "av", Action: "set",
		Config: &types.RevisionConfigData{Prefix: "/" + string(other.PeerID()) + "/", AutoVersion: &trueVal},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		t.Fatalf("foreign prefix with no excludes: %d %s, want 200", resp.Status, e.Code)
	}
}

// TREE-PREFIX-SLASH (REVISION 3.17 DRAFT 3 H-5 rule 4, cut B B-4): a revision
// config whose prefix does not end with "/" answers 400 invalid_params, so
// /{p} and /{p}/ never configure one subtree twice. Row 8's "/{local}" case
// is this row now: it is refused for its slash before V2 reads it.
func TestConfigSet_APrefixWithoutATrailingSlashIsRefused(t *testing.T) {
	trueVal := true
	for _, prefix := range []func(local string) string{
		func(l string) string { return "/" + l },
		func(string) string { return "project" },
		func(l string) string { return "/" + l + "/project" },
	} {
		h := NewHandler()
		hctx := newTestContext()
		pfx := prefix(string(hctx.LocalPeerID))
		if st, code := configCall(t, h, hctx, types.RevisionConfigParamsData{Name: "x", Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &trueVal}}); st != 400 || code != "invalid_params" {
			t.Fatalf("prefix %q: %d %s, want 400 invalid_params", pfx, st, code)
		}
	}
}
