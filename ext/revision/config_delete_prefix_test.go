package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

func configCall(t *testing.T, h *Handler, hctx *handler.HandlerContext, p types.RevisionConfigParamsData) (uint, string) {
	t.Helper()
	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "config", p))
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 200 {
		_ = ecf.Decode(resp.Result.Data, &e)
	}
	return resp.Status, e.Code
}

// REV-CONFIG-ROUNDTRIP (REVISION 3.17 DRAFT 3 H-2, cut B B-3): §4.4.17's own
// example — name "my-project", prefix "project/" — set and then deleted by
// prefix. Before H-2 go read name as the prefix, so this delete answered 404.
func TestConfigDelete_IsAddressedByPrefix(t *testing.T) {
	trueVal := true
	h := NewHandler()
	hctx := newTestContext()
	local := string(hctx.LocalPeerID)
	set := types.RevisionConfigParamsData{Name: "my-project", Action: "set",
		Config: &types.RevisionConfigData{Prefix: "project/", AutoVersion: &trueVal}}
	if st, code := configCall(t, h, hctx, set); st != 200 {
		t.Fatalf("set: %d %s", st, code)
	}
	abs := resolvePrefix("project/", local)
	cfgPath := configPath(PrefixHash(abs))
	trackPath := "system/tree/tracking-config/" + trackingConfigKey(abs)
	if _, ok := hctx.LocationIndex.Get(trackPath); !ok {
		t.Fatal("auto_version set wrote no tracking config")
	}

	// D1: a delete with no prefix is refused; the label addresses nothing.
	if st, code := configCall(t, h, hctx, types.RevisionConfigParamsData{Name: "my-project", Action: "delete"}); st != 400 || code != "config/invalid-prefix" {
		t.Fatalf("delete with name only: %d %s, want 400 config/invalid-prefix", st, code)
	}
	if _, ok := hctx.LocationIndex.Get(cfgPath); !ok {
		t.Fatal("a refused delete unbound the config")
	}

	del := types.RevisionConfigParamsData{Name: "my-project", Action: "delete", Prefix: "project/"}
	if st, code := configCall(t, h, hctx, del); st != 200 {
		t.Fatalf("delete by prefix: %d %s, want 200", st, code)
	}
	if _, ok := hctx.LocationIndex.Get(cfgPath); ok {
		t.Fatal("the config is still bound after delete")
	}
	if _, ok := hctx.LocationIndex.Get(trackPath); ok {
		t.Fatal("the tracking config survived the delete of an auto_version config")
	}
	// D2: nothing left to delete.
	if st, code := configCall(t, h, hctx, del); st != 404 || code != "config/not-found" {
		t.Fatalf("second delete: %d %s, want 404 config/not-found", st, code)
	}
}

// V7 (H-2): one request, one address. A set whose params prefix and
// config.data.prefix resolve to different paths is refused; the same prefix
// in its relative and absolute spellings is one address (REV-PREFIX-FORM's
// {H} half).
func TestConfigSet_ParamsPrefixMustNameTheSameConfig(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	local := string(hctx.LocalPeerID)
	mismatch := types.RevisionConfigParamsData{Name: "x", Action: "set", Prefix: "other/",
		Config: &types.RevisionConfigData{Prefix: "project/"}}
	if st, code := configCall(t, h, hctx, mismatch); st != 400 || code != "config/invalid-prefix" {
		t.Fatalf("mismatched prefixes: %d %s, want 400 config/invalid-prefix", st, code)
	}
	same := types.RevisionConfigParamsData{Name: "x", Action: "set", Prefix: "/" + local + "/project/",
		Config: &types.RevisionConfigData{Prefix: "project/"}}
	if st, code := configCall(t, h, hctx, same); st != 200 {
		t.Fatalf("relative and absolute spellings of one prefix: %d %s, want 200", st, code)
	}
	if st, code := configCall(t, h, hctx, types.RevisionConfigParamsData{Name: "x", Action: "delete", Prefix: "/" + local + "/project/"}); st != 200 {
		t.Fatalf("delete by the absolute spelling of a relative set: %d %s, want 200", st, code)
	}
}
