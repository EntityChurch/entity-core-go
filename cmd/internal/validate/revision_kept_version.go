package validate

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// The one-peer, wire-observable rows of
// PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// (REVISION 3.17 DRAFT 3): H-2's §3.4 (REV-CONFIG-ROUNDTRIP, REV-PREFIX-FORM),
// H-5's §3a.4 (TREE-ROOT-KEY-ABSOLUTE, TREE-PREFIX-SLASH) and H-6's §3b.3
// (REV-REQEXCL-*). The two-peer rows and REV-RETAIN-CLOSURE are not here.
//
// Shape every row keeps:
//   - a rig failure (a write the row needs, a cleanup) is FAIL, never SKIP;
//   - every refusal arm sits beside an admitted twin that differs from it by
//     the one thing the rule names, so the refusal cannot be any other rule's
//     (CONFORMANCE-GATE-AND-ORACLE-AUTHORING "A deny row must be refusable ONLY
//     by the rule it names");
//   - every config and binding a row writes is removed before it returns, and a
//     row that cannot remove it says so in its FAIL — a "/" or system/ config
//     left armed would version every later write on the peer.
//
// Configs these rows delete carry name == prefix, so a seat that still reads
// `name` as the address cleans up too: only REV-CONFIG-ROUNDTRIP and
// REV-PREFIX-FORM, whose subject is the address, carry a name that is not it.

// addRequiredExcludeFrameRows declares and runs REV-REQEXCL-* (§3b.3, H-6).
func addRequiredExcludeFrameRows(ctx context.Context, client *PeerClient, r *CheckRunner) {

	local := string(client.RemotePeerID())
	tv := true

	r.Run("rev_reqexcl_universal", func() CheckOutcome {
		const pfx = "/"
		ph := revision.PrefixHash(pfx)
		cfgPath := "system/revision/" + ph + "/config"
		headPath := "system/revision/" + ph + "/head"
		if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil {
			return FailCheck("rig: read " + cfgPath + ": " + err.Error())
		} else if bound {
			return FailCheck("rig: a \"/\" revision config is already bound at " + cfgPath + " — this row will not overwrite a config it did not write (a prior run left it, or the peer is configured)")
		}

		// Refusal arm: the peer-relative shorthand, which under "/" matches nothing.
		st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv, Exclude: []string{"system/*"}}})
		if err != nil {
			return FailCheck("config set \"/\" exclude [system/*]: " + err.Error())
		}
		if st == 200 {
			cleanup := kvDeleteConfigs(ctx, client, pfx)
			return FailCheck("prefix \"/\" with exclude [system/*] and auto_version was ACCEPTED, want 400 config/missing-required-exclude: under \"/\" a local history write's subject is {local}/system/history/x, which system/* never matches (H-6 rule 1)" + cleanup)
		}
		if st != 400 || code != "config/missing-required-exclude" {
			return FailCheck(fmt.Sprintf("prefix \"/\" exclude [system/*]: %d %s, want 400 config/missing-required-exclude", st, code))
		}
		if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil || bound {
			return FailCheck(fmt.Sprintf("a refused \"/\" config is bound at %s (bound=%v err=%v)", cfgPath, bound, err))
		}

		// Admitted twin: the same config, the exclude written in the prefix's frame.
		st, code, _, err = revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv, Exclude: []string{local + "/system/*"}}})
		if err != nil {
			return FailCheck("config set \"/\" exclude [{local}/system/*]: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("prefix \"/\" with exclude [{local}/system/*] answered %d %s, want 200 — the correctly framed exclude covers every required subtree (H-6 rule 2)", st, code))
		}

		n := rand.Intn(1000000)
		histPath := fmt.Sprintf("system/history/validate-reqexcl-%d", n)
		ctrlPath := fmt.Sprintf("/%s/validate-reqexcl-%d/x", client.LocalPeerID(), n)
		fail := func(msg string) CheckOutcome {
			return FailCheck(msg + kvDeleteConfigs(ctx, client, pfx) + kvRemovePaths(ctx, client, histPath, ctrlPath))
		}

		before, hadBefore, err := treeBoundAt(ctx, client, headPath)
		if err != nil {
			return fail("rig: read head " + headPath + ": " + err.Error())
		}
		if _, err := client.TreePut(ctx, histPath, mustCreateEntity("test/reqexcl", map[string]int{"history": n})); err != nil {
			return fail("rig: put " + histPath + ": " + err.Error())
		}
		after, hadAfter, err := treeBoundAt(ctx, client, headPath)
		if err != nil {
			return fail("rig: read head after the history write: " + err.Error())
		}
		if hadAfter != hadBefore || after != before {
			return fail(fmt.Sprintf("a put at /{local}/system/history/ advanced the \"/\" head (%v %s -> %v %s) under a config excluding {local}/system/* — the validator and the runtime read the pattern in different frames (H-6 rule 3)", hadBefore, before.String(), hadAfter, after.String()))
		}

		// Control: outside the excluded subtree, the same "/" config versions.
		if _, err := client.TreePut(ctx, ctrlPath, mustCreateEntity("test/reqexcl", map[string]int{"control": n})); err != nil {
			return fail("rig: control put " + ctrlPath + ": " + err.Error())
		}
		headEnt, ctrlStatus, err := treeGetStatus(ctx, client, headPath)
		if err != nil {
			return fail("rig: read head after the control write: " + err.Error())
		}
		if ctrlStatus != 200 || (hadBefore && headEnt.ContentHash == before) {
			return fail(fmt.Sprintf("control: a put at %s did not advance the \"/\" head (status %d) — a \"/\" config that never fires would pass the excluded half, so this row cannot", ctrlPath, ctrlStatus))
		}
		ver, err := types.RevisionEntryDataFromEntity(headEnt)
		if err != nil {
			return fail("the \"/\" head does not decode as a version entry: " + err.Error())
		}
		// The control's version descends directly from the head the excluded
		// write left alone, so a late version of the history write shows here.
		if hadBefore && (len(ver.Parents) != 1 || ver.Parents[0] != before) {
			return fail(fmt.Sprintf("the control's version has parents %v, want [%s] — another version landed between the excluded write and the control", ver.Parents, before.String()))
		}
		if !hadBefore && len(ver.Parents) != 0 {
			return fail(fmt.Sprintf("the control's version is the first under \"/\" and has parents %v — the excluded write produced a version", ver.Parents))
		}

		if out := kvDeleteConfigs(ctx, client, pfx) + kvRemovePaths(ctx, client, histPath, ctrlPath); out != "" {
			return FailCheck("rows held, but cleanup failed:" + out)
		}
		return PassCheck("\"/\": [system/*] refused 400 config/missing-required-exclude, [{local}/system/*] accepted; a put at /{local}/system/history/ left the head unmoved and the control put outside it advanced it")
	})

	r.Run("rev_reqexcl_prefix_frame", func() CheckOutcome {
		const pfx = "system/"
		rootFramed := []string{"system/revision/*", "system/tree/root/*", "system/tree/tracking-config/*", "system/history/*", "system/clock/*"}
		prefixFramed := []string{"revision/*", "tree/root/*", "tree/tracking-config/*", "history/*", "clock/*"}
		return kvRefuseThenAdmit(ctx, client, pfx, rootFramed, prefixFramed,
			"prefix system/: the five required excludes root-framed (system/history/* …) are refused and the same five in the prefix's frame (history/* …) accepted")
	})

	r.Run("rev_reqexcl_inside", func() CheckOutcome {
		pfx := fmt.Sprintf("system/history/validate-reqexcl-%d/", rand.Intn(1000000))
		return kvRefuseThenAdmit(ctx, client, pfx, nil, []string{"*"},
			"prefix "+pfx+" (inside the required system/history/ subtree): no exclude refused, [\"*\"] accepted")
	})

	r.Run("rev_reqexcl_foreign", func() CheckOutcome {
		other, err := crypto.Generate()
		if err != nil {
			return FailCheck("rig: generate a foreign peer id: " + err.Error())
		}
		// Control: the local namespace's own prefix with no exclude is refused,
		// so a peer that admits every config cannot pass the foreign half.
		ctl := kvRefuseThenAdmit(ctx, client, "/"+local+"/", nil, []string{"system/*"}, "")
		if ctl.Severity() != Pass {
			return FailCheck("control (/{local}/ with no exclude must be refused, with [system/*] accepted): " + ctl.message)
		}
		pfx := "/" + string(other.PeerID()) + "/"
		st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv}})
		if err != nil {
			return FailCheck("config set /{other}/: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("prefix /{other}/ with no exclude answered %d %s, want 200 — a foreign namespace encompasses none of the local required subtrees (H-6 rule 1)", st, code))
		}
		if out := kvDeleteConfigs(ctx, client, pfx); out != "" {
			return FailCheck("accepted, but cleanup failed:" + out)
		}
		return PassCheck("prefix /{other}/ with no exclude accepted; control /{local}/ with no exclude refused 400 config/missing-required-exclude")
	})
}

// kvRefuseThenAdmit sets prefix with auto_version and the refused excludes
// (want 400 config/missing-required-exclude, nothing bound), then with the
// admitted ones (want 200), then deletes it.
func kvRefuseThenAdmit(ctx context.Context, client *PeerClient, pfx string, refused, admitted []string, passMsg string) CheckOutcome {
	tv := true
	abs := pfx
	if !strings.HasPrefix(abs, "/") {
		abs = "/" + string(client.RemotePeerID()) + "/" + pfx
	}
	cfgPath := "system/revision/" + revision.PrefixHash(abs) + "/config"
	if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil {
		return FailCheck("rig: read " + cfgPath + ": " + err.Error())
	} else if bound {
		return FailCheck("rig: a revision config for " + pfx + " is already bound — this row will not overwrite a config it did not write")
	}
	st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
		Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv, Exclude: refused}})
	if err != nil {
		return FailCheck(fmt.Sprintf("config set %s exclude %v: %s", pfx, refused, err))
	}
	if st == 200 {
		return FailCheck(fmt.Sprintf("prefix %s with exclude %v and auto_version was ACCEPTED, want 400 config/missing-required-exclude: in the prefix's frame (§2.4) those patterns leave a required subtree uncovered (H-6 rule 2)", pfx, refused) + kvDeleteConfigs(ctx, client, pfx))
	}
	if st != 400 || code != "config/missing-required-exclude" {
		return FailCheck(fmt.Sprintf("prefix %s exclude %v: %d %s, want 400 config/missing-required-exclude", pfx, refused, st, code))
	}
	if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil || bound {
		return FailCheck(fmt.Sprintf("a refused config is bound at %s (bound=%v err=%v)", cfgPath, bound, err))
	}
	st, code, _, err = revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
		Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv, Exclude: admitted}})
	if err != nil {
		return FailCheck(fmt.Sprintf("config set %s exclude %v: %s", pfx, admitted, err))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("prefix %s with exclude %v answered %d %s, want 200 — those patterns, read by §2.4's glob_match on the prefix-relative subject, cover every required subtree the prefix reaches (H-6 rule 2)", pfx, admitted, st, code))
	}
	if out := kvDeleteConfigs(ctx, client, pfx); out != "" {
		return FailCheck("refusal and admission held, but cleanup failed:" + out)
	}
	return PassCheck(passMsg)
}

// addConfigAddressRows declares and runs REV-CONFIG-ROUNDTRIP and
// REV-PREFIX-FORM (§3.4, H-2) plus the revision-config half of
// TREE-PREFIX-SLASH (§3a.4, H-5 rule 4).
func addConfigAddressRows(ctx context.Context, client *PeerClient, r *CheckRunner) {

	remote := string(client.RemotePeerID())
	tv := true

	r.Run("rev_config_roundtrip", func() CheckOutcome {
		n := rand.Intn(1000000)
		pfx := fmt.Sprintf("system/validate/auto-version-rt-%d/", n)
		label := fmt.Sprintf("validate-roundtrip-label-%d", n)
		cfgPath := "system/revision/" + revision.PrefixHash("/"+remote+"/"+pfx) + "/config"
		st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: label, Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &tv}})
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("rig: config set %s: %d %s %v", pfx, st, code, err))
		}
		fail := func(msg string) CheckOutcome { return FailCheck(msg + kvDeleteConfigs(ctx, client, pfx)) }
		if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil || !bound {
			return fail(fmt.Sprintf("after set, nothing bound at %s (err=%v) — the config is stored at system/revision/{prefix_hash(absolute prefix)}/config (§3.1)", cfgPath, err))
		}
		if _, ok := findTrackingConfig(ctx, client, pfx); !ok {
			return fail("rig: auto_version: true wrote no tracking config for " + pfx)
		}

		st, code, _, err = revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: label, Action: "delete", Prefix: pfx})
		if err != nil {
			return fail("delete: " + err.Error())
		}
		if st != 200 {
			return fail(fmt.Sprintf("delete {name: %q, prefix: %q} answered %d %s, want 200 — the address is the prefix; name is a label (§4.4.17 D1–D2)", label, pfx, st, code))
		}
		if _, bound, err := treeBoundAt(ctx, client, cfgPath); err != nil || bound {
			return fail(fmt.Sprintf("after a 200 delete, %s is still bound (bound=%v err=%v)", cfgPath, bound, err))
		}
		st, code, _, err = revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: label, Action: "delete", Prefix: pfx})
		if err != nil {
			return FailCheck("second delete: " + err.Error())
		}
		if st != 404 || code != "config/not-found" {
			return FailCheck(fmt.Sprintf("a second delete answered %d %s, want 404 config/not-found (D2)", st, code))
		}
		if _, ok := findTrackingConfig(ctx, client, pfx); ok {
			return FailCheck("the tracking config for " + pfx + " survived the delete of an auto_version config" + kvRemoveTrackingConfig(ctx, client, pfx))
		}
		return PassCheck("set, then delete by prefix with name a label: 200, config unbound, second delete 404 config/not-found, tracking config removed")
	})

	r.Run("rev_prefix_form", func() CheckOutcome {
		n := rand.Intn(1000000)
		rel := fmt.Sprintf("system/validate/auto-version-pf-%d/", n)
		abs := "/" + remote + "/" + rel
		ph, phAsWritten := revision.PrefixHash(abs), revision.PrefixHash(rel)
		headPath := "system/revision/" + ph + "/head"
		label := fmt.Sprintf("validate-prefix-form-%d", n)
		fA, fB := rel+"a", abs+"b"
		fail := func(msg string) CheckOutcome {
			return FailCheck(msg + kvDeleteConfigs(ctx, client, abs) + kvRemovePaths(ctx, client, fA, fB))
		}

		st, code, res1, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: label, Action: "set",
			Config: &types.RevisionConfigData{Prefix: rel, AutoVersion: &tv}})
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("rig: config set (peer-relative %s): %d %s %v", rel, st, code, err))
		}
		if _, err := client.TreePut(ctx, fA, mustCreateEntity("test/prefix-form", map[string]int{"a": n})); err != nil {
			return fail("rig: put " + fA + ": " + err.Error())
		}
		h1, ok1, err := treeBoundAt(ctx, client, headPath)
		if err != nil || !ok1 {
			return fail(fmt.Sprintf("after an in-prefix write under the peer-relative config, no head at system/revision/{prefix_hash(%s)}/head (err=%v)", abs, err))
		}

		st, code, res2, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: label, Action: "set",
			Config: &types.RevisionConfigData{Prefix: abs, AutoVersion: &tv}})
		if err != nil || st != 200 {
			return fail(fmt.Sprintf("config set (absolute %s): %d %s %v", abs, st, code, err))
		}
		norm := func(p string) string { return strings.TrimPrefix(p, "/"+remote+"/") }
		want := "system/revision/" + ph + "/config"
		if norm(res1.ConfigPath) != want || norm(res2.ConfigPath) != want {
			return fail(fmt.Sprintf("config_path: peer-relative %q, absolute %q, want both %q — the two forms are one prefix, so one {H}", res1.ConfigPath, res2.ConfigPath, want))
		}
		if _, err := client.TreePut(ctx, fB, mustCreateEntity("test/prefix-form", map[string]int{"b": n})); err != nil {
			return fail("rig: put " + fB + ": " + err.Error())
		}
		h2, ok2, err := treeBoundAt(ctx, client, headPath)
		if err != nil || !ok2 || h2 == h1 {
			return fail(fmt.Sprintf("after an in-prefix write under the absolute config the head at {H} did not advance (%s -> %s, bound=%v err=%v)", h1.String(), h2.String(), ok2, err))
		}
		for _, p := range []string{"system/revision/" + phAsWritten + "/config", "system/revision/" + phAsWritten + "/head"} {
			if _, bound, err := treeBoundAt(ctx, client, p); err != nil || bound {
				return fail(fmt.Sprintf("%s is bound (err=%v) — keyed by prefix_hash of the prefix AS WRITTEN; stored and hashed prefixes are always absolute", p, err))
			}
		}
		if out := kvDeleteConfigs(ctx, client, abs) + kvRemovePaths(ctx, client, fA, fB); out != "" {
			return FailCheck("rows held, but cleanup failed:" + out)
		}
		return PassCheck("peer-relative and absolute prefix produced one {H}; an in-prefix write versioned under it after each; nothing keyed by the prefix as written")
	})

	r.Run("tree_prefix_slash_revision_config", func() CheckOutcome {
		pfx := fmt.Sprintf("system/validate/slash-rev-%d", rand.Intn(1000000))
		fv := false
		// auto_version false: no required-exclude rule can refuse it, so the
		// slash is the only thing that differs between the two arms.
		st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx, Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx, AutoVersion: &fv}})
		if err != nil {
			return FailCheck("config set " + pfx + ": " + err.Error())
		}
		if st == 200 {
			return FailCheck("a revision config with prefix " + pfx + " (no trailing \"/\") was ACCEPTED, want 400 invalid_params — /{p} and /{p}/ would configure one subtree twice (§3.4.1a, H-5 rule 4)" + kvDeleteConfigs(ctx, client, pfx))
		}
		if st != 400 || code != "invalid_params" {
			return FailCheck(fmt.Sprintf("prefix %s (no trailing \"/\"): %d %s, want 400 invalid_params", pfx, st, code))
		}
		st, code, _, err = revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: pfx + "/", Action: "set",
			Config: &types.RevisionConfigData{Prefix: pfx + "/", AutoVersion: &fv}})
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("admitted twin: prefix %s/ answered %d %s %v, want 200", pfx, st, code, err))
		}
		if out := kvDeleteConfigs(ctx, client, pfx+"/"); out != "" {
			return FailCheck("held, but cleanup failed:" + out)
		}
		return PassCheck("revision config prefix without trailing \"/\" refused 400 invalid_params; with \"/\" accepted")
	})
}

// addTrackedRootKeyRows declares and runs TREE-ROOT-KEY-ABSOLUTE and the
// tracking-config half of TREE-PREFIX-SLASH (§3a.4, H-5 rules 3–4), through
// real tree:put of tracking configs.
func addTrackedRootKeyRows(ctx context.Context, client *PeerClient, r *CheckRunner) {

	self := string(client.RemotePeerID())
	x := string(client.LocalPeerID())

	r.Run("tree_root_key_absolute", func() CheckOutcome {
		if o, ok := extensionCarveOut(client, "EXTENSION-TREE §3.4.1 tracked roots"); ok {
			return o
		}
		n := rand.Intn(1000000)
		p := fmt.Sprintf("system/validate/rootkey-%d/", n)
		d := fmt.Sprintf("validate-rootkey-%d/", n)
		relX, absX := x+"/"+d, "/"+x+"/"+d
		cfgs := map[string]string{
			fmt.Sprintf("system/tree/tracking-config/validate-rootkey-%d-p", n):   p,
			fmt.Sprintf("system/tree/tracking-config/validate-rootkey-%d-rel", n): relX,
			fmt.Sprintf("system/tree/tracking-config/validate-rootkey-%d-abs", n): absX,
		}
		writes := []string{p + "a", relX + "a", absX + "a"}
		cleanupPaths := append([]string{}, writes...)
		for cp := range cfgs {
			cleanupPaths = append(cleanupPaths, cp)
		}
		fail := func(msg string) CheckOutcome { return FailCheck(msg + kvRemovePaths(ctx, client, cleanupPaths...)) }

		for cp, prefix := range cfgs {
			ent, err := types.TrackingConfigData{Prefix: prefix, Enabled: true}.ToEntity()
			if err != nil {
				return fail("rig: build tracking config: " + err.Error())
			}
			if _, err := client.TreePut(ctx, cp, ent); err != nil {
				return fail(fmt.Sprintf("rig: tree:put tracking config %s (prefix %s): %s", cp, prefix, err))
			}
		}
		for i, w := range writes {
			if _, err := client.TreePut(ctx, w, mustCreateEntity("test/rootkey", map[string]int{"n": n, "i": i})); err != nil {
				return fail("rig: put " + w + ": " + err.Error())
			}
		}
		pKey := strings.Trim(p, "/")
		want := map[string]string{
			"system/tree/root/" + self + "/" + pKey:                    "peer-relative " + p,
			"system/tree/root/" + x + "/" + strings.Trim(d, "/"):       "absolute " + absX,
			"system/tree/root/" + self + "/" + strings.Trim(relX, "/"): "peer-relative " + relX,
		}
		for path, what := range want {
			if _, bound, err := treeBoundAt(ctx, client, path); err != nil || !bound {
				return fail(fmt.Sprintf("the tracked root for %s is not at %s (err=%v) — a root is keyed by its absolute prefix, so {X}/d/ and /{X}/d/ are two roots (H-5 rule 3)", what, path, err))
			}
		}
		asWritten := "system/tree/root/" + pKey
		if _, bound, err := treeBoundAt(ctx, client, asWritten); err != nil || bound {
			return fail(fmt.Sprintf("%s is bound (err=%v) — the peer-relative prefix %s keyed as written", asWritten, err, p))
		}
		if out := kvRemovePaths(ctx, client, cleanupPaths...); out != "" {
			return FailCheck("rows held, but cleanup failed:" + out)
		}
		return PassCheck(fmt.Sprintf("roots at system/tree/root/{self}/%s, system/tree/root/{X}/%s and system/tree/root/{self}/{X}/%s; none keyed as written", pKey, strings.Trim(d, "/"), strings.Trim(d, "/")))
	})

	r.Run("tree_prefix_slash_tracking_config", func() CheckOutcome {
		if o, ok := extensionCarveOut(client, "EXTENSION-TREE §3.4.1a tracking configs"); ok {
			return o
		}
		n := rand.Intn(1000000)
		cp := fmt.Sprintf("system/tree/tracking-config/validate-slash-%d", n)
		prefix := fmt.Sprintf("system/validate/slash-tc-%d", n)
		bad, _ := types.TrackingConfigData{Prefix: prefix, Enabled: true}.ToEntity()
		st, code, err := treePutStatus(ctx, client, cp, &bad)
		if err != nil {
			return FailCheck("tree:put tracking config: " + err.Error())
		}
		if st == 200 {
			return FailCheck("a tracking config with prefix " + prefix + " (no trailing \"/\") was ACCEPTED, want 400 invalid_params (§3.4.1a, H-5 rule 4)" + kvRemovePaths(ctx, client, cp))
		}
		if st != 400 || code != "invalid_params" {
			return FailCheck(fmt.Sprintf("tracking config prefix %s: %d %s, want 400 invalid_params", prefix, st, code))
		}
		if _, bound, err := treeBoundAt(ctx, client, cp); err != nil || bound {
			return FailCheck(fmt.Sprintf("a refused tracking config is bound at %s (bound=%v err=%v)", cp, bound, err))
		}
		good, _ := types.TrackingConfigData{Prefix: prefix + "/", Enabled: true}.ToEntity()
		st, code, err = treePutStatus(ctx, client, cp, &good)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("admitted twin: prefix %s/ answered %d %s %v, want 200", prefix, st, code, err))
		}
		if out := kvRemovePaths(ctx, client, cp); out != "" {
			return FailCheck("held, but cleanup failed:" + out)
		}
		return PassCheck("tracking config prefix without trailing \"/\" refused 400 invalid_params and unbound; with \"/\" accepted")
	})
}

// --- helpers ---

// revConfigCall sends system/revision config and returns status, error code
// and, on 200, the decoded result.
func revConfigCall(ctx context.Context, client *PeerClient, params types.RevisionConfigParamsData) (uint, string, types.RevisionConfigResultData, error) {
	resp, err := client.RevisionExecute(ctx, "config", params)
	if err != nil {
		return 0, "", types.RevisionConfigResultData{}, err
	}
	var res types.RevisionConfigResultData
	if resp.Status == 200 {
		if _, err := decodeRevisionResult(resp, &res); err != nil {
			return resp.Status, "", res, fmt.Errorf("decode config result: %w", err)
		}
		return resp.Status, "", res, nil
	}
	var resultEnt entity.Entity
	var errData types.ErrorData
	if err := ecf.Decode(resp.Result, &resultEnt); err == nil {
		if inner, _, err := unwrapResultEnvelope(resultEnt); err == nil {
			resultEnt = inner
		}
		_ = ecf.Decode(resultEnt.Data, &errData)
	}
	return resp.Status, errData.Code, res, nil
}

// kvDeleteConfigs deletes the revision config for each prefix (name ==
// prefix, so either reading of the address finds it) and returns "" or a
// description of what it could not remove. Call it only for a config the row
// set.
func kvDeleteConfigs(ctx context.Context, client *PeerClient, prefixes ...string) string {
	var out string
	for _, p := range prefixes {
		st, code, _, err := revConfigCall(ctx, client, types.RevisionConfigParamsData{Name: p, Action: "delete", Prefix: p})
		// 200 only: every caller set this config, so a 404 here is a delete
		// that did not find what was set — and the config is still armed.
		if err != nil || st != 200 {
			out += fmt.Sprintf(" [cleanup: delete config %s: %d %s %v — LEFT ARMED on the peer]", p, st, code, err)
		}
	}
	return out
}

// kvRemoveTrackingConfig removes a tracking config a peer left behind.
func kvRemoveTrackingConfig(ctx context.Context, client *PeerClient, prefix string) string {
	abs := "/" + string(client.RemotePeerID()) + "/" + prefix
	return kvRemovePaths(ctx, client, "system/tree/tracking-config/"+revision.PrefixHash(abs))
}

// kvRemovePaths unbinds each path; 200 and 404 are both "gone".
func kvRemovePaths(ctx context.Context, client *PeerClient, paths ...string) string {
	var out string
	for _, p := range paths {
		st, err := client.TreeRemove(ctx, p)
		if err != nil || (st != 200 && st != 404) {
			out += fmt.Sprintf(" [cleanup: remove %s: %d %v]", p, st, err)
		}
	}
	return out
}

// treePutStatus is a tree:put that reports the status and error code instead
// of folding a refusal into an error. A nil entity removes.
func treePutStatus(ctx context.Context, client *PeerClient, path string, ent *entity.Entity) (uint, string, error) {
	params, resource, err := tree.CreatePutRequest(path, ent)
	if err != nil {
		return 0, "", err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID()), "put", params, resource)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

// treeGetStatus reads an entity and reports the status; a non-200 is not an
// error, so a caller can tell "unbound" from "could not look".
func treeGetStatus(ctx context.Context, client *PeerClient, path string) (entity.Entity, uint, error) {
	params, resource, err := tree.CreateGetRequest(path, "entity")
	if err != nil {
		return entity.Entity{}, 0, err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID()), "get", params, resource)
	if err != nil {
		return entity.Entity{}, 0, err
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return entity.Entity{}, 0, err
	}
	if resp.Status != 200 {
		return entity.Entity{}, resp.Status, nil
	}
	var ent entity.Entity
	if err := ecf.Decode(resp.Result, &ent); err != nil {
		return entity.Entity{}, resp.Status, fmt.Errorf("decode result entity: %w", err)
	}
	return ent, 200, nil
}

// treeBoundAt reports whether path is bound (200) or unbound (404), and the
// bound entity's hash. Any other status is an error: could-not-look is not
// unbound.
func treeBoundAt(ctx context.Context, client *PeerClient, path string) (hash.Hash, bool, error) {
	ent, st, err := treeGetStatus(ctx, client, path)
	switch {
	case err != nil:
		return hash.Hash{}, false, err
	case st == 200:
		return ent.ContentHash, true, nil
	case st == 404:
		return hash.Hash{}, false, nil
	}
	return hash.Hash{}, false, fmt.Errorf("tree get %s: status %d", path, st)
}

// addCommitMarksDeleteRow declares-at-caller and runs REV-COMMIT-MARKS-DELETE
// (§3c.4; an existing MUST, EXTENSION-REVISION §6.1 Amendment 2, declared as a
// cell because two kernels each missed one road). Unbind a path bound in the
// head's trie and emit a version by (a) `commit` and (b) auto-version: each
// new version binds the path to the canonical deletion marker, and the
// deletion-only commit is a new version, not a dedup. A version that merely
// lacks the path is a delete that never travels — a pull from it reports
// success and keeps the file.
func addCommitMarksDeleteRow(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run("rev_commit_marks_delete", func() CheckOutcome {
		n := rand.Intn(1000000)
		marker := types.CanonicalDeletionMarkerHash()

		// The `commit` road: no config, so no auto-version can emit for it.
		cp := fmt.Sprintf("validate-cmd-commit-%d/", n)
		if out := commitRoadMarksDelete(ctx, client, cp, marker); out != "" {
			return FailCheck("commit road: " + out + kvRemovePaths(ctx, client, cp+"keep", cp+"gone"))
		}
		if out := kvRemovePaths(ctx, client, cp+"keep", cp+"gone"); out != "" {
			return FailCheck("commit road held, but cleanup failed:" + out)
		}

		// The auto-version road.
		ap := fmt.Sprintf("validate-cmd-auto-%d/", n)
		if err := writeRevisionConfig(ctx, client, ap, true, nil); err != nil {
			return FailCheck("auto road: rig: config: " + err.Error())
		}
		out := autoRoadMarksDelete(ctx, client, ap, marker)
		cleanup := kvDeleteConfigs(ctx, client, ap) + kvRemovePaths(ctx, client, ap+"keep", ap+"gone")
		if out != "" {
			return FailCheck("auto-version road: " + out + cleanup)
		}
		if cleanup != "" {
			return FailCheck("both roads held, but cleanup failed:" + cleanup)
		}
		return PassCheck("an unbound path binds the canonical deletion marker in the next version on both the commit road and the auto-version road; a deletion-only commit is a new version")
	})
}

func commitRoadMarksDelete(ctx context.Context, client *PeerClient, prefix string, marker hash.Hash) string {
	commit := func() (types.RevisionCommitResultData, string) {
		resp, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: prefix})
		var res types.RevisionCommitResultData
		if err != nil || resp.Status != 200 {
			return res, fmt.Sprintf("commit: %d %v", resp.Status, err)
		}
		if _, err := decodeRevisionResult(resp, &res); err != nil {
			return res, "decode commit result: " + err.Error()
		}
		return res, ""
	}
	for _, k := range []string{"keep", "gone"} {
		if _, err := client.TreePut(ctx, prefix+k, mustCreateEntity("test/rev-commit-marks", map[string]string{"k": k})); err != nil {
			return "rig: put " + k + ": " + err.Error()
		}
	}
	v1, out := commit()
	if out != "" {
		return "rig: first " + out
	}
	if st, err := client.TreeRemove(ctx, prefix+"gone"); err != nil || st != 200 {
		return fmt.Sprintf("rig: remove gone: %d %v", st, err)
	}
	v2, out := commit()
	if out != "" {
		return "deletion-only " + out
	}
	if v2.Version == v1.Version {
		return "a deletion-only commit returned the head unchanged — marker augmentation precedes the dedup (§6.1, v3.3 D3), so it is a new version"
	}
	return versionBindsMarker(ctx, client, prefix, v2.Root, marker)
}

func autoRoadMarksDelete(ctx context.Context, client *PeerClient, prefix string, marker hash.Hash) string {
	head := func() (hash.Hash, string) {
		resp, _, err := client.RevisionExecuteFull(ctx, "log", types.RevisionLogParamsData{Prefix: prefix})
		if err != nil || resp.Status != 200 {
			return hash.Hash{}, fmt.Sprintf("log: %d %v", resp.Status, err)
		}
		var lr types.RevisionLogResultData
		if _, err := decodeRevisionResult(resp, &lr); err != nil {
			return hash.Hash{}, "decode log: " + err.Error()
		}
		if len(lr.Versions) == 0 {
			return hash.Hash{}, ""
		}
		return lr.Versions[0], ""
	}
	// waitPast polls until the head is neither zero nor `old`.
	waitPast := func(old hash.Hash) (hash.Hash, string) {
		deadline := time.Now().Add(5 * time.Second)
		for {
			h, out := head()
			if out != "" {
				return h, out
			}
			if !h.IsZero() && h != old {
				return h, ""
			}
			if time.Now().After(deadline) {
				return h, ""
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for _, k := range []string{"keep", "gone"} {
		if _, err := client.TreePut(ctx, prefix+k, mustCreateEntity("test/rev-commit-marks", map[string]string{"k": k, "road": "auto"})); err != nil {
			return "rig: put " + k + ": " + err.Error()
		}
	}
	// Wait for a version binding both, so the unbind below has a parent to
	// mark against.
	var h1 hash.Hash
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, out := waitPast(h1)
		if out != "" {
			return "rig: " + out
		}
		if ver, ok := revVersion(ctx, client, prefix, h); ok {
			if b, err := revTrieBindings(ctx, client, prefix, ver.Root); err == nil {
				if _, ok1 := b["keep"]; ok1 {
					if _, ok2 := b["gone"]; ok2 {
						h1 = h
						break
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return "rig: auto-version never emitted a version binding both paths within 5s"
		}
		h1 = h
	}
	if st, err := client.TreeRemove(ctx, prefix+"gone"); err != nil || st != 200 {
		return fmt.Sprintf("rig: remove gone: %d %v", st, err)
	}
	h2, out := waitPast(h1)
	if out != "" {
		return out
	}
	if h2 == h1 {
		return "no version was emitted within 5s of an unbind — the auto-version road deduped a deletion (§6.1, v3.3 D3)"
	}
	ver, ok := revVersion(ctx, client, prefix, h2)
	if !ok {
		return "could not read the post-unbind version " + h2.String()
	}
	return versionBindsMarker(ctx, client, prefix, ver.Root, marker)
}

// versionBindsMarker reads root's trie over the wire and returns "" when
// `gone` binds the marker and `keep` binds something else.
func versionBindsMarker(ctx context.Context, client *PeerClient, prefix string, root, marker hash.Hash) string {
	b, err := revTrieBindings(ctx, client, prefix, root)
	if err != nil {
		return "read the version's trie: " + err.Error()
	}
	g, ok := b["gone"]
	if !ok {
		return "the new version does not bind the unbound path at all — under §4.4.4 absence is no opinion, so the delete never travels (§6.1 Amendment 2: the path binds the canonical deletion marker)"
	}
	if g != marker {
		return fmt.Sprintf("the new version binds the unbound path to %s, not the canonical deletion marker %s", g, marker)
	}
	if k, ok := b["keep"]; !ok || k == marker {
		return "the new version lost or marked the path that is still bound"
	}
	return ""
}

// revVersion returns version h when it is the prefix's current head, read
// from fetch's included map; ok is false otherwise.
func revVersion(ctx context.Context, client *PeerClient, prefix string, h hash.Hash) (types.RevisionEntryData, bool) {
	resp, env, err := client.RevisionExecuteFull(ctx, "fetch", types.RevisionFetchParamsData{Prefix: prefix})
	if err != nil || resp.Status != 200 {
		return types.RevisionEntryData{}, false
	}
	included := env.Included
	var resultEnt entity.Entity
	if err := ecf.Decode(resp.Result, &resultEnt); err == nil {
		if _, inc, err := unwrapResultEnvelope(resultEnt); err == nil && inc != nil {
			included = inc
		}
	}
	return revisionGetVersionDataFromIncluded(included, h)
}

// revTrieBindings mirrors the trie at root through fetch-entities (nodes
// only; the leaves are not needed to read what each path binds) and returns
// its path → hash bindings. Could-not-mirror is an error, never an empty map.
func revTrieBindings(ctx context.Context, client *PeerClient, prefix string, root hash.Hash) (map[string]hash.Hash, error) {
	mirror := store.NewMemoryContentStore()
	want := []hash.Hash{root}
	for round := 0; len(want) > 0; round++ {
		if round >= 32 {
			return nil, fmt.Errorf("trie not complete after 32 fetch-entities rounds")
		}
		resp, env, err := client.RevisionExecuteFull(ctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
			Prefix: prefix, Snapshot: root, Hashes: want,
		})
		if err != nil || resp.Status != 200 {
			return nil, fmt.Errorf("fetch-entities: %d %v", resp.Status, err)
		}
		included := env.Included
		var resultEnt entity.Entity
		if err := ecf.Decode(resp.Result, &resultEnt); err == nil {
			if _, inc, err := unwrapResultEnvelope(resultEnt); err == nil && inc != nil {
				included = inc
			}
		}
		got := 0
		for _, e := range included {
			if _, err := mirror.Put(e); err == nil {
				got++
			}
		}
		if got == 0 {
			return nil, fmt.Errorf("fetch-entities returned none of %d trie nodes", len(want))
		}
		want = missingTrieNodes(mirror, root)
	}
	return tree.CollectAllBindings(mirror, root, ""), nil
}

// missingTrieNodes lists the trie node hashes under root not yet in cs.
func missingTrieNodes(cs store.ContentStore, root hash.Hash) []hash.Hash {
	var missing []hash.Hash
	var visit func(h hash.Hash)
	visit = func(h hash.Hash) {
		node, ok := tree.LoadTrieNode(cs, h)
		if !ok {
			missing = append(missing, h)
			return
		}
		for _, e := range node.Data {
			if !e.IsBucket() && e.Link != nil {
				visit(*e.Link)
			}
		}
	}
	visit(root)
	return missing
}
