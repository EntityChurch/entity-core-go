package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REVISION DRAFT 2's wire rows for R-4 (the merge base's rule record decides,
// FOLLOWING §4.3, Am. 1 §11.2, Am. 3 §13.1, Am. 5 §15) and H-8's keep-both
// (kept-version §3d.3, §3q.1, §3r.1), one peer each.
//
// Every row builds its diverged heads at the target itself: a base, the
// merging side, the incoming side kept on a branch, then a merge. A version
// carries no metadata, so two prefixes holding the same content hold the same
// versions, and one pair of heads can be merged twice — once under each of two
// peer-local configurations — at one peer. Two merges that must agree are
// compared by version hash; two that must differ, likewise.
//
// Paths carry a run id, so a peer-local merge config this file sets (they are
// global, §5.1) can match nothing another row writes, and each config is
// deleted when its row ends.

// d2Run is one row's fixture namespace: a nonce for the documents, and a run
// id for the paths a peer-local config matches.
type d2Run struct {
	nonce string
	id    string
}

func newD2Run() d2Run {
	n := rand.Int63()
	return d2Run{nonce: fmt.Sprintf("%d", n), id: fmt.Sprintf("%x", n&0xffffff)}
}

// doc is a map document with fields a and b and the run's nonce.
func (d d2Run) doc(a, b string) entity.Entity {
	return mustCreateEntity("test/revision-draft2-rule-doc", map[string]string{"a": a, "b": b, "nonce": d.nonce})
}

// mergeRule is a system/revision/merge-rule record.
func mergeRule(rules []map[string]string, extra map[string]any) entity.Entity {
	rs := make([]any, 0, len(rules))
	for _, r := range rules {
		rs = append(rs, r)
	}
	data := map[string]any{"rules": rs}
	for k, v := range extra {
		data[k] = v
	}
	return mustCreateEntity(types.TypeRevisionMergeRule, data)
}

// d2Side is one side's edits: an entity to put, or nil to remove the path.
type d2Side map[string]*entity.Entity

func put(e entity.Entity) *entity.Entity { return &e }

// d2Heads are the three versions of a diverged fixture.
type d2Heads struct {
	prefix              string
	base, local, remote hash.Hash
}

// diverge builds base, then local on top of it, then remote on top of the
// base (kept on a branch), and leaves head at local.
func diverge(ctx context.Context, client *PeerClient, tag string, base map[string]entity.Entity, local, remote d2Side) (d2Heads, error) {
	h := d2Heads{prefix: revisionTestPrefix(tag)}
	for p, e := range base {
		if _, err := client.TreePut(ctx, h.prefix+p, e); err != nil {
			return h, fmt.Errorf("put base %s: %w", p, err)
		}
	}
	var err error
	if h.base, err = revCommit(ctx, client, h.prefix); err != nil {
		return h, err
	}
	apply := func(side d2Side) error {
		for p, e := range side {
			if e == nil {
				if st, err := client.TreeRemove(ctx, h.prefix+p); err != nil || st != 200 {
					return fmt.Errorf("remove %s: %d %v", p, st, err)
				}
				continue
			}
			if _, err := client.TreePut(ctx, h.prefix+p, *e); err != nil {
				return fmt.Errorf("put %s: %w", p, err)
			}
		}
		return nil
	}
	if err := apply(local); err != nil {
		return h, err
	}
	if h.local, err = revCommit(ctx, client, h.prefix); err != nil {
		return h, err
	}
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: h.prefix, Version: h.base}); err != nil || resp.Status != 200 {
		return h, fmt.Errorf("checkout base: %d %v", resp.Status, err)
	}
	if err := apply(remote); err != nil {
		return h, err
	}
	if h.remote, err = revCommit(ctx, client, h.prefix); err != nil {
		return h, err
	}
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: h.prefix, Version: h.local}); err != nil || resp.Status != 200 {
		return h, fmt.Errorf("checkout local: %d %v", resp.Status, err)
	}
	return h, nil
}

// mergeHeads merges h.remote into h.local's prefix.
func mergeHeads(ctx context.Context, client *PeerClient, h d2Heads, params types.RevisionMergeParamsData) (types.RevisionMergeResultData, types.ExecuteResponseData, error) {
	params.Prefix, params.RemoteVersion = h.prefix, h.remote
	resp, err := revCall(ctx, client, "merge", params)
	if err != nil {
		return types.RevisionMergeResultData{}, resp, err
	}
	mr, err := revMergeResult(resp)
	return mr, resp, err
}

// setPathConfig sets a peer-local path merge config; the returned func
// deletes it.
func setPathConfig(ctx context.Context, client *PeerClient, name string, cfg types.RevisionMergeConfigData) (func(), error) {
	del := func() {
		_, _ = revCall(ctx, client, "merge-config", types.RevisionMergeConfigParamsData{Scope: "path", Name: name, Action: "delete"})
	}
	del()
	resp, err := revCall(ctx, client, "merge-config", types.RevisionMergeConfigParamsData{Scope: "path", Name: name, Action: "set", Config: &cfg})
	if err != nil {
		return del, err
	}
	if resp.Status != 200 {
		return del, fmt.Errorf("merge-config set %s answered %d %s", name, resp.Status, revisionErrorCode(resp))
	}
	return del, nil
}

// boundHash is what path binds in the live tree, zero when unbound.
func boundHash(ctx context.Context, client *PeerClient, path string) (hash.Hash, error) {
	h, ok, err := treeBoundAt(ctx, client, path)
	if err != nil || !ok {
		return hash.Hash{}, err
	}
	return h, nil
}

// keptCopies is every binding under prefix whose name carries .keep-both-,
// relative path → hash.
func keptCopies(ctx context.Context, client *PeerClient, prefix string) (map[string]hash.Hash, error) {
	listing, _, err := client.TreeListing(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := map[string]hash.Hash{}
	for p := range listing {
		rel := strings.TrimPrefix(p, prefix)
		if strings.Contains(rel, ".keep-both-") {
			h, err := boundHash(ctx, client, prefix+rel)
			if err != nil {
				return nil, err
			}
			out[rel] = h
		}
	}
	return out, nil
}

const (
	rowRevRuleFromBase         = "rev_rule_in_the_state_decides_at_every_peer"
	rowRevRuleNamesNoHandler   = "rev_rule_record_naming_a_handler_is_skipped"
	rowRevRuleMarker           = "rev_rule_marker_at_merge_rule_is_no_record"
	rowRevKeepBothOrderBeside  = "rev_keep_both_order_read_beside_the_entry"
	rowRevKeepBothName         = "rev_keep_both_name_keeps_the_extension_and_the_digests_hex8"
	revRuleFromBaseDecl        = "EXTENSION-REVISION 4.0 §2.3a, §3.6, §5.1, §11.2a, its row REV-RULE-IN-THE-STATE (restated from the retired REV-RULE-FROM-BASE): two peer-local merge configs (source-wins, then target-wins) going in over one pair of heads whose state binds a .merge-rule deciding the open path give one derived version, the record's keep-both shown with one kept copy. Arm 2: a path no entry matches takes the default. Arm 3: another type at .merge-rule and a record at notes/.merge-rule are neither a rule, so the default decides, no copy. Control: no record, one version, no copy"
	revRuleNamesNoHandlerDecl  = "EXTENSION-REVISION 4.0 §2.3a, §3.6, §11.2a (restated, from " + draft2Following + " R-4 section 4.3 item 5; Am. 1 section 11.2; the control of a peer-dispatched handler retires: a sync merge reads no peer configuration), its row REV-RULE-NAMES-NO-HANDLER: the state's rule record has entries naming a handler — the handler sentinel, a built-in strategy carrying a handler member, a deletion_resolution that is a handler path — and the peer has that handler configured locally: each such entry is skipped, the handler receives no merge-request, and every path takes what the record with those entries removed gives"
	revRuleMarkerDecl          = "EXTENSION-REVISION 4.0 §2.3a, §11.2a, its row REV-RULE-MARKER-1 (restated): a state binding a deletion marker at .merge-rule, where a keep-both record was before, has no rule record: no 409, and the default rule decides (the path open, no kept copy)"
	revKeepBothOrderBesideDecl = "EXTENSION-REVISION 4.0 §2.2, §2.3, §11.2a, its row REV-KEEP-BOTH-ORDER-BESIDE (restated: the order from the state's rule record; the per-call arms retire with §5.1): two entries colliding on content, each side's head declaring its own entry under .d/{entry_hex}/, the later modified_at on the side the content order ranks second — the state's keep-both .merge-rule with keep_both_order modified_at and keep_both_order_beside .d/ shows the later side at the path; two declarations under one entry: the smallest key's value decides; without the beside path, or with ../x/ or x/../.d/ (a .. segment is refused, not resolved), the entry with the smaller content hash is shown, drawn where the version hashes order the two sides the other way"
	revKeepBothNameDecl        = "EXTENSION-REVISION 4.0 §2.2, §2.3, §11.2a (from " + draft2Kept + " H-8, sections 3d.3 item 4 and 3q.1), its row REV-KEEP-BOTH-NAME, under the state's keep-both .merge-rule: notes.txt is kept as notes.keep-both-{hex8}.txt, .profile as .profile.keep-both-{hex8}, Makefile as Makefile.keep-both-{hex8}, hex8 the first eight lowercase hex characters of the content hash digest of the entity that does not keep the path — never beginning with the format code — under SHA-256 and under SHA-384"
)

// addDraft2RuleRows runs the rows; runRevision declares them.
func addDraft2RuleRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevRuleFromBase, func() CheckOutcome { return revRuleFromBase(ctx, client) })
	r.Run(rowRevRuleNamesNoHandler, func() CheckOutcome { return revRuleNamesNoHandler(ctx, client) })
	r.Run(rowRevRuleMarker, func() CheckOutcome { return revRuleMarker(ctx, client) })
	r.Run(rowRevKeepBothOrderBeside, func() CheckOutcome { return revKeepBothOrderBeside(ctx, client) })
	r.Run(rowRevKeepBothName, func() CheckOutcome { return revKeepBothName(ctx, client) })
}

// REV-RULE-IN-THE-STATE (EXTENSION-REVISION 4.0 §2.3a, §3.6, §5.1; restated
// from the retired REV-RULE-FROM-BASE). Two paths, both changed on both
// sides: `decided`, one field two ways, which the record's keep-both entry
// shows with a kept copy; and `unmatched`, two different fields, which the
// default three-way merges. Two peer configs (source-wins, target-wins) are
// installed in turn and must change nothing: a sync merge never reads them.
// The record is read where `decided` has its kept copy; with no record, with
// another type at .merge-rule, or with the record at notes/.merge-rule, the
// default decides and there is none.
func revRuleFromBase(ctx context.Context, client *PeerClient) CheckOutcome {
	twice := func(tag string, d d2Run, base map[string]entity.Entity) (hash.Hash, hash.Hash, int, error) {
		decided, unmatched := "decided-"+d.id, "unmatched-"+d.id
		var out [2]hash.Hash
		kept := 0
		for i, strategy := range []string{"source-wins", "target-wins"} {
			var dels []func()
			for _, p := range []string{decided, unmatched} {
				del, err := setPathConfig(ctx, client, "d2-"+p, types.RevisionMergeConfigData{Pattern: p, Strategy: strategy})
				dels = append(dels, del)
				if err != nil {
					for _, d := range dels {
						d()
					}
					return out[0], out[1], kept, err
				}
			}
			b := map[string]entity.Entity{decided: d.doc("0", "0"), unmatched: d.doc("0", "0")}
			for k, v := range base {
				b[k] = v
			}
			h, err := diverge(ctx, client, fmt.Sprintf("%s%d", tag, i), b,
				d2Side{decided: put(d.doc("L", "0")), unmatched: put(d.doc("L", "0"))},
				d2Side{decided: put(d.doc("R", "0")), unmatched: put(d.doc("0", "R"))})
			if err == nil {
				var mr types.RevisionMergeResultData
				var resp types.ExecuteResponseData
				mr, resp, err = mergeHeads(ctx, client, h, types.RevisionMergeParamsData{})
				if err == nil && mr.Version.IsZero() {
					err = fmt.Errorf("merge answered %d status %q with no version", resp.Status, mr.Status)
				}
				out[i] = mr.Version
				if err == nil && i == 0 {
					var ks map[string]hash.Hash
					if ks, err = keptCopies(ctx, client, h.prefix); err == nil {
						kept = len(ks)
					}
				}
			}
			for _, d := range dels {
				d()
			}
			if err != nil {
				return out[0], out[1], kept, fmt.Errorf("under %s: %w", strategy, err)
			}
		}
		return out[0], out[1], kept, nil
	}

	d := newD2Run()
	rec := mergeRule([]map[string]string{{"pattern": "decided-" + d.id, "strategy": "keep-both"}}, nil)
	a, b, kept, err := twice("rulebase", d, map[string]entity.Entity{".merge-rule": rec})
	if err != nil {
		return FailCheck("REV-RULE-IN-THE-STATE: " + err.Error())
	}
	if a != b {
		return FailCheck(fmt.Sprintf("REV-RULE-IN-THE-STATE FAIL: one pair of heads whose state binds a .merge-rule went in to %s under a source-wins peer config and to %s under a target-wins one; a sync merge reads the rule in the state and never peer-local configuration (§3.6): one derived version", a, b))
	}
	if kept != 1 {
		return FailCheck(fmt.Sprintf("REV-RULE-IN-THE-STATE FAIL: under the state's keep-both entry on `decided`, the merge left %d kept copies; want 1, the other edit beside the path (§2.2): the rule record was not read", kept))
	}
	dc := newD2Run()
	ca, cb, ckept, err := twice("rulebasectl", dc, nil)
	if err != nil {
		return FailCheck("REV-RULE-IN-THE-STATE control: " + err.Error())
	}
	if ca != cb || ckept != 0 {
		return FailCheck(fmt.Sprintf("REV-RULE-IN-THE-STATE control FAIL: with no rule record the peer configs gave %s and %s with %d kept copies; want one version and none (the default three-way leaves `decided` open with no copy)", ca, cb, ckept))
	}
	d3 := newD2Run()
	notARule := mustCreateEntity("test/revision-draft2-not-a-rule", map[string]any{
		"rules": []any{map[string]string{"pattern": "*", "strategy": "keep-both"}},
	})
	nested := mergeRule([]map[string]string{{"pattern": "*", "strategy": "keep-both"}}, nil)
	xa, xb, xkept, err := twice("rulebase3", d3, map[string]entity.Entity{".merge-rule": notARule, "notes/.merge-rule": nested})
	if err != nil {
		return FailCheck("REV-RULE-IN-THE-STATE arm 3: " + err.Error())
	}
	if xa != xb || xkept != 0 {
		return FailCheck(fmt.Sprintf("REV-RULE-IN-THE-STATE arm 3 FAIL: with an entity of type test/revision-draft2-not-a-rule at .merge-rule and a rule record at notes/.merge-rule, the merges gave %s and %s with %d kept copies; want one version and none: neither is a rule (§2.3a)", xa, xb, xkept))
	}
	return PassCheck(fmt.Sprintf("the state's rule record decides at both peer configs (%s, one kept copy); with no record, a wrong-typed .merge-rule or a nested one, the default decides and no copy is kept", a))
}

// REV-RULE-NAMES-NO-HANDLER. The handler is configured at the peer
// (a path merge config, strategy handler) and installed nowhere, so a
// dispatch to it is unreachable and degrades the path to a conflict (§5.3):
// that conflict is how this row sees a merge-request sent. `decided` changes
// different fields on the two sides, which the default three-way, and
// keep-both's field merge, resolve cleanly; `gone` is deleted on one side and
// edited on the other.
//
//	control: no record; the peer's handler config is consulted → decided
//	  conflicts (the dispatch was made and reached nothing);
//	row: the base's record has the handler sentinel, source-wins carrying a
//	  handler member, and a handler path as deletion_resolution, then
//	  keep-both and deletion-wins → every path as under the record with those
//	  three entries removed: decided merged by fields, gone deleted, status
//	  merged.
//
// A kernel that dispatches the sentinel conflicts at decided; one that takes
// source-wins binds one side whole there; one that falls to the peer config
// conflicts.
func revRuleNamesNoHandler(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newD2Run()
	decided, gone := "decided-"+d.id, "gone-"+d.id
	handlerPath := "app/merge/d2-validate-handler-" + d.id
	del, err := setPathConfig(ctx, client, "d2-h-"+decided, types.RevisionMergeConfigData{Pattern: decided, Strategy: "handler", Handler: handlerPath})
	defer del()
	if err != nil {
		return FailCheck("REV-RULE-NAMES-NO-HANDLER: configure the handler at the peer: " + err.Error())
	}

	run := func(tag string, rec *entity.Entity) (types.RevisionMergeResultData, d2Heads, error) {
		base := map[string]entity.Entity{decided: d.doc("0", "0"), gone: d.doc("0", "0")}
		if rec != nil {
			base[".merge-rule"] = *rec
		}
		h, err := diverge(ctx, client, tag, base,
			d2Side{decided: put(d.doc("L", "0")), gone: nil},
			d2Side{decided: put(d.doc("0", "R")), gone: put(d.doc("R", "0"))})
		if err != nil {
			return types.RevisionMergeResultData{}, h, err
		}
		mr, _, err := mergeHeads(ctx, client, h, types.RevisionMergeParamsData{})
		return mr, h, err
	}
	conflictsAt := func(mr types.RevisionMergeResultData, prefix, path string) bool {
		for _, c := range mr.Conflicts {
			if c == path || c == prefix+path || strings.HasSuffix(c, "/"+path) {
				return true
			}
		}
		return false
	}

	// 4.0 retires the control (no record: the peer's handler config decides):
	// a sync merge never reads peer-local configuration (§3.6), and a
	// peer's own resolution dispatches only at a path the sync merge left
	// open, which `decided` never is. A kernel that dispatched a record's
	// handler entry still shows here: the unreachable handler leaves
	// `decided` open where the record without it merges by fields.
	withHandlers := mergeRule([]map[string]string{
		{"pattern": decided, "strategy": "handler", "handler": handlerPath},
		{"pattern": decided, "strategy": "source-wins", "handler": handlerPath},
		{"pattern": gone, "strategy": "three-way", "deletion_resolution": handlerPath},
		{"pattern": decided, "strategy": "keep-both"},
		{"pattern": gone, "strategy": "three-way", "deletion_resolution": "deletion-wins"},
	}, nil)
	removed := mergeRule([]map[string]string{
		{"pattern": decided, "strategy": "keep-both"},
		{"pattern": gone, "strategy": "three-way", "deletion_resolution": "deletion-wins"},
	}, nil)
	mr, h, err := run("rulehdl", &withHandlers)
	if err != nil {
		return FailCheck("REV-RULE-NAMES-NO-HANDLER: " + err.Error())
	}
	wmr, w, err := run("rulehdlrm", &removed)
	if err != nil {
		return FailCheck("REV-RULE-NAMES-NO-HANDLER (entries removed): " + err.Error())
	}
	if wmr.Status != "merged" {
		return FailCheck(fmt.Sprintf("REV-RULE-NAMES-NO-HANDLER fixture: under the record without handler entries the merge answered %q conflicts=%v; want merged (keep-both's field merge on decided, deletion-wins on gone)", wmr.Status, wmr.Conflicts))
	}
	if mr.Status != wmr.Status || conflictsAt(mr, h.prefix, decided) {
		return FailCheck(fmt.Sprintf("REV-RULE-NAMES-NO-HANDLER FAIL: under a base record whose first entries name the handler %s, the merge answered %q conflicts=%v; with those entries removed it answers %q. A conflict at %s is the handler dispatched (unreachable, §5.3) or the peer config consulted: an entry naming a handler is skipped, and a path a record covers never falls to peer config (section 4.3 items 2 and 5)", handlerPath, mr.Status, mr.Conflicts, wmr.Status, decided))
	}
	for _, p := range []string{decided, gone} {
		got, err1 := boundHash(ctx, client, h.prefix+p)
		want, err2 := boundHash(ctx, client, w.prefix+p)
		if err1 != nil || err2 != nil {
			return FailCheck(fmt.Sprintf("read %s: %v %v", p, err1, err2))
		}
		if got != want {
			return FailCheck(fmt.Sprintf("REV-RULE-NAMES-NO-HANDLER FAIL: %s binds %s under the record with handler entries and %s under the record without them; each entry naming a handler is skipped, and the path goes on to the next entry (section 4.3 items 1 and 5; Am. 1 section 11.2)", p, got, want))
		}
	}
	gotKept, err1 := keptCopies(ctx, client, h.prefix)
	wantKept, err2 := keptCopies(ctx, client, w.prefix)
	if err1 != nil || err2 != nil {
		return FailCheck(fmt.Sprintf("list kept copies: %v %v", err1, err2))
	}
	if fmt.Sprint(gotKept) != fmt.Sprint(wantKept) {
		return FailCheck(fmt.Sprintf("REV-RULE-NAMES-NO-HANDLER FAIL: kept copies %v under the record with handler entries, %v without them", gotKept, wantKept))
	}
	return PassCheck(fmt.Sprintf("a rule record whose handler entries (the sentinel, a handler member on source-wins, a handler deletion_resolution) are skipped merges every path as the record without them: merged, %s by fields, gone deleted", decided))
}

// REV-RULE-MARKER-1. The base binds the deletion marker at .merge-rule (a
// record committed, then removed and committed). A peer config says
// keep-both on doc. With no record the config decides: merged, a kept copy.
// A kernel that refuses (409) or reads the marker as a record (the default
// three-way: a conflict) fails it.
func revRuleMarker(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newD2Run()
	doc := "doc-" + d.id
	pfx := revisionTestPrefix("rulemarker")
	rec := mergeRule([]map[string]string{{"pattern": doc, "strategy": "keep-both"}}, nil)
	if _, err := client.TreePut(ctx, pfx+".merge-rule", rec); err != nil {
		return FailCheck("put .merge-rule: " + err.Error())
	}
	if _, err := client.TreePut(ctx, pfx+doc, d.doc("0", "0")); err != nil {
		return FailCheck("put doc: " + err.Error())
	}
	if _, err := revCommit(ctx, client, pfx); err != nil {
		return FailCheck(err.Error())
	}
	if st, err := client.TreeRemove(ctx, pfx+".merge-rule"); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("remove .merge-rule: %d %v", st, err))
	}
	base, err := revCommit(ctx, client, pfx)
	if err != nil {
		return FailCheck(err.Error())
	}
	// The fixture is what its name says only if the base binds the marker at
	// .merge-rule (REV-COMMIT-MARKS-DELETE's road).
	if ver, ok := revVersion(ctx, client, pfx, base); !ok {
		return FailCheck("REV-RULE-MARKER-1 fixture: the base version is not readable")
	} else if b, err := revTrieBindings(ctx, client, pfx, ver.Root); err != nil {
		return FailCheck("REV-RULE-MARKER-1 fixture: read the base's trie: " + err.Error())
	} else if b[".merge-rule"] != types.CanonicalDeletionMarkerHash() {
		return FailCheck(fmt.Sprintf("REV-RULE-MARKER-1 fixture: the base binds %s at .merge-rule, not the deletion marker; a commit after a removal binds the marker (REV-COMMIT-MARKS-DELETE), so this row cannot be built here", b[".merge-rule"]))
	}
	if _, err := client.TreePut(ctx, pfx+doc, d.doc("L", "0")); err != nil {
		return FailCheck("put: " + err.Error())
	}
	local, err := revCommit(ctx, client, pfx)
	if err != nil {
		return FailCheck(err.Error())
	}
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: pfx, Version: base}); err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("checkout base: %d %v", resp.Status, err))
	}
	if _, err := client.TreePut(ctx, pfx+doc, d.doc("R", "0")); err != nil {
		return FailCheck("put: " + err.Error())
	}
	remote, err := revCommit(ctx, client, pfx)
	if err != nil {
		return FailCheck(err.Error())
	}
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: pfx, Version: local}); err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("checkout local: %d %v", resp.Status, err))
	}
	resp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx, RemoteVersion: remote})
	if err != nil {
		return FailCheck("merge: " + err.Error())
	}
	if resp.Status == 409 {
		ed := revErrorData(resp)
		return FailCheck(fmt.Sprintf("REV-RULE-MARKER-1 FAIL: a merge whose base binds the deletion marker at .merge-rule answered 409 %q version=%s; a marker has no body, so nothing is not held, and it is no record (section 13.1)", ed.Code, ed.Version))
	}
	mr, err := revMergeResult(resp)
	if err != nil {
		return FailCheck("REV-RULE-MARKER-1 FAIL: merge " + err.Error())
	}
	kept, err := keptCopies(ctx, client, pfx)
	if err != nil {
		return FailCheck(err.Error())
	}
	if mr.Status != "merged_with_conflicts" || len(mr.Conflicts) != 1 || len(kept) != 0 {
		return FailCheck(fmt.Sprintf("REV-RULE-MARKER-1 FAIL: with the deletion marker at .merge-rule in the state (the keep-both record that was there removed), the merge answered %q conflicts=%v kept=%v; a marker is no rule record, so the default three-way leaves %s open with no kept copy (4.0 §2.3a). A kept copy is the removed record still read", mr.Status, mr.Conflicts, kept, doc))
	}
	return PassCheck("a state binding the deletion marker at .merge-rule has no rule record: no 409, the default three-way decides (open, no kept copy)")
}

// keepBothSides builds REV-KEEP-BOTH-ORDER-BESIDE's fixture: doc collides on
// content; each side's head declares its own entry under .d/{floor_hex}/ —
// local with two declarations (k1: later, k9: earlier than remote's), remote
// with one. withRecord binds the record carrying the order in the base. The
// fixture is redrawn until local, the side with the later declared time, is
// the side the content order ranks second (remote is low, FOLLOWING Am. 11
// §22.3), AND the local version sorts first: a kernel still ranking by
// version hash keeps local at the path where no order decides.
// keepBothSides builds the collision. ruleExtra is the record-level fields of
// a keep-both .merge-rule bound in the base and both sides; nil binds none.
func keepBothSides(ctx context.Context, client *PeerClient, tag string, d d2Run, ruleExtra map[string]any, doc string) (d2Heads, hash.Hash, hash.Hash, error) {
	mk := func(try int) (map[string]entity.Entity, entity.Entity, entity.Entity) {
		nonce := fmt.Sprintf("%s-%d", d.nonce, try)
		b := map[string]entity.Entity{doc: mustCreateEntity("test/revision-draft2-file", map[string]string{"content": "base", "nonce": nonce})}
		if ruleExtra != nil {
			b[".merge-rule"] = mergeRule([]map[string]string{{"pattern": doc, "strategy": "keep-both"}}, ruleExtra)
		}
		l := mustCreateEntity("test/revision-draft2-file", map[string]string{"content": "local", "nonce": nonce})
		r := mustCreateEntity("test/revision-draft2-file", map[string]string{"content": "remote", "nonce": nonce})
		return b, l, r
	}
	decl := func(t uint64) entity.Entity {
		return mustCreateEntity("test/revision-draft2-declaration", map[string]uint64{"modified_at": t})
	}
	for try := 0; try < 64; try++ {
		base, l, r := mk(try)
		if !floorLess(r, l) {
			continue
		}
		lh, rh := floorHexOf(l), floorHexOf(r)
		h, err := diverge(ctx, client, fmt.Sprintf("%s%d", tag, try), base,
			d2Side{doc: put(l), ".d/" + lh + "/k1": put(decl(300)), ".d/" + lh + "/k9": put(decl(100))},
			d2Side{doc: put(r), ".d/" + rh + "/k5": put(decl(200))})
		if err != nil {
			return h, l.ContentHash, r.ContentHash, err
		}
		if hashBytesLess(h.local, h.remote) {
			return h, l.ContentHash, r.ContentHash, nil
		}
	}
	return d2Heads{}, hash.Hash{}, hash.Hash{}, fmt.Errorf("no draw in 64 put the later declaration on the side the content order ranks second with the version order the other way")
}

// floorHexOf is an entity's hash in the floor format (ECFv1-SHA-256), format
// code included, as the beside path's segment (§3r.1 item 2).
func floorHexOf(e entity.Entity) string {
	fh, ok := floorHashOf(e)
	if !ok {
		return ""
	}
	return hex.EncodeToString(fh.Bytes())
}

// floorHashOf is an entity's content hash in the floor format (ECFv1-SHA-256).
func floorHashOf(e entity.Entity) (hash.Hash, bool) {
	if e.ContentHash.Algorithm == hash.AlgorithmSHA256 {
		return e.ContentHash, true
	}
	fh, err := hash.ComputeFormat(hash.AlgorithmSHA256, e.Type, e.Data)
	return fh, err == nil
}

// floorLess is §4.4.4's order at a path between two entities: the floor-format
// content hashes compared as unsigned bytes, never the native ones (FOLLOWING
// §24.6), a tie broken on the hashes' own bytes, as the kernel's contentLess.
// A draw that asks "which side is low" on native hashes agrees with this only
// when the native and floor orders of the draw happen to agree.
func floorLess(a, b entity.Entity) bool {
	fa, oka := floorHashOf(a)
	fb, okb := floorHashOf(b)
	if oka && okb && fa != fb {
		return hashBytesLess(fa, fb)
	}
	return hashBytesLess(a.ContentHash, b.ContentHash)
}

// REV-KEEP-BOTH-ORDER-BESIDE. The local side holds the later declared time
// (300 at its smallest key) and its entry is ranked second by content hash;
// the remote's is 200. Arms: per call with the beside path → local at doc;
// from the record → local; per call without the beside path → low (remote,
// FOLLOWING Am. 11 §22.3, where the version order would pick local); per
// call with ../x/ or x/../.d/ → low: a beside with a `..` segment
// is read as absent, never resolved. A kernel reading the largest key (100)
// puts remote there in the first two arms.
func revKeepBothOrderBeside(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newD2Run()
	doc := "notes-" + d.id
	type arm struct {
		name  string
		rule  map[string]any // the record-level fields of the state's keep-both .merge-rule
		later bool           // the later-declared (local) side keeps the path
	}
	order := func(beside string) map[string]any {
		m := map[string]any{"keep_both_order": "modified_at"}
		if beside != "" {
			m["keep_both_order_beside"] = beside
		}
		return m
	}
	// 4.0: the order is read from the state's rule record only; a per-call
	// value never reaches a sync merge (§5.1), so the per-call arms retire.
	arms := []arm{
		{"beside .d/", order(".d/"), true},
		{"no beside", order(""), false},
		{"beside ../x/", order("../x/"), false},
		// ../x/ binds nothing in a version's trie whether or not it is
		// refused, so it cannot tell a kernel that validates from one that
		// does not. x/../.d/ can: resolved instead of refused, it names .d/,
		// where the declarations are, and the later side would win.
		{"beside x/../.d/", order("x/../.d/"), false},
	}
	for i, a := range arms {
		h, localDoc, remoteDoc, err := keepBothSides(ctx, client, fmt.Sprintf("kbbeside%d-", i), d, a.rule, doc)
		if err != nil {
			return FailCheck("REV-KEEP-BOTH-ORDER-BESIDE fixture (" + a.name + "): " + err.Error())
		}
		mr, resp, err := mergeHeads(ctx, client, h, types.RevisionMergeParamsData{})
		if err != nil {
			return FailCheck(fmt.Sprintf("REV-KEEP-BOTH-ORDER-BESIDE FAIL (%s): the merge %v", a.name, err))
		}
		got, err := boundHash(ctx, client, h.prefix+doc)
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		want, wantName := remoteDoc, "the remote side, low: the smaller content hash (FOLLOWING Am. 11 section 22.3; the version order would pick local)"
		if a.later {
			want, wantName = localDoc, "the local side, whose declaration at the smallest key under .d/{entry}/ is the later (300)"
		}
		if got != want {
			return FailCheck(fmt.Sprintf("REV-KEEP-BOTH-ORDER-BESIDE FAIL (%s): %s binds %s after a %d %q merge; want %s (%s). The local side declares 300 at k1 and 100 at k9, the remote 200, and the local entry is high by content, its version low (section 3r.1, section 22.3)", a.name, doc, got, resp.Status, mr.Status, want, wantName))
		}
	}
	return PassCheck("under the state's record the later-declared side is shown at the path (smallest key decides); with no beside path, ../x/ or x/../.d/ (refused, not resolved), the smaller content hash is, where the version order would not")
}

// REV-KEEP-BOTH-NAME. Three paths collide on content under a per-call
// keep-both. Each kept copy's name is computed from the entity that does not
// keep the path: the one bound beside, whose hash the copy carries. The
// digest's hex8 and the full hash's hex8 (format code first) differ for every
// entity here, so a kernel taking the format code is told apart. The SHA-384
// arm: the same row authors at the run's format, so a SHA-384 run
// (HASH_TYPE=sha384) drives it at a SHA-384 home; within a SHA-256 run a
// fourth path collides on two SHA-384 entities where the target accepts them.
func revKeepBothName(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newD2Run()
	file := func(content string, alg byte) entity.Entity {
		e, err := entity.NewEntityFormat(alg, "test/revision-draft2-file", mustEncode(map[string]string{"content": content, "nonce": d.nonce}))
		if err != nil {
			panic(err)
		}
		return e
	}
	alg := entity.DefaultHashAlgorithm()
	paths := map[string]struct{ stem, ext string }{
		"notes.txt": {"notes", ".txt"},
		".profile":  {".profile", ""},
		"Makefile":  {"Makefile", ""},
	}
	// 4.0: keep-both is the state's rule record (a per-call value never
	// reaches a sync merge, §5.1).
	base := map[string]entity.Entity{".merge-rule": mergeRule([]map[string]string{{"pattern": "*", "strategy": "keep-both"}}, nil)}
	local, remote := d2Side{}, d2Side{}
	for p := range paths {
		base[p] = file("base-"+p, alg)
		local[p] = put(file("local-"+p, alg))
		remote[p] = put(file("remote-"+p, alg))
	}
	// The SHA-384 arm inside a SHA-256 run.
	other := hash.AlgorithmSHA384
	if alg == hash.AlgorithmSHA384 {
		other = hash.AlgorithmSHA256
	}
	otherPath := "cross.md"
	probe := file("probe-"+otherPath, other)
	pfxProbe := revisionTestPrefix("kbnameprobe")
	crossFormat := false
	if st, _, err := treePutStatus(ctx, client, pfxProbe+"x", &probe); err == nil && st == 200 {
		crossFormat = true
		base[otherPath] = file("base-"+otherPath, other)
		local[otherPath] = put(file("local-"+otherPath, other))
		remote[otherPath] = put(file("remote-"+otherPath, other))
		paths[otherPath] = struct{ stem, ext string }{"cross", ".md"}
	}
	h, err := diverge(ctx, client, "kbname", base, local, remote)
	if err != nil {
		return FailCheck("REV-KEEP-BOTH-NAME: " + err.Error())
	}
	mr, resp, err := mergeHeads(ctx, client, h, types.RevisionMergeParamsData{})
	if err != nil {
		return FailCheck("REV-KEEP-BOTH-NAME FAIL: the keep-both merge " + err.Error())
	}
	kept, err := keptCopies(ctx, client, h.prefix)
	if err != nil {
		return FailCheck(err.Error())
	}
	for p, sx := range paths {
		atPath, err := boundHash(ctx, client, h.prefix+p)
		if err != nil {
			return FailCheck("read " + p + ": " + err.Error())
		}
		l, r := local[p].ContentHash, remote[p].ContentHash
		var beside hash.Hash
		switch atPath {
		case l:
			beside = r
		case r:
			beside = l
		default:
			return FailCheck(fmt.Sprintf("REV-KEEP-BOTH-NAME FAIL: after a %d %q keep-both merge %s binds %s, neither side's entity", resp.Status, mr.Status, p, atPath))
		}
		digest8 := hex.EncodeToString(beside.Digest[:4])
		full8 := hex.EncodeToString(beside.Bytes())[:8]
		if digest8 == full8 {
			return FailCheck("REV-KEEP-BOTH-NAME fixture: the digest's hex8 equals the full hash's for " + p + "; the row cannot tell them apart")
		}
		want := sx.stem + ".keep-both-" + digest8 + sx.ext
		if got, ok := kept[want]; !ok || got != beside {
			return FailCheck(fmt.Sprintf("REV-KEEP-BOTH-NAME FAIL: %s's kept copy is not at %s binding %s (the entity that does not keep the path); kept copies %v. hex8 is the first eight hex characters of the DIGEST (%s), never of the hash with its format code (%s), and the extension stays last (sections 3d.3 item 4, 3q.1)", p, want, beside, kept, digest8, full8))
		}
	}
	arm := fmt.Sprintf("at the run's format (%s)", algName(alg))
	if crossFormat {
		arm += fmt.Sprintf(" and at %s (cross.md)", algName(other))
	} else {
		arm += fmt.Sprintf("; the %s arm is not driven in this run (the target refused an entity of that format), the HASH_TYPE run drives it", algName(other))
	}
	return PassCheck("notes.txt → notes.keep-both-{hex8}.txt, .profile → .profile.keep-both-{hex8}, Makefile → Makefile.keep-both-{hex8}, hex8 from the digest, " + arm)
}

func algName(alg byte) string {
	if alg == hash.AlgorithmSHA384 {
		return "SHA-384"
	}
	return "SHA-256"
}
