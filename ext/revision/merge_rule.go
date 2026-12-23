package revision

import (
	"bytes"
	"encoding/hex"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// mergeRulePath is where a prefix binds its rule record: the trie-relative
// path `.merge-rule`, at the prefix's top level only (FOLLOWING R-4 §4.3
// item 1). A `.merge-rule` deeper in the prefix is an ordinary path.
const mergeRulePath = ".merge-rule"

// ruleEntry is one entry of a rule record that survived validation.
type ruleEntry struct {
	pattern            string
	strategy           mergeStrategy
	deletionResolution string // empty: the entry names none, §2.3's default
}

// ruleRecord is the merge base's rule record (FOLLOWING R-4, Am. 5 §15), as
// the merge reads it: every field validated at read, since the record
// arrives inside other peers' versions and no write-time check can be relied
// on. A field that does not validate is read as absent. A record whose
// `rules` is malformed is still a record: every path takes the default
// three-way (§11.2), never peer-local config.
type ruleRecord struct {
	entries             []ruleEntry
	keepBothFields      []string // nil: absent, every field
	keepBothOrder       string
	keepBothOrderBeside string
}

// readBaseRule reads the rule record the merge base binds at `.merge-rule`
// (§4.3 item 2, step 0). It answers:
//   - nil, false: no record — nothing bound there, a deletion marker there
//     (§13.1), or an entity of another type (§4.3 item 1);
//   - nil, true: a record bound there and not held (§11.2): the merge does
//     not skip it, since a rule that depended on what a peer happens to hold
//     would split the merge — the caller answers 409 shallow_history naming
//     the base;
//   - the record.
//
// A base trie node that does not resolve is an incomplete walk.
func readBaseRule(cs store.ContentStore, baseRoot hash.Hash) (*ruleRecord, bool, error) {
	h, found, err := tree.TrieGet(cs, baseRoot, mergeRulePath)
	if err != nil || !found || types.IsDeletionMarker(h) {
		return nil, false, err
	}
	ent, ok := cs.Get(h)
	if !ok {
		return nil, true, nil
	}
	if ent.Type != types.TypeRevisionMergeRule {
		return nil, false, nil
	}
	return parseRuleRecord(ent.Data), false, nil
}

// parseRuleRecord validates a rule record's data field by field.
func parseRuleRecord(data cbor.RawMessage) *ruleRecord {
	rec := &ruleRecord{}
	fields, ok := fieldMap(data)
	if !ok {
		return rec
	}
	if raw, ok := fields["rules"]; ok {
		var items []cbor.RawMessage
		if ecf.Decode(raw, &items) == nil {
			for _, item := range items {
				if e, ok := parseRuleEntry(item); ok {
					rec.entries = append(rec.entries, e)
				}
			}
		}
	}
	if raw, ok := fields["keep_both_fields"]; ok {
		rec.keepBothFields = keepBothFieldsOf(raw)
	}
	if raw, ok := fields["keep_both_order"]; ok {
		rec.keepBothOrder = textOf(raw)
	}
	if raw, ok := fields["keep_both_order_beside"]; ok {
		rec.keepBothOrderBeside = validBeside(textOf(raw))
	}
	return rec
}

// parseRuleEntry validates one entry (§4.3 items 1 and 5, §11.2). It is
// skipped when it is not a map; when its pattern or strategy is absent, not
// text, or outside §2.3's and §2.4's grammar; when it names a handler — the
// `handler` sentinel, or a `handler` member on any strategy (⛔ R-4 item 5: a
// record is data another party wrote into a shared history, and a handler
// path in it would be dispatched at the follower under the follower's
// authority); and when a `deletion_resolution` is present and not one of
// §2.3's four values. A skipped entry decides nothing.
func parseRuleEntry(raw cbor.RawMessage) (ruleEntry, bool) {
	m, ok := fieldMap(raw)
	if !ok {
		return ruleEntry{}, false
	}
	if _, named := m["handler"]; named {
		return ruleEntry{}, false
	}
	patRaw, ok := m["pattern"]
	if !ok {
		return ruleEntry{}, false
	}
	pattern, ok := textValue(patRaw)
	if !ok || !validExcludePattern(pattern) {
		return ruleEntry{}, false
	}
	stRaw, ok := m["strategy"]
	if !ok {
		return ruleEntry{}, false
	}
	strategy, ok := textValue(stRaw)
	if !ok || strategy == "" || mergeStrategy(strategy) == strategyHandler || ValidateMergeStrategy(strategy, "") != nil {
		return ruleEntry{}, false
	}
	e := ruleEntry{pattern: pattern, strategy: mergeStrategy(strategy)}
	if drRaw, present := m["deletion_resolution"]; present {
		dr, ok := textValue(drRaw)
		if !ok || dr == "" || ValidateDeletionResolution(dr) != nil {
			return ruleEntry{}, false
		}
		e.deletionResolution = dr
	}
	return e, true
}

// match is the first entry whose pattern matches relPath (first match wins,
// §4.3 item 1).
func (r *ruleRecord) match(relPath string) (ruleEntry, bool) {
	for _, e := range r.entries {
		if mergePatternMatch(e.pattern, relPath) {
			return e, true
		}
	}
	return ruleEntry{}, false
}

// strategyFor is step 0's strategy for relPath: the first matching entry's,
// else the default three-way — never §5.1's per-type or per-path config.
func (r *ruleRecord) strategyFor(relPath string) strategyChoice {
	if e, ok := r.match(relPath); ok {
		return strategyChoice{strategy: e.strategy}
	}
	return strategyChoice{strategy: strategyThreeWay}
}

// deletionFor is step 0's deletion resolution for relPath. An entry that
// matches and names none decides the path with §2.3's default; a later entry
// is never consulted for a missing field (§13.1).
func (r *ruleRecord) deletionFor(relPath string) deletionStrategy {
	if e, ok := r.match(relPath); ok && e.deletionResolution != "" {
		return deletionStrategy(e.deletionResolution)
	}
	return defaultDeletionStrategy
}

// textValue decodes raw as a CBOR text string.
func textValue(raw cbor.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0]>>5 != 3 {
		return "", false
	}
	var s string
	if ecf.Decode(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// textOf is textValue, absent ("") where raw is not text.
func textOf(raw cbor.RawMessage) string {
	s, _ := textValue(raw)
	return s
}

// keepBothFieldsOf reads keep_both_fields: a non-empty array of text. Empty,
// or holding anything else, is read as absent — every field (KEPT §3p.1).
func keepBothFieldsOf(raw cbor.RawMessage) []string {
	var items []cbor.RawMessage
	if ecf.Decode(raw, &items) != nil || len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := textValue(it)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// normalizeKeepBothFields applies the same reading to a per-call list.
func normalizeKeepBothFields(fields []string) []string {
	if len(fields) == 0 {
		return nil
	}
	return fields
}

// validBeside is keep_both_order_beside, or "" where it is not a clean
// relative path ending in `/` — no leading `/`, no empty, `.` or `..`
// segment — so the read never leaves the prefix (KEPT §3r.1 item 1).
func validBeside(s string) string {
	if s == "" || strings.HasPrefix(s, "/") || !strings.HasSuffix(s, "/") {
		return ""
	}
	for _, seg := range strings.Split(strings.TrimSuffix(s, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ""
		}
	}
	return s
}

// keepBothRule is what keep-both reads for one merge, each field resolved
// separately: the per-call value, else the merge base's rule record's (§4.3
// item 3's precedence, Am. 5).
type keepBothRule struct {
	fields []string // nil: every field
	order  string
	beside string
	// sides reads each side's head bindings for the beside read, once per
	// merge.
	sides *headBindings
}

// headBindings holds the bindings of the two ordered heads' tries, loaded on
// first use.
type headBindings struct {
	cs     store.ContentStore
	roots  map[hash.Hash]hash.Hash // version → trie root
	loaded map[hash.Hash][]bindingKV
}

type bindingKV struct {
	key   string
	value hash.Hash
}

func newHeadBindings(cs store.ContentStore, versions map[hash.Hash]hash.Hash) *headBindings {
	return &headBindings{cs: cs, roots: versions, loaded: map[hash.Hash][]bindingKV{}}
}

// smallestUnder is the value bound at the smallest key, as bytes, under
// prefix in version's trie.
func (hb *headBindings) smallestUnder(version hash.Hash, prefix string) (hash.Hash, bool) {
	if hb == nil {
		return hash.Hash{}, false
	}
	kvs, ok := hb.loaded[version]
	if !ok {
		root, known := hb.roots[version]
		if !known {
			return hash.Hash{}, false
		}
		b, err := tree.CollectAllBindings(hb.cs, root, "")
		if err != nil {
			return hash.Hash{}, false
		}
		for k, v := range b {
			kvs = append(kvs, bindingKV{k, v})
		}
		sort.Slice(kvs, func(i, j int) bool { return kvs[i].key < kvs[j].key })
		hb.loaded[version] = kvs
	}
	i := sort.Search(len(kvs), func(i int) bool { return kvs[i].key >= prefix })
	if i < len(kvs) && strings.HasPrefix(kvs[i].key, prefix) {
		return kvs[i].value, true
	}
	return hash.Hash{}, false
}

// floorHex is the colliding entity's hash in the floor format
// (ECFv1-SHA-256), as a path segment: its full bytes, format code included,
// recomputed over (type, data) where it is in another format (derive-to-meet,
// SPECIFICATION-FORMAT §8.4.6).
func floorHex(cs store.ContentStore, h hash.Hash) (string, bool) {
	if h.Algorithm == hash.AlgorithmSHA256 {
		return hex.EncodeToString(h.Bytes()), true
	}
	ent, ok := cs.Get(h)
	if !ok {
		return "", false
	}
	fh, err := hash.ComputeFormat(hash.AlgorithmSHA256, ent.Type, ent.Data)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(fh.Bytes()), true
}

// floorKey is h's key in §22.3's order at a path: the entity's content hash
// in the floor format, as unsigned bytes. A binding homed at another format
// is re-derived from its body; one whose body is not held keeps its own
// bytes (rust's `floor_order_key`, R-16f-1). Comparing a.Bytes() as homed
// ranked every SHA-384 side after every SHA-256 one by its algorithm code.
func floorKey(cs store.ContentStore, h hash.Hash) []byte {
	if h.Algorithm == hash.AlgorithmSHA256 || cs == nil {
		return h.Bytes()
	}
	ent, ok := cs.Get(h)
	if !ok {
		return h.Bytes()
	}
	fh, err := hash.ComputeFormat(hash.AlgorithmSHA256, ent.Type, ent.Data)
	if err != nil {
		return h.Bytes()
	}
	return fh.Bytes()
}

// contentLess orders two entities by §22.3: floor-format content hash as
// unsigned bytes. One entity homed at two formats has one floor key; its
// own bytes then break the tie, so the order stays total.
func contentLess(cs store.ContentStore, a, b hash.Hash) bool {
	if c := bytes.Compare(floorKey(cs, a), floorKey(cs, b)); c != 0 {
		return c < 0
	}
	return hashLess(a, b)
}

// uintField is `field` of the entity's data when it is a primitive/uint (a
// CBOR unsigned integer); ok is false otherwise.
func uintField(cs store.ContentStore, h hash.Hash, field string) (uint64, bool) {
	ent, ok := cs.Get(h)
	if !ok {
		return 0, false
	}
	m, ok := fieldMap(ent.Data)
	if !ok {
		return 0, false
	}
	raw, ok := m[field]
	if !ok || len(raw) == 0 || raw[0]>>5 != 0 {
		return 0, false
	}
	var v uint64
	if ecf.Decode(raw, &v) != nil {
		return 0, false
	}
	return v, true
}

// rank is one side's keep_both_order rank (KEPT H-8 item 3, §3r.1): the
// field of the colliding entity, or — with a beside path — of the entity
// that side's head binds at the smallest key under {beside}{entity_hex}/.
func (k keepBothRule) rank(cs store.ContentStore, ent, head hash.Hash) (uint64, bool) {
	if k.beside == "" {
		return uintField(cs, ent, k.order)
	}
	eh, ok := floorHex(cs, ent)
	if !ok {
		return 0, false
	}
	decl, ok := k.sides.smallestUnder(head, k.beside+eh+"/")
	if !ok {
		return 0, false
	}
	return uintField(cs, decl, k.order)
}

// ranked orders the two colliding entities: the side that keeps the path
// first. With an order, the greater unsigned rank; where either side lacks
// one, or they are equal, `low` — the smaller CONTENT hash, whatever this
// peer's merge_order says (KEPT §3p.1 row three, as FOLLOWING Am. 11 §22.3
// rules it). It was the smaller version hash, and a version hash is minted by
// merging: at three or more peers the side keeping the name flipped from
// merge to merge and the mesh never reached one root (G-15q-1).
func (k keepBothRule) ranked(cs store.ContentStore, l, r, lVer, rVer hash.Hash) (first, second hash.Hash) {
	first, second = l, r
	if mutVersionRank {
		if hashLess(rVer, lVer) {
			first, second = r, l
		}
	} else if contentLess(cs, r, l) {
		first, second = r, l
	}
	if k.order == "" {
		return first, second
	}
	lr, lok := k.rank(cs, l, lVer)
	rr, rok := k.rank(cs, r, rVer)
	switch {
	case lok && rok && lr > rr:
		return l, r
	case lok && rok && rr > lr:
		return r, l
	}
	return first, second
}

// keepBothName is the kept copy's name (KEPT H-8 item 4, §3q.1):
// {stem}.keep-both-{hex8}{ext}, where {ext} is the last segment's final
// `.`-suffix and {stem} the rest; a segment with no `.`, or whose only `.` is
// its first character, keeps {path}.keep-both-{hex8}. hex8 is the first eight
// hex characters of the digest of the entity that does not keep the path.
func keepBothName(path string, other hash.Hash) string {
	hex8 := hex.EncodeToString(other.Digest[:4])
	dir, seg := "", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		dir, seg = path[:i+1], path[i+1:]
	}
	if i := strings.LastIndex(seg, "."); i > 0 {
		return dir + seg[:i] + ".keep-both-" + hex8 + seg[i:]
	}
	return path + ".keep-both-" + hex8
}

// applyKeepBoth is H-8's keep-both (KEPT §3d.3, §3p.1): the two entities are
// merged field by field as three-way does, first; where that leaves a
// conflict on a field keep_both_fields names (absent: every field), or where
// no field merge applies (no base, a type change, data that is not a map),
// one side keeps the path and the other is kept beside it. Where the field
// merge leaves conflicts only on fields the list does not name, one entity
// is bound: each conflicting field from the side that would keep the path,
// every other field as the field merge decided.
func applyKeepBoth(cs store.ContentStore, k keepBothRule, path string, base, l, r, lVer, rVer hash.Hash) mergeStrategyResult {
	if l.IsZero() || r.IsZero() {
		return mergeStrategyResult{resolved: false}
	}
	first, second := k.ranked(cs, l, r, lVer, rVer)
	if plan, ok := planFields(cs, base, first, second); ok {
		named := func(key string) bool {
			if k.fields == nil {
				return true
			}
			for _, f := range k.fields {
				if f == key {
					return true
				}
			}
			return false
		}
		keep := false
		for key := range plan.conflicts {
			if named(key) {
				keep = true
				break
			}
		}
		if !keep {
			if h, ok := plan.author(cs, true); ok {
				return mergeStrategyResult{resolved: true, hash: h}
			}
		}
	}
	return mergeStrategyResult{
		resolved:           true,
		hash:               first,
		additionalBindings: []additionalBinding{{Path: keepBothName(path, second), Hash: second}},
	}
}

// fieldPlan is §5.2's field merge of (local, remote) against base, as a plan:
// each key the rule decides, and each key both sides changed two ways with
// local's (present, value).
type fieldPlan struct {
	typeName  string
	decided   map[string]cbor.RawMessage // a key the chosen side omits is absent
	conflicts map[string]fieldState
}

type fieldState struct {
	present bool
	value   cbor.RawMessage
}

// planFields is the field merge's plan; ok is false where it does not apply
// (§11.1): no base, any body not held, the three types not equal, or data
// that is not a map on any of the three.
func planFields(cs store.ContentStore, base, local, remote hash.Hash) (fieldPlan, bool) {
	if base.IsZero() || local.IsZero() || remote.IsZero() || types.IsDeletionMarker(base) {
		return fieldPlan{}, false
	}
	baseEnt, ok1 := cs.Get(base)
	localEnt, ok2 := cs.Get(local)
	remoteEnt, ok3 := cs.Get(remote)
	if !ok1 || !ok2 || !ok3 {
		return fieldPlan{}, false
	}
	if baseEnt.Type != localEnt.Type || baseEnt.Type != remoteEnt.Type {
		return fieldPlan{}, false
	}
	baseMap, ok1 := fieldMap(baseEnt.Data)
	localMap, ok2 := fieldMap(localEnt.Data)
	remoteMap, ok3 := fieldMap(remoteEnt.Data)
	if !ok1 || !ok2 || !ok3 {
		return fieldPlan{}, false
	}
	plan := fieldPlan{typeName: baseEnt.Type, decided: map[string]cbor.RawMessage{}, conflicts: map[string]fieldState{}}
	allKeys := map[string]bool{}
	for _, m := range []map[string]cbor.RawMessage{baseMap, localMap, remoteMap} {
		for k := range m {
			allKeys[k] = true
		}
	}
	for key := range allKeys {
		baseVal, inBase := baseMap[key]
		localVal, inLocal := localMap[key]
		remoteVal, inRemote := remoteMap[key]
		localChanged := !sameField(inLocal, localVal, inBase, baseVal)
		remoteChanged := !sameField(inRemote, remoteVal, inBase, baseVal)
		var take cbor.RawMessage
		var present bool
		switch {
		case !localChanged && !remoteChanged:
			take, present = baseVal, inBase
		case localChanged && !remoteChanged:
			take, present = localVal, inLocal
		case !localChanged && remoteChanged:
			take, present = remoteVal, inRemote
		case sameField(inLocal, localVal, inRemote, remoteVal):
			take, present = localVal, inLocal
		default:
			plan.conflicts[key] = fieldState{present: inLocal, value: localVal}
			continue
		}
		if present {
			plan.decided[key] = take
		}
	}
	return plan, true
}

// author builds and stores the merged entity: every decided key, plus — with
// withConflicts — each conflicting key as local has it. It stores into cs,
// which is a scratch store on a merge that will not apply.
func (p fieldPlan) author(cs store.ContentStore, withConflicts bool) (hash.Hash, bool) {
	merged := make(map[string]cbor.RawMessage, len(p.decided)+len(p.conflicts))
	for k, v := range p.decided {
		merged[k] = v
	}
	if withConflicts {
		for k, st := range p.conflicts {
			if st.present {
				merged[k] = st.value
			}
		}
	}
	raw, err := ecf.Encode(merged)
	if err != nil {
		return hash.Hash{}, false
	}
	ent, err := entity.NewEntity(p.typeName, cbor.RawMessage(raw))
	if err != nil {
		return hash.Hash{}, false
	}
	h, err := cs.Put(ent)
	if err != nil {
		return hash.Hash{}, false
	}
	return h, true
}

// overrideFor is a merge's whole rule (FOLLOWING §4.3 item 3): the call's
// per-call fields, the merge base's rule record where the base binds one
// (base zero: independent histories, no record, §4.3 item 4), and the two
// heads' tries for a beside read. A record bound at the base and not held is
// errRuleNotHeld: the caller answers 409 shallow_history naming the base.
func overrideFor(cs store.ContentStore, params types.RevisionMergeParamsData, base, baseRoot hash.Hash, heads map[hash.Hash]hash.Hash) (mergeOverride, error) {
	o := mergeOverride{
		strategy:            params.Strategy,
		deletionResolution:  params.DeletionResolution,
		keepBothFields:      params.KeepBothFields,
		keepBothOrder:       params.KeepBothOrder,
		keepBothOrderBeside: params.KeepBothOrderBeside,
		sides:               newHeadBindings(cs, heads),
	}
	if base.IsZero() {
		return o, nil
	}
	rec, notHeld, err := readBaseRule(cs, baseRoot)
	if err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			return o, iw.WithDeclarer(baseRoot, base)
		}
		return o, err
	}
	if notHeld {
		return o, &shallowHistoryError{version: base}
	}
	o.record = rec
	return o, nil
}
