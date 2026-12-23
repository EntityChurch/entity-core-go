package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// REV-OWN-RESOLUTION-WHICH-CONFIG (per-file Am. 14 §23.4, §23.5; arch -20-a
// A-20a-2): a peer's own configuration holds a per-type entry for p's type
// and per-path entries * and p, each naming a handler that resolves p's
// open conflict to a different entity. Its write on top of the derived
// version is the per-type handler's. Arm: the per-type handler returns none
// → the p entry's, not *'s (pattern_specificity). Arm: the frontier's two
// entities are of two types, each with a per-type entry → the entry for the
// type of the entity first in content order. Arm (§23.7): the per-type
// entry names a handler the peer does not serve → no write, p open, whether
// the p entry names a handler that resolves or a built-in that would decide
// (the wire arm's wc/* manual, wc/doc three-way). Driven through
// peerMergeEntries, the configuration a peer reads from its own store.
//
// Red under mut_ownpathfirst (path before type), mut_owntypestops (a type
// handler that returns none ends the cascade) and mut_ownunservednone (an
// unserved handler read as one that returns none: §23.7, G-20c-1 declined).
func TestPerFile_RevOwnResolutionWhichConfig(t *testing.T) {
	type arm struct {
		name     string
		types    [2]string                                                       // the types of a's and b's entities at p
		typeCfgs map[string]string                                               // per-type entries: type → handler
		results  map[string]string                                               // handler → the entity it resolves to ("": none; absent: not served)
		exact    string                                                          // the p entry's built-in ("": the handler h-p)
		writes   [2]map[string]any                                               // a's and b's data at p (nil: x 1 and x 2)
		want     func([2]string, func(string) hash.Hash, [2]hash.Hash) hash.Hash // zero: p stays open
	}
	arms := []arm{
		{
			name:     "type over path",
			types:    [2]string{"test/record", "test/record"},
			typeCfgs: map[string]string{"test/record": "h-type"},
			results:  map[string]string{"h-type": "by-type", "h-star": "by-star", "h-p": "by-p"},
			want:     func(_ [2]string, res func(string) hash.Hash, _ [2]hash.Hash) hash.Hash { return res("by-type") },
		},
		{
			name:     "a type handler that returns none: p over *",
			types:    [2]string{"test/record", "test/record"},
			typeCfgs: map[string]string{"test/record": "h-type"},
			results:  map[string]string{"h-type": "", "h-star": "by-star", "h-p": "by-p"},
			want:     func(_ [2]string, res func(string) hash.Hash, _ [2]hash.Hash) hash.Hash { return res("by-p") },
		},
		{
			name:     "two types: the type of the entity first in content order",
			types:    [2]string{"test/type-a", "test/type-b"},
			typeCfgs: map[string]string{"test/type-a": "h-a", "test/type-b": "h-b"},
			results:  map[string]string{"h-a": "by-a", "h-b": "by-b", "h-star": "by-star", "h-p": "by-p"},
			want: func(ts [2]string, res func(string) hash.Hash, ents [2]hash.Hash) hash.Hash {
				return res(map[string]string{"test/type-a": "by-a", "test/type-b": "by-b"}[ts[0]])
			},
		},
		{
			name:     "a type handler not served ends the cascade: p open, not p's handler",
			types:    [2]string{"test/record", "test/record"},
			typeCfgs: map[string]string{"test/record": "h-unserved"},
			results:  map[string]string{"h-star": "by-star", "h-p": "by-p"},
			want:     func([2]string, func(string) hash.Hash, [2]hash.Hash) hash.Hash { return hash.Hash{} },
		},
		{
			name:     "a type handler not served ends the cascade: p open, not p's three-way",
			types:    [2]string{"test/record", "test/record"},
			typeCfgs: map[string]string{"test/record": "h-unserved"},
			results:  map[string]string{"h-star": "by-star"},
			exact:    "three-way",
			writes:   [2]map[string]any{{"x": 1, "y": 0}, {"x": 0, "y": 1}},
			want:     func([2]string, func(string) hash.Hash, [2]hash.Hash) hash.Hash { return hash.Hash{} },
		},
	}
	for _, c := range arms {
		t.Run(c.name, func(t *testing.T) {
			r := newPfRig(t)
			put := func(typeName string, data map[string]any) hash.Hash {
				raw, err := ecf.Encode(data)
				if err != nil {
					t.Fatal(err)
				}
				e, err := entity.NewEntity(typeName, cbor.RawMessage(raw))
				if err != nil {
					t.Fatal(err)
				}
				h, err := r.cs.Put(e)
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			res := func(name string) hash.Hash { return put("test/resolved", map[string]any{"by": name}) }
			li := store.NewMemoryLocationIndex()
			cfg := func(path string, d types.RevisionMergeConfigData) {
				e, err := d.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				h, err := r.cs.Put(e)
				if err != nil {
					t.Fatal(err)
				}
				if err := li.Set(path, h); err != nil {
					t.Fatal(err)
				}
			}
			for tn, hp := range c.typeCfgs {
				cfg(mergeConfigTypeScope(tn), types.RevisionMergeConfigData{Pattern: "*", Strategy: "handler", Handler: hp})
			}
			cfg("system/revision/config/merge/path/star", types.RevisionMergeConfigData{Pattern: "*", Strategy: "handler", Handler: "h-star"})
			exact := types.RevisionMergeConfigData{Pattern: "p", Strategy: "handler", Handler: "h-p"}
			if c.exact != "" {
				exact = types.RevisionMergeConfigData{Pattern: "p", Strategy: c.exact}
			}
			cfg("system/revision/config/merge/path/exact", exact)
			hctx := &handler.HandlerContext{Store: r.cs, LocationIndex: li}
			own := pfOwnConfig{
				entries: func(p string, typeNames []string) []ownEntry { return peerMergeEntries(hctx, p, typeNames) },
				resolve: func(_, hp string, _, _, _ hash.Hash) (hash.Hash, ownAnswer) {
					name, served := c.results[hp]
					switch {
					case !served:
						return hash.Hash{}, ownEnds
					case name == "":
						return hash.Hash{}, ownNext
					}
					return res(name), ownDecides
				},
			}

			writes := c.writes
			if writes[0] == nil {
				writes = [2]map[string]any{{"x": 1}, {"x": 2}}
			}
			base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": put(c.types[0], map[string]any{"x": 0, "y": 0}), mergeRulePath: r.rule("manual", "")})
			ea, eb := put(c.types[0], writes[0]), put(c.types[1], writes[1])
			a := r.commit(base, map[string]hash.Hash{"p": ea})
			b := r.commit(base, map[string]hash.Hash{"p": eb})
			// The types in content order, as §5.1 step 1 reads them.
			ents, _ := newPfWalk(r.cs, nil).ownEntities("p", []hash.Hash{a, b})
			if len(ents) != 2 {
				t.Fatalf("rig: %d entities at p, want 2", len(ents))
			}
			ts := c.types
			if ents[0] == eb {
				ts = [2]string{c.types[1], c.types[0]}
			}
			v := r.goInOwn(a, b, own)
			want := c.want(ts, res, [2]hash.Hash{ents[0], ents[1]})
			if want.IsZero() {
				// §23.7: no write on top of the derived version, and p open
				// with the sync merge's record.
				if ve, _ := loadVersionFromStore(r.cs, v); !ve.Derived || r.record(v, "p") == nil {
					t.Fatalf("the peer's own configuration wrote p (derived %v, binds %s): a handler it does not serve ends the cascade, and p stays open (§23.7)", ve.Derived, r.at(v, "p"))
				}
				return
			}
			if ve, _ := loadVersionFromStore(r.cs, v); ve.Derived || r.record(v, "p") != nil {
				t.Fatalf("the peer's own configuration left p open (derived %v): want %s", ve.Derived, want)
			}
			if got := r.at(v, "p"); got != want {
				t.Fatalf("the peer's own write binds %s at p; want %s", got, want)
			}
		})
	}
}
