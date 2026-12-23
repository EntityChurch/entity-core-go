package validate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"go.entitychurch.org/entity-core-go/core/types"
)

// The spec's own type blocks — `name := { fields: { … } }` inside a fenced
// block — are the reference the type_system census measures against (arch
// -26-i R2: the spec's blocks are authoritative, not any implementation's
// descriptor). parseSpecTypeBlocks reads them; the parsed set is committed as
// spec_type_blocks.json and re-derived from the spec text by
// TestSpecTypeBlocksMatchTheSpec, which goes red the day the spec moves.

// specTypeBlock is one parsed block and where it was read.
type specTypeBlock struct {
	Def    types.TypeDefinition `json:"def"`
	Source string               `json:"source"`
}

// specBlockParse is the result over a set of documents: the blocks read,
// the names written twice with different bodies (a spec conflict, reported
// and never used as a reference), and the blocks in a notation this parser
// does not read (schema notation such as `optional: bool?`).
type specBlockParse struct {
	Blocks     map[string]specTypeBlock
	Conflicts  map[string][]string
	Unreadable map[string]string
	// Surface is what each document contributed, so a reader can see what
	// the block count covers (arch -27-a §3.5).
	Surface map[string]specDocSurface
	// Restated names a JSON-form registration that restates a `:=` block's
	// type with a different shape. The block is the reference (the core's own
	// notation); the registration is stale against it, and that is a spec
	// finding to route, never a reason to drop the block.
	Restated map[string]string
	// ExtensionsMissing names a specFieldExtensions entry whose line the
	// spec no longer carries: the reference would silently lose the field.
	ExtensionsMissing []string
}

// specDocSurface counts one document's fenced blocks by what they are.
type specDocSurface struct {
	TypeBlocks    int `json:"type_blocks"`   // `name := { fields | extends … }`
	Registrations int `json:"registrations"` // JSON-form `{"type": "system/type", "data": …}`
	Values        int `json:"values"`        // `name := { … }` with neither fields nor extends: a value, not a type
	Unreadable    int `json:"unreadable"`    // a block in a notation this parser does not read
}

// specFieldExtensions are fields an extension adds to a core type by a bare
// field line under its *Extends* heading, which no `:=` block carries
// (SPECIFICATION-FORMAT §8.4 permits the extension; the notation for it is
// arch's T-2). arch -27-a §3.1 row 5: union them into the core block. Each is
// read from the line itself, so the field follows the spec text.
var specFieldExtensions = []struct{ typ, field, doc string }{
	{"system/protocol/execute", "deliver_token", "EXTENSION-INBOX.md"}, // INBOX §2.3
	{"system/type/field-spec", "constraints", "EXTENSION-TYPE.md"},     // TYPE §3.3
}

// parseSpecTypeBlocks reads every `name := {` block and every JSON-form
// `system/type` registration inside a fenced code block of each document,
// keyed by document name. A `:=` block with neither `fields` nor `extends` is
// a value written in type notation (a manifest, a grant, a config entry), not
// a type, and is counted as one (arch -27-a §3.3).
func parseSpecTypeBlocks(docs map[string]string) specBlockParse {
	out := specBlockParse{Blocks: map[string]specTypeBlock{}, Conflicts: map[string][]string{},
		Unreadable: map[string]string{}, Surface: map[string]specDocSurface{}, Restated: map[string]string{}}
	conflictSrc := map[string]map[string]bool{}
	add := func(name string, def types.TypeDefinition, src string) {
		if prev, ok := out.Blocks[name]; ok {
			if !typeDefsEqual(prev.Def, def) {
				if conflictSrc[name] == nil {
					conflictSrc[name] = map[string]bool{}
				}
				conflictSrc[name][prev.Source] = true
				conflictSrc[name][src] = true
			}
			return
		}
		out.Blocks[name] = specTypeBlock{Def: def, Source: src}
	}
	type srcReg struct {
		typeRegistration
		doc string
	}
	var regs []srcReg
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, doc := range names {
		var surf specDocSurface
		for _, raw := range fencedBlocks(docs[doc]) {
			for _, b := range splitTypeBlocks(raw) {
				def, isType, err := parseTypeBlock(b.name, b.body)
				switch {
				case err != nil:
					out.Unreadable[b.name] = doc + ": " + err.Error()
					surf.Unreadable++
				case !isType:
					surf.Values++
				default:
					surf.TypeBlocks++
					add(b.name, def, doc)
				}
			}
			for _, reg := range typeRegistrations(raw) {
				if reg.err != nil {
					out.Unreadable[reg.name] = doc + ": a JSON-form registration: " + reg.err.Error()
					surf.Unreadable++
					continue
				}
				surf.Registrations++
				regs = append(regs, srcReg{reg, doc})
			}
		}
		if surf != (specDocSurface{}) {
			out.Surface[doc] = surf
		}
	}
	// A registration is the reference only where no `:=` block defines the
	// type; where one does, it is compared, flattened through extends.
	blockDefs := map[string]bool{}
	for n := range out.Blocks {
		blockDefs[n] = true
	}
	for n := range conflictSrc {
		blockDefs[n] = true
	}
	lookup := func(n string) (types.TypeDefinition, bool) {
		b, ok := out.Blocks[n]
		return b.Def, ok
	}
	for _, r := range regs {
		if !blockDefs[r.name] {
			add(r.name, r.def, r.doc)
		}
	}
	for _, r := range regs {
		if !blockDefs[r.name] {
			continue
		}
		if b, ok := out.Blocks[r.name]; ok && !typeDefsEqual(flattenDef(b.Def, lookup), flattenDef(r.def, lookup)) {
			out.Restated[r.name] = r.doc + " restates " + b.Source + "'s block with a different shape"
		}
	}
	for n := range out.Unreadable {
		if _, read := out.Blocks[n]; read {
			delete(out.Unreadable, n)
		}
	}
	for _, x := range specFieldExtensions {
		b, ok := out.Blocks[x.typ]
		fs, found := extensionFieldLine(docs[x.doc], x.field)
		if !ok || !found {
			out.ExtensionsMissing = append(out.ExtensionsMissing, x.typ+"."+x.field+" ("+x.doc+")")
			continue
		}
		if b.Def.Fields == nil {
			b.Def.Fields = map[string]types.FieldSpec{}
		}
		b.Def.Fields[x.field] = fs
		b.Source += " + " + x.doc + " (" + x.field + ")"
		out.Blocks[x.typ] = b
	}
	for n, srcs := range conflictSrc {
		for src := range srcs {
			out.Conflicts[n] = append(out.Conflicts[n], src)
		}
		sort.Strings(out.Conflicts[n])
		delete(out.Blocks, n)
	}
	return out
}

// extensionFieldLine finds `field: { … }` at the start of a line inside a
// fenced block of doc and reads it as a field-spec.
func extensionFieldLine(doc, field string) (types.FieldSpec, bool) {
	for _, raw := range fencedBlocks(doc) {
		for _, l := range strings.Split(stripComments(raw), "\n") {
			if !strings.HasPrefix(l, field+":") {
				continue
			}
			r := &sreader{s: strings.TrimSpace(l[len(field)+1:])}
			v, err := r.value()
			if err != nil {
				return types.FieldSpec{}, false
			}
			fs, err := fieldSpecOf(v)
			return fs, err == nil
		}
	}
	return types.FieldSpec{}, false
}

type typeRegistration struct {
	name string
	def  types.TypeDefinition
	err  error
}

// typeRegistrations reads each top-level `{` object (one opening its line,
// never a `:=` body) that is a `system/type` entity, the JSON form NATIVE §5,
// §10, Appendix B and EXTENSION-TYPE §8 write types in (arch -27-a §3.5).
func typeRegistrations(code string) []typeRegistration {
	code = stripComments(code)
	var out []typeRegistration
	for i := 0; i < len(code); {
		j := strings.IndexByte(code[i:], '{')
		if j < 0 {
			break
		}
		at := i + j
		ls := strings.LastIndex(code[:at], "\n") + 1
		end := matchBrace(code, at)
		if end < 0 {
			break
		}
		if strings.TrimSpace(code[ls:at]) != "" {
			i = at + 1
			continue
		}
		i = end + 1
		r := &sreader{s: code[at : end+1]}
		v, err := r.value()
		if err != nil || v.obj == nil {
			continue
		}
		if t := v.obj["type"].str; t == nil || *t != "system/type" {
			continue
		}
		data := v.obj["data"]
		if data.obj == nil || data.obj["name"].str == nil {
			continue
		}
		name := *data.obj["name"].str
		def, _, err := defOf(name, data)
		out = append(out, typeRegistration{name: name, def: def, err: err})
	}
	return out
}

func fencedBlocks(md string) []string {
	var out []string
	lines := strings.Split(md, "\n")
	in := false
	var cur []string
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			if in {
				out = append(out, strings.Join(cur, "\n"))
				cur = nil
			}
			in = !in
			continue
		}
		if in {
			cur = append(cur, l)
		}
	}
	return out
}

type rawBlock struct{ name, body string }

// splitTypeBlocks finds each `name := {` at the start of a line and takes the
// brace-balanced body after it.
func splitTypeBlocks(code string) []rawBlock {
	code = stripComments(code)
	var out []rawBlock
	for i := 0; i < len(code); {
		j := strings.Index(code[i:], ":= {")
		if j < 0 {
			break
		}
		at := i + j
		ls := strings.LastIndex(code[:at], "\n") + 1
		name := strings.TrimSpace(code[ls:at])
		open := at + len(":= ")
		end := matchBrace(code, open)
		if end < 0 || name == "" || strings.ContainsAny(name, " \t{}") {
			i = at + 4
			continue
		}
		out = append(out, rawBlock{name: name, body: code[open : end+1]})
		i = end + 1
	}
	return out
}

func stripComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		inStr := false
		for k, r := range l {
			if r == '"' {
				inStr = !inStr
			}
			if r == ';' && !inStr {
				lines[i] = l[:k]
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

func matchBrace(s string, open int) int {
	depth := 0
	inStr := false
	for k := open; k < len(s); k++ {
		switch c := s[k]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

// --- a small reader for the block notation: objects, arrays, strings, words.

type sval struct {
	obj  map[string]sval
	keys []string
	arr  []sval
	str  *string
	word string
}

type sreader struct {
	s string
	i int
}

func (r *sreader) ws() {
	for r.i < len(r.s) && (unicode.IsSpace(rune(r.s[r.i])) || r.s[r.i] == ',') {
		r.i++
	}
}

func (r *sreader) value() (sval, error) {
	r.ws()
	if r.i >= len(r.s) {
		return sval{}, fmt.Errorf("unexpected end")
	}
	switch c := r.s[r.i]; c {
	case '{':
		r.i++
		v := sval{obj: map[string]sval{}}
		for {
			r.ws()
			if r.i >= len(r.s) {
				return v, fmt.Errorf("unclosed object")
			}
			if r.s[r.i] == '}' {
				r.i++
				return v, nil
			}
			var k string
			if r.s[r.i] == '"' {
				ks, err := r.value()
				if err != nil {
					return v, err
				}
				k = *ks.str
			} else {
				k = r.word()
			}
			if k == "" {
				return v, fmt.Errorf("expected a key at %q", snippet(r.s, r.i))
			}
			r.ws()
			if r.i >= len(r.s) || r.s[r.i] != ':' {
				return v, fmt.Errorf("expected ':' after %q", k)
			}
			r.i++
			val, err := r.value()
			if err != nil {
				return v, err
			}
			v.obj[k] = val
			v.keys = append(v.keys, k)
		}
	case '[':
		r.i++
		v := sval{arr: []sval{}}
		for {
			r.ws()
			if r.i >= len(r.s) {
				return v, fmt.Errorf("unclosed array")
			}
			if r.s[r.i] == ']' {
				r.i++
				return v, nil
			}
			e, err := r.value()
			if err != nil {
				return v, err
			}
			v.arr = append(v.arr, e)
		}
	case '"':
		end := strings.IndexByte(r.s[r.i+1:], '"')
		if end < 0 {
			return sval{}, fmt.Errorf("unclosed string")
		}
		str := r.s[r.i+1 : r.i+1+end]
		r.i += end + 2
		return sval{str: &str}, nil
	default:
		w := r.word()
		if w == "" {
			return sval{}, fmt.Errorf("unexpected %q", snippet(r.s, r.i))
		}
		return sval{word: w}, nil
	}
}

func (r *sreader) word() string {
	st := r.i
	for r.i < len(r.s) {
		c := r.s[r.i]
		if unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || strings.IndexByte("_-/.?<>|*", c) >= 0 {
			r.i++
			continue
		}
		break
	}
	return r.s[st:r.i]
}

func snippet(s string, i int) string {
	e := i + 24
	if e > len(s) {
		e = len(s)
	}
	return s[i:e]
}

// parseTypeBlock reads one `:=` block into a TypeDefinition. A block whose
// field values are not field-spec objects (schema notation) is unreadable,
// never guessed. isType is false for a block with neither fields nor extends:
// a value written in type notation.
func parseTypeBlock(name, body string) (def types.TypeDefinition, isType bool, err error) {
	r := &sreader{s: body}
	v, err := r.value()
	if err != nil {
		return types.TypeDefinition{}, false, err
	}
	if v.obj == nil {
		return types.TypeDefinition{}, false, fmt.Errorf("not an object")
	}
	return defOf(name, v)
}

// defOf reads a type's body (the `:=` object, or a registration's data).
func defOf(name string, v sval) (types.TypeDefinition, bool, error) {
	def := types.TypeDefinition{Name: name}
	_, hasFields := v.obj["fields"]
	_, hasExtends := v.obj["extends"]
	for _, u := range []string{"oneof", "one_of", "union_of"} {
		if _, ok := v.obj[u]; ok {
			return def, true, fmt.Errorf("a union type (%s), which this parser does not read", u)
		}
	}
	if !hasFields && !hasExtends {
		return def, false, nil
	}
	for _, k := range v.keys {
		switch k {
		case "fields":
			f := v.obj[k]
			if f.obj == nil {
				return def, true, fmt.Errorf("fields is not an object")
			}
			def.Fields = map[string]types.FieldSpec{}
			for _, fk := range f.keys {
				fs, err := fieldSpecOf(f.obj[fk])
				if err != nil {
					return def, true, fmt.Errorf("field %s: %w", fk, err)
				}
				def.Fields[fk] = fs
			}
		case "extends":
			if s := v.obj[k].str; s != nil {
				def.Extends = *s
			} else {
				return def, true, fmt.Errorf("extends is not a string")
			}
		case "layout":
			for _, l := range v.obj[k].arr {
				if l.str == nil {
					return def, true, fmt.Errorf("layout holds a non-string")
				}
				def.Layout = append(def.Layout, *l.str)
			}
		default:
			// type_params and anything else: not compared here.
		}
	}
	return def, true, nil
}

func fieldSpecOf(v sval) (types.FieldSpec, error) {
	if v.obj == nil {
		return types.FieldSpec{}, fmt.Errorf("not a field-spec object (schema notation)")
	}
	var fs types.FieldSpec
	for _, k := range v.keys {
		e := v.obj[k]
		switch k {
		case "type_ref":
			if e.str == nil {
				return fs, fmt.Errorf("type_ref is not a string")
			}
			fs.TypeRef = *e.str
		case "optional":
			fs.Optional = e.word == "true"
		case "array_of":
			sub, err := fieldSpecOf(e)
			if err != nil {
				return fs, fmt.Errorf("array_of: %w", err)
			}
			fs.ArrayOf = &sub
		case "map_of":
			sub, err := fieldSpecOf(e)
			if err != nil {
				return fs, fmt.Errorf("map_of: %w", err)
			}
			fs.MapOf = &sub
		case "union_of":
			if e.arr == nil {
				return fs, fmt.Errorf("union_of is not an array")
			}
			for _, u := range e.arr {
				sub, err := fieldSpecOf(u)
				if err != nil {
					return fs, fmt.Errorf("union_of: %w", err)
				}
				fs.UnionOf = append(fs.UnionOf, sub)
			}
		case "fields":
			return fs, fmt.Errorf("an inline anonymous struct, which a field-spec cannot name")
		case "key_type":
			if e.str == nil {
				return fs, fmt.Errorf("key_type is not a string")
			}
			fs.KeyType = *e.str
		case "byte_size":
			n, err := strconv.ParseUint(e.word, 10, 64)
			if err != nil {
				return fs, fmt.Errorf("byte_size is not a uint: %q", e.word)
			}
			fs.ByteSize = &n
		default:
			// default, constraints: not read. No §9.5 floor block writes
			// either; the floor census (floorBlockDiff) fails a peer that
			// publishes one on a floor type.
		}
	}
	if fs.TypeRef == "" && fs.ArrayOf == nil && fs.MapOf == nil && fs.UnionOf == nil {
		return fs, fmt.Errorf("a field-spec with no type_ref, array_of, map_of or union_of")
	}
	return fs, nil
}

func typeDefsEqual(a, b types.TypeDefinition) bool {
	if a.Name != b.Name || a.Extends != b.Extends || len(a.Fields) != len(b.Fields) {
		return false
	}
	for k, fa := range a.Fields {
		fb, ok := b.Fields[k]
		if !ok || !fieldSpecsEqual(fa, fb) {
			return false
		}
	}
	return true
}
