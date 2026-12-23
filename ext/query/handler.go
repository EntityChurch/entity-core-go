package query

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// queryConstraints holds the resolved constraints for a query request.
type queryConstraints struct {
	Scope      string                 // "tree" (default) or "content_store"
	MaxResults int                    // 0 = use default
	TypeScope  *types.CapabilityScope // nil = no type restriction (tree scope only)
	// ContentStoreTypes is the authorizing entry's
	// allowances.content_store_types: the types a content-store result
	// with no path may have (companion DRAFT 3 §1.3 step 6a).
	ContentStoreTypes *types.CapabilityScope
}

const handlerPattern = "system/query"

// Default limits per EXTENSION-QUERY §8.
const (
	DefaultQueryLimit = 100
	MaxQueryLimit     = 10000
	MaxFieldFilters   = 16
	MaxInValues       = 100
)

// Handler implements the system/query handler per EXTENSION-QUERY.md v1.0.
type Handler struct {
	typeIdx    store.TypeIndex
	reverseIdx store.ReverseHashIndex
	pathIdx    store.PathLinkIndex
	cs         store.ContentStore
}

// NewHandler creates a query handler backed by the given indexes.
func NewHandler(typeIdx store.TypeIndex, reverseIdx store.ReverseHashIndex, pathIdx store.PathLinkIndex, cs store.ContentStore) *Handler {
	return &Handler{
		typeIdx:    typeIdx,
		reverseIdx: reverseIdx,
		pathIdx:    pathIdx,
		cs:         cs,
	}
}

func (h *Handler) Name() string { return "query" }

// ConstraintKeys declares the grant `constraints` keys query enforces (core
// rev 3 S-13): types.QueryConstraintsData's fields.
func (h *Handler) ConstraintKeys() []string { return []string{"max_results", "type_scope"} }

// ConstraintValueUnderstood is core rev 6 S-13 for query's two keys:
// max_results is an unsigned integer, and type_scope is an id-scope whose
// every field query understands — include and exclude, each a list of
// strings. An unknown field inside type_scope was dropped by the decoder and
// enforced as if absent, a widening; so the entry is unreadable here.
func (h *Handler) ConstraintValueUnderstood(key string, value cbor.RawMessage) bool {
	switch key {
	case "max_results":
		var n uint64
		return cbor.Unmarshal(value, &n) == nil
	case "type_scope":
		return idScopeUnderstood(value)
	}
	return false
}

// idScopeUnderstood: an id-scope whose every field query understands,
// include and exclude, each a list of strings.
func idScopeUnderstood(value cbor.RawMessage) bool {
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(value, &m); err != nil {
		return false
	}
	for field, raw := range m {
		if field != "include" && field != "exclude" {
			return false
		}
		var list []string
		if err := cbor.Unmarshal(raw, &list); err != nil {
			return false
		}
	}
	return true
}

// Manifest returns the handler's self-description.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "query",
		Operations: map[string]types.HandlerOperationSpec{
			"find":  {InputType: types.TypeQueryExpression, OutputType: types.TypeQueryResult},
			"count": {InputType: types.TypeQueryExpression, OutputType: "primitive/uint"},
		},
		// Core post-0.8.3.25 rev 14 §5: the serve bound. find/count read each
		// matched path for the caller, checked as tree:get (checkReadAccess).
		// A bound confers nothing; the own grant is empty. Until rev 14 the
		// /*/* default self-grant doubled as this bound.
		MaxScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
}

// RegisterTypes is a no-op — query types are registered in RegisterCoreTypes.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "find":
		return h.handleFind(ctx, req)
	case "count":
		return h.handleCount(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"query handler does not support operation: "+req.Operation)
	}
}

// resolveConstraints decodes query constraints and allowances from the matching
// grant entry. Constraints narrow (max_results, type_scope). Allowances expand
// (scope). Returns safe defaults if fields are absent.
//
// A PRESENT but unreadable constraints/allowances is a fail-closed verdict, not
// a silent skip. Both fields are raw CBOR in the signed grant (GrantEntry), so an
// ill-typed one (a non-map, a wrong-typed member) survives the receive boundary
// that the typed scope dimensions do not — and the earlier `err == nil` skip
// turned an unreadable NARROWING field into no narrowing at all: a grant whose
// author wrote `type_scope: {app/user}` but whose constraints bytes are a non-map
// leaked every type (confirmed: a non-map constraints returned app/order under a
// user-only grant). That is the P-1 class ("an unreadable scope satisfies nothing
// in every dimension") reached through constraints rather than include/exclude,
// and the same "a received capability is signed and is not repaired" rule applies:
// a verifier that cannot read the narrowing must not grant what it cannot see.
// (Allowances expand, so a dropped allowance already failed closed; it is made an
// error here too, uniformly — an unreadable field on a signed grant is a denial,
// and no well-formed grant ever produces one.) Found while probing
// PROPOSAL-POST-0.8.3.23 P-1 at go.
func resolveConstraints(req *handler.Request, expr *types.QueryExpressionData, countAsked bool) (queryConstraints, *handler.Response) {
	scope := expr.Scope
	if scope == "" {
		scope = "tree"
	}
	if scope != "tree" && scope != "content_store" {
		resp, _ := handler.NewErrorResponse(400, "invalid_scope", "scope is \"tree\" or \"content_store\" (QUERY 1.13 §5.4)")
		return queryConstraints{}, resp
	}
	asked := queryAsk{scope: scope, typeFilter: expr.TypeFilter}
	if countAsked {
		asked.count = DefaultQueryLimit
		if expr.Limit != nil && *expr.Limit > 0 {
			asked.count = int(*expr.Limit)
		}
		// Read at most at MAX_QUERY_LIMIT, as admitsCount reads every
		// entry's max_results (companion Am. 2, Q-P-11): a count above it is admitted by
		// no entry, and order would pick the one that applies.
		asked.count = min(asked.count, MaxQueryLimit)
	}

	var passing []types.GrantEntry
	if req.Context != nil {
		passing = req.Context.Passing()
	}
	if len(passing) == 0 {
		// No entry: the peer's own act, or a context no dispatcher built. It
		// holds no allowance, so it asks the tree and nothing narrows it.
		if scope != "tree" {
			resp, _ := handler.NewErrorResponse(403, "scope_not_authorized", "a content_store query needs an entry carrying allowances.scope \"content_store\" (QUERY 1.13 §5.4)")
			return queryConstraints{}, resp
		}
		return queryConstraints{Scope: "tree"}, nil
	}

	// Step 1 (QUERY 1.13 §5.2; core §5.2 as -P DRAFT 4 amends it): the
	// authorizing entry is the first passing entry that admits the scope,
	// the types and the count asked; when none does, the first that admits
	// the scope and, if a type_filter is named, the types (types narrow only
	// when none is named, count always narrows). Its terms apply whole.
	e, ok := capability.AuthorizingEntry(passing,
		func(g types.GrantEntry) bool {
			q, err := readQueryEntry(g)
			return err == nil && q.admitsScope(asked.scope) && q.admitsTypes(asked.scope, asked.typeFilter) && q.admitsCount(asked.count)
		},
		func(g types.GrantEntry) bool {
			q, err := readQueryEntry(g)
			return err == nil && q.admitsScope(asked.scope) && (asked.typeFilter == "" || q.admitsTypes(asked.scope, asked.typeFilter))
		})
	if !ok {
		return queryConstraints{}, refusalOf(passing[0], asked)
	}
	q, _ := readQueryEntry(e)
	c := queryConstraints{Scope: scope, MaxResults: q.maxResults, TypeScope: q.typeScope}
	if scope == "content_store" {
		c.ContentStoreTypes = q.contentStoreTypes
	}
	return c, nil
}

// queryAsk is what a query asks of an entry (QUERY 1.13 §5.5's table): its
// scope, its types ("" = every type) and its count (0 = count names none).
type queryAsk struct {
	scope      string
	typeFilter string
	count      int
}

// queryEntry is one grant entry's query terms.
type queryEntry struct {
	contentStore      bool
	contentStoreTypes *types.CapabilityScope
	maxResults        int
	typeScope         *types.CapabilityScope
}

// readQueryEntry reads one entry's terms. Present-but-unreadable is an
// error: that entry admits nothing (a verifier that cannot read a narrowing
// must not grant what it cannot see), and the next may.
func readQueryEntry(g types.GrantEntry) (queryEntry, error) {
	var q queryEntry
	if len(g.Constraints) > 0 {
		var qc types.QueryConstraintsData
		if err := ecf.Decode(g.Constraints, &qc); err != nil {
			return queryEntry{}, fmt.Errorf("unreadable grant constraints: %w", err)
		}
		if qc.MaxResults != nil {
			q.maxResults = int(*qc.MaxResults)
		}
		q.typeScope = qc.TypeScope
	}
	q.contentStore, q.contentStoreTypes = readQueryAllowances(g.Allowances)
	return q, nil
}

// readQueryAllowances reads an entry's allowances key by key. A value it
// cannot read is absent for that key, and the entry's other terms stand
// (core -P DRAFT 4 Am. 1, §1a's last sentence; row P-11): an absent
// allowance is the narrowest reading, so it never admits more than the
// granter wrote. Allowances that are not a map are absent in every key.
// The mirror is readQueryEntry's constraints, where unreadable is the
// whole entry, because an absent constraint is the widest reading.
func readQueryAllowances(raw cbor.RawMessage) (contentStore bool, contentStoreTypes *types.CapabilityScope) {
	if len(raw) == 0 {
		return false, nil
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return false, nil
	}
	var scope string
	if err := cbor.Unmarshal(m["scope"], &scope); err == nil {
		contentStore = scope == "content_store"
	}
	// An id-scope field this handler does not know may narrow the
	// allowance; dropped by a decoder, it would read wider than written.
	if v, ok := m["content_store_types"]; ok && idScopeUnderstood(v) {
		var s types.CapabilityScope
		if err := cbor.Unmarshal(v, &s); err == nil {
			contentStoreTypes = &s
		}
	}
	return contentStore, contentStoreTypes
}

// admitsScope: "tree" is admitted by every passing entry; "content_store"
// only by one carrying both allowances, scope and content_store_types
// (companion DRAFT 3 §1.2). Refuses. Until DRAFT 3 the second condition was
// a type_scope's presence: a constraint, which core §5.6 lets a delegate
// add, so a holder refused the content store could delegate itself into it
// (B-566, core -P DRAFT 4 §1a).
func (q queryEntry) admitsScope(scope string) bool {
	return scope == "tree" || (q.contentStore && q.contentStoreTypes != nil)
}

// admitsTypes: the entry's type_scope covers every type the filter matches
// ("" = every type); absent admits every type. For a content-store query,
// content_store_types must cover them too: it decides which of those types
// come back without a path, and if it only filtered, a query that named its
// types would be answered by whichever entry came first. Companion DRAFT 3
// Am. 1 (Q-P-10), ruled as go built it: Q-P-9's rule for a partly covered
// glob type_filter, applied to the allowance.
func (q queryEntry) admitsTypes(scope, filter string) bool {
	if q.typeScope != nil && !coversFilter(filter, *q.typeScope) {
		return false
	}
	if scope == "content_store" && (q.contentStoreTypes == nil || !coversFilter(filter, *q.contentStoreTypes)) {
		return false
	}
	return true
}

// admitsCount: max_results, read as MAX_QUERY_LIMIT when absent or larger
// (core -P DRAFT 4 §1a: a constraint never admits more than its absence),
// is at least the count asked. Narrows.
func (q queryEntry) admitsCount(n int) bool {
	return n <= effectiveMaxResults(q.maxResults)
}

// effectiveMaxResults is an entry's max_results as step 8 reads it.
func effectiveMaxResults(maxResults int) int {
	if maxResults <= 0 || maxResults > MaxQueryLimit {
		return MaxQueryLimit
	}
	return maxResults
}

// refusalOf is the answer the first passing entry gives a query no entry
// admits, in §5.5's order.
func refusalOf(first types.GrantEntry, asked queryAsk) *handler.Response {
	q, err := readQueryEntry(first)
	var resp *handler.Response
	switch {
	case err != nil:
		resp, _ = handler.NewErrorResponse(403, "capability_denied", "grant constraints are unreadable and authorize nothing")
	case !q.admitsScope(asked.scope) && !q.contentStore:
		resp, _ = handler.NewErrorResponse(403, "scope_not_authorized", "content_store scope needs allowances.scope \"content_store\" on the grant entry")
	case !q.admitsScope(asked.scope):
		resp, _ = handler.NewErrorResponse(403, "content_store_requires_types", "content_store scope requires allowances.content_store_types on the grant entry")
	default:
		resp, _ = handler.NewErrorResponse(403, "type_not_authorized", "type_filter does not match type_scope on grant constraints")
	}
	return resp
}

func (h *Handler) handleFind(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	expr, err := h.parseExpression(req)
	if err != nil {
		return err.(*errorResp).response()
	}

	constraints, refused := resolveConstraints(req, expr, true)
	if refused != nil {
		return refused, nil
	}

	candidates := h.executeIndexLookups(expr, req.Context.LocalPeerID)
	filtered := h.filterByConstraints(candidates, req, constraints)

	// Sort.
	sortMatches(filtered, expr.OrderBy, expr.Descending != nil && *expr.Descending)

	// Effective limit — grant constraint caps the query limit.
	limit := DefaultQueryLimit
	if expr.Limit != nil && *expr.Limit > 0 {
		limit = int(*expr.Limit)
	}
	if max := effectiveMaxResults(constraints.MaxResults); limit > max {
		limit = max
	}

	// Pagination.
	total := uint64(len(filtered))
	start := 0
	if expr.Cursor != "" {
		start, err = decodeCursor(expr.Cursor)
		if err != nil {
			return handler.NewErrorResponse(400, "invalid_cursor", "invalid or expired cursor")
		}
		if start > len(filtered) {
			start = len(filtered)
		}
	}

	end := start + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[start:end]
	hasMore := end < len(filtered)

	// Build result.
	result := types.QueryResultData{
		Matches: make([]types.QueryMatchData, len(page)),
		Total:   total,
		HasMore: hasMore,
	}
	for i, m := range page {
		result.Matches[i] = m
	}
	if hasMore {
		result.Cursor = encodeCursor(end)
	}

	resultEntity, respErr := result.ToEntity()
	if respErr != nil {
		return nil, respErr
	}

	// Collect domain entities if requested.
	var included map[hash.Hash]entity.Entity
	if expr.IncludeEntities != nil && *expr.IncludeEntities {
		included = make(map[hash.Hash]entity.Entity)
		for _, m := range page {
			if ent, ok := h.cs.Get(m.Hash); ok {
				included[m.Hash] = ent
			}
		}
	}

	// Wrap in system/envelope: domain entities in inner envelope, protocol envelope stays clean.
	env := entity.Envelope{Root: resultEntity, Included: included}
	envEntity, err := env.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

func (h *Handler) handleCount(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	expr, err := h.parseExpression(req)
	if err != nil {
		return err.(*errorResp).response()
	}

	// count returns a number, not results: it asks no count of an entry.
	constraints, refused := resolveConstraints(req, expr, false)
	if refused != nil {
		return refused, nil
	}

	candidates := h.executeIndexLookups(expr, req.Context.LocalPeerID)
	filtered := h.filterByConstraints(candidates, req, constraints)

	count := uint64(len(filtered))
	raw, encErr := ecf.Encode(count)
	if encErr != nil {
		return nil, encErr
	}
	ent, entErr := entity.NewEntity("primitive/uint", cbor.RawMessage(raw))
	if entErr != nil {
		return nil, entErr
	}
	return &handler.Response{Status: 200, Result: ent}, nil
}

// parseExpression decodes and validates the query expression from request params.
func (h *Handler) parseExpression(req *handler.Request) (*types.QueryExpressionData, error) {
	if len(req.Params.Data) == 0 {
		return nil, &errorResp{400, "empty_query", "no query expression provided"}
	}

	var expr types.QueryExpressionData
	if err := ecf.Decode(req.Params.Data, &expr); err != nil {
		return nil, &errorResp{400, "invalid_params", "could not decode query expression"}
	}

	// Validate: at least one filter must be present.
	if expr.TypeFilter == "" && expr.RefFilter == nil && expr.PathFilter == "" && expr.PathPrefix == "" {
		if len(expr.FieldFilters) == 0 {
			return nil, &errorResp{400, "empty_query", "at least one filter must be specified"}
		}
	}

	// Validate: field_filters requires type_filter.
	if len(expr.FieldFilters) > 0 && expr.TypeFilter == "" {
		return nil, &errorResp{400, "type_filter_required",
			"type_filter is required when field_filters is present"}
	}

	// Validate: field_filters count.
	if len(expr.FieldFilters) > MaxFieldFilters {
		return nil, &errorResp{400, "invalid_params",
			fmt.Sprintf("too many field_filters: %d (max %d)", len(expr.FieldFilters), MaxFieldFilters)}
	}

	return &expr, nil
}

// executeIndexLookups resolves the query against indexes, returning candidate matches.
func (h *Handler) executeIndexLookups(expr *types.QueryExpressionData, localPeerID crypto.PeerID) []types.QueryMatchData {
	var candidates []types.QueryMatchData

	// Strategy: start with the most selective index, then filter.
	switch {
	case expr.RefFilter != nil:
		// Reverse hash index is typically most selective.
		entries := h.reverseIdx.Lookup(*expr.RefFilter)
		for _, e := range entries {
			// Resolve the source entity's hash from the location index.
			// The reverse index stores source_path — we need to find its hash.
			candidates = append(candidates, types.QueryMatchData{
				Path: e.SourcePath,
				Type: e.SourceType,
			})
		}
		// Fill in hashes — we need them for results.
		candidates = h.resolveHashes(candidates, expr)

	case expr.PathFilter != "":
		// Path link index.
		entries := h.pathIdx.Lookup(expr.PathFilter)
		for _, e := range entries {
			candidates = append(candidates, types.QueryMatchData{
				Path: e.SourcePath,
				Type: e.SourceType,
			})
		}
		candidates = h.resolveHashes(candidates, expr)

	case expr.TypeFilter != "":
		// Type index.
		var entries []store.TypeIndexEntry
		if strings.Contains(expr.TypeFilter, "*") {
			entries = h.typeIdx.LookupGlob(expr.TypeFilter)
		} else {
			entries = h.typeIdx.Lookup(expr.TypeFilter)
		}
		for _, e := range entries {
			ent, ok := h.cs.Get(e.Hash)
			if !ok {
				continue
			}
			candidates = append(candidates, types.QueryMatchData{
				Path: e.Path,
				Hash: e.Hash,
				Type: ent.Type,
			})
		}

	case expr.PathPrefix != "":
		// No specific index filter — use type index with glob to get everything,
		// then filter by prefix. This is O(all entities) but the path prefix
		// will narrow results quickly.
		qualifiedPrefix := store.QualifyPath(string(localPeerID), expr.PathPrefix)
		allEntries := h.typeIdx.LookupGlob("*")
		for _, e := range allEntries {
			if strings.HasPrefix(e.Path, qualifiedPrefix) {
				ent, ok := h.cs.Get(e.Hash)
				if !ok {
					continue
				}
				candidates = append(candidates, types.QueryMatchData{
					Path: e.Path,
					Hash: e.Hash,
					Type: ent.Type,
				})
			}
		}
	}

	return candidates
}

// resolveHashes fills in missing Hash fields by looking up paths in the location
// index from the handler context. For candidates from reverse/path-link indexes,
// we have the path but not necessarily the hash.
func (h *Handler) resolveHashes(candidates []types.QueryMatchData, expr *types.QueryExpressionData) []types.QueryMatchData {
	// We can resolve hashes from the type index by looking up matching entries.
	// Since we have the path, find the type index entry for that path.
	resolved := candidates[:0]
	for _, c := range candidates {
		if !c.Hash.IsZero() {
			resolved = append(resolved, c)
			continue
		}
		// Look through the type index entries to find this path.
		// This is an O(n) scan — acceptable for the size of result sets.
		found := false
		if c.Type != "" {
			for _, e := range h.typeIdx.Lookup(c.Type) {
				if e.Path == c.Path {
					c.Hash = e.Hash
					resolved = append(resolved, c)
					found = true
					break
				}
			}
		}
		if !found {
			// Try all types.
			for _, typeName := range h.typeIdx.Types() {
				for _, e := range h.typeIdx.Lookup(typeName) {
					if e.Path == c.Path {
						c.Hash = e.Hash
						c.Type = typeName
						resolved = append(resolved, c)
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
	}
	return resolved
}

// filterByConstraints applies remaining filters (type, prefix, field predicates)
// and capability-based filtering per the resolved constraints.
func (h *Handler) filterByConstraints(candidates []types.QueryMatchData, req *handler.Request, constraints queryConstraints) []types.QueryMatchData {
	hctx := req.Context
	expr, _ := h.parseExpression(req)

	var filtered []types.QueryMatchData
	seen := make(map[string]bool) // deduplicate by path

	for _, c := range candidates {
		if c.Path != "" && seen[c.Path] {
			continue
		}

		// Type filter (from expression).
		if expr.TypeFilter != "" && !matchesTypeFilter(c.Type, expr.TypeFilter) {
			continue
		}

		// Path prefix filter (from expression).
		// Qualify the user's bare prefix to match against the qualified paths in the index.
		if expr.PathPrefix != "" {
			qualifiedPrefix := store.QualifyPath(string(hctx.LocalPeerID), expr.PathPrefix)
			if !strings.HasPrefix(c.Path, qualifiedPrefix) {
				continue
			}
		}

		// Field predicates (Level 2 — basic eq/not_eq/in/exists support).
		if len(expr.FieldFilters) > 0 {
			if !h.matchesFieldFilters(c, expr.FieldFilters) {
				continue
			}
		}

		// --- Capability filtering per QUERY §5.2 steps 6a/6b ---

		// 6a: Type scope check (when type_scope is set on constraints).
		if constraints.TypeScope != nil {
			if !matchesScope(c.Type, *constraints.TypeScope) {
				continue // type not authorized — skip silently
			}
		}

		// 6b: Path check — depends on scope.
		if constraints.Scope == "tree" {
			// Tree scope: every result MUST have a path and pass path check.
			if c.Path == "" {
				continue
			}
			if hctx != nil && !hctx.PeerOwnAct() {
				if !checkQueryPathPermission(c.Path, hctx) {
					continue
				}
			}
		} else {
			// Content store scope: path check for entities that HAVE paths;
			// a pathless entity is returned only when the entry's
			// allowances.content_store_types covers its type (companion
			// DRAFT 3 §1.3 step 6a).
			if c.Path != "" && hctx != nil && !hctx.PeerOwnAct() {
				if !checkQueryPathPermission(c.Path, hctx) {
					continue
				}
			}
			if c.Path == "" && (constraints.ContentStoreTypes == nil || !matchesScope(c.Type, *constraints.ContentStoreTypes)) {
				continue
			}
		}

		if c.Path != "" {
			seen[c.Path] = true
		}
		filtered = append(filtered, c)
	}
	return filtered
}

// matchesScope checks if a type name is authorized by a capability scope
// (include/exclude with glob matching). Uses the same pattern matching as
// the core protocol's matches_scope (QUERY §5.2 step 3, 6a).
func matchesScope(typeName string, scope types.CapabilityScope) bool {
	included := false
	for _, pattern := range scope.Include {
		if capability.MatchesPattern(typeName, pattern) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, pattern := range scope.Exclude {
		if capability.MatchesPattern(typeName, pattern) {
			return false
		}
	}
	return true
}

// coversFilter reports whether scope covers every type filter matches
// (QUERY §5.2 step 3 as 1.13 states it): an include covers the filter, and
// no exclude names a type the filter matches. "" is every type.
func coversFilter(filter string, scope types.CapabilityScope) bool {
	if filter == "" {
		filter = "*"
	}
	if !matchesScope(filter, types.CapabilityScope{Include: scope.Include}) {
		return false
	}
	for _, ex := range scope.Exclude {
		if capability.MatchesPattern(filter, ex) || matchesTypeFilter(ex, filter) {
			return false
		}
	}
	return true
}

// matchesTypeFilter checks if a type matches a type filter (exact or glob).
func matchesTypeFilter(typeName, filter string) bool {
	if filter == "*" {
		return true
	}
	if strings.HasSuffix(filter, "/*") {
		prefix := filter[:len(filter)-1]
		return strings.HasPrefix(typeName, prefix)
	}
	return typeName == filter
}

// matchesFieldFilters checks if an entity's data satisfies all field predicates.
func (h *Handler) matchesFieldFilters(m types.QueryMatchData, predicates []types.QueryFieldPredicateData) bool {
	ent, ok := h.cs.Get(m.Hash)
	if !ok {
		return false
	}

	// Decode entity data as map.
	var fields map[string]cbor.RawMessage
	if err := cbor.Unmarshal(ent.Data, &fields); err != nil {
		return false
	}

	for _, pred := range predicates {
		raw, exists := fields[pred.Field]
		switch pred.Operator {
		case "exists":
			if !exists {
				return false
			}
		case "eq":
			if !exists || !cborEqual(raw, pred.Value) {
				return false
			}
		case "not_eq":
			if exists && cborEqual(raw, pred.Value) {
				return false
			}
		case "in":
			if !exists || !cborIn(raw, pred.Value) {
				return false
			}
		default:
			// Unknown operator — skip (forward compatibility per §5.2).
		}
	}
	return true
}

// cborEqual checks if two CBOR-encoded values are equal.
func cborEqual(a, b cbor.RawMessage) bool {
	// Decode both to interface{} and compare.
	var va, vb interface{}
	if err := cbor.Unmarshal(a, &va); err != nil {
		return false
	}
	if err := cbor.Unmarshal(b, &vb); err != nil {
		return false
	}
	return fmt.Sprintf("%v", va) == fmt.Sprintf("%v", vb)
}

// cborIn checks if a value is in an array of values.
func cborIn(value, arrayValue cbor.RawMessage) bool {
	var arr []cbor.RawMessage
	if err := cbor.Unmarshal(arrayValue, &arr); err != nil {
		return false
	}
	for _, elem := range arr {
		if cborEqual(value, elem) {
			return true
		}
	}
	return false
}

// checkQueryPathPermission authorizes a query result path (QUERY §5.2 step 6b).
//
// Authorization is the CALLER CAPABILITY (§6.3), never the request's resource
// field. The prior implementation consulted hctx.Resource and returned true
// when it was ABSENT — but hctx.Resource is a caller-supplied query NARROWING,
// not a grant, so "no resource" meant "allow every result", and a cap scoped to
// /{p}/app/* returned matches from /{p}/secret/* on any find without a resource
// field. That is the exact §6.3 case the check exists for — a bulk reader
// enumerating paths — and it was fail-open (rust routed 2026-09-12; py is the
// conformant seat, checking the capability). This is the listing/extract class,
// one handler over. Callers gate this on a non-zero CallerCapability, so a
// decode/granter-resolution failure is fail-closed (deny), not a skip.
func checkQueryPathPermission(path string, hctx *handler.HandlerContext) bool {
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return false
	}
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
	if gerr != nil {
		return false
	}
	if !capability.CheckCallerPathBounded("get", path, capData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granterPeerID) {
		return false
	}
	// Optional caller narrowing: when the request carries resource targets, a
	// result must ALSO fall within the effective set — a query MAY be scoped to a
	// subset of what the capability authorizes. This is a filter layered on top of
	// authorization, never a substitute for it.
	if hctx.Resource != nil {
		within := false
		for _, target := range hctx.EffectiveTargets() {
			if target == "*" || strings.HasPrefix(path, store.QualifyPath(string(hctx.LocalPeerID), target)) {
				within = true
				break
			}
		}
		if !within {
			return false
		}
	}
	return true
}

// sortMatches sorts matches by path (default) or by order_by field.
func sortMatches(matches []types.QueryMatchData, orderBy string, descending bool) {
	if orderBy == "" || orderBy == "path" {
		sort.Slice(matches, func(i, j int) bool {
			if descending {
				return matches[i].Path > matches[j].Path
			}
			return matches[i].Path < matches[j].Path
		})
		return
	}
	// Custom order_by — would require field decoding. For Level 1, fall back to path.
	sort.Slice(matches, func(i, j int) bool {
		if descending {
			return matches[i].Path > matches[j].Path
		}
		return matches[i].Path < matches[j].Path
	})
}

// Cursor encoding: simple offset-based, base64-encoded.
func encodeCursor(offset int) string {
	return base64.StdEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodeCursor(cursor string) (int, error) {
	data, err := base64.StdEncoding.DecodeString(cursor)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(string(data))
}

// errorResp is used for error flow control in parse/validate.
type errorResp struct {
	status  uint
	code    string
	message string
}

func (e *errorResp) Error() string { return e.message }

func (e *errorResp) response() (*handler.Response, error) {
	return handler.NewErrorResponse(e.status, e.code, e.message)
}
