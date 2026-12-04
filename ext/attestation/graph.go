package attestation

import (
	"context"
	"sort"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DefaultMaxChainDepth is the default upper bound on chain-walk depth per
// §5.1. Consumers MAY pass a different limit to WalkAttestingChain;
// implementations SHOULD provide bounded-depth walks per §9.2.
const DefaultMaxChainDepth = 32

// FindAttestationsTargeting returns all indexed attestations whose
// `attested` field equals entityHash AND match `predicate`. Predicate is
// consumer-supplied for filtering by properties.kind, properties.function,
// storage-path scope, etc. Per §5.4.
//
// `predicate` is called with the attestation hash and the decoded data.
// Predicate-supplied filtering avoids re-decoding attestations the consumer
// already loaded. Pass nil for "all attestations".
func FindAttestationsTargeting(
	cs store.ContentStore,
	ix *Index,
	entityHash hash.Hash,
	predicate func(attHash hash.Hash, att types.AttestationData) bool,
) []AttestationRef {
	candidates := ix.FindByAttested(entityHash)
	return collectMatching(cs, candidates, predicate)
}

// FindAttestationsBy returns all indexed attestations whose `attesting`
// field equals peerHash AND match `predicate`. Per §5.5.
func FindAttestationsBy(
	cs store.ContentStore,
	ix *Index,
	peerHash hash.Hash,
	predicate func(attHash hash.Hash, att types.AttestationData) bool,
) []AttestationRef {
	candidates := ix.FindByAttesting(peerHash)
	return collectMatching(cs, candidates, predicate)
}

// FindRevocationsFor returns the hashes of all attestations whose
// `attested` equals attestationHash AND whose properties.kind equals
// "revocation". Per §5.6. The consumer applies its own authority rules to
// determine which revocations are valid.
func FindRevocationsFor(ix *Index, attestationHash hash.Hash) []hash.Hash {
	// Use the kind index for selectivity; intersect against attested.
	kindCandidates := ix.FindByKind(types.KindRevocation)
	if len(kindCandidates) == 0 {
		return nil
	}
	attestedSet := make(map[hash.Hash]struct{})
	for _, h := range ix.FindByAttested(attestationHash) {
		attestedSet[h] = struct{}{}
	}
	var out []hash.Hash
	for _, h := range kindCandidates {
		if _, ok := attestedSet[h]; ok {
			out = append(out, h)
		}
	}
	return out
}

// FindAttestationsWithSupersedes returns all attestations whose `supersedes`
// field equals predecessorHash. Inverse of the supersedes pointer; used by
// liveness checks and forward-chain walks (FindLiveHead). Per §5.6a.
func FindAttestationsWithSupersedes(ix *Index, predecessorHash hash.Hash) []hash.Hash {
	return ix.FindBySupersedes(predecessorHash)
}

// FindAttestationsWithKind returns all attestations whose properties.kind
// equals kindValue. Per §5.6b.
func FindAttestationsWithKind(ix *Index, kindValue string) []hash.Hash {
	return ix.FindByKind(kindValue)
}

// AttestationRef pairs an attestation's content hash with its decoded data.
// Returned by FindAttestationsTargeting / FindAttestationsBy so callers
// don't have to re-decode each candidate.
type AttestationRef struct {
	Hash hash.Hash
	Data types.AttestationData
}

func collectMatching(
	cs store.ContentStore,
	candidates []hash.Hash,
	predicate func(hash.Hash, types.AttestationData) bool,
) []AttestationRef {
	var out []AttestationRef
	for _, h := range candidates {
		att, err := loadAttestation(cs, h)
		if err != nil {
			continue
		}
		if predicate != nil && !predicate(h, att) {
			continue
		}
		out = append(out, AttestationRef{Hash: h, Data: att})
	}
	return out
}

// WalkSupersedesChain walks the supersedes pointer back to the oldest
// version. Returns the chain [start, prev, prev_prev, ..., original]. Per
// §5.2. Stops when supersedes is nil or the predecessor is not in the
// content store (chain broken; returns what we have).
func WalkSupersedesChain(
	cs store.ContentStore,
	startHash hash.Hash,
	start types.AttestationData,
) []AttestationRef {
	chain := []AttestationRef{{Hash: startHash, Data: start}}
	current := start
	for current.Supersedes != nil {
		prev, err := loadAttestation(cs, *current.Supersedes)
		if err != nil {
			break
		}
		chain = append(chain, AttestationRef{Hash: *current.Supersedes, Data: prev})
		current = prev
	}
	return chain
}

// FindLiveHead walks the supersedes-DAG forward from `start` and returns
// the live head — the (unique-modulo-tie-break) attestation in the forward
// chain that is currently live. Returns ok=false if no live attestation
// exists in the forward chain. Per §5.3.
//
// Implementation note: under the transitive supersession semantics
// (IsAttestationLive walks forward to find effectively-live descendants —
// see the SI-2 note in liveness.go), the live head must be located by
// enumerating the forward DAG and applying the predicate to each node.
// The earlier direct-successor recursion would break on chains > 2 where
// the head is a grandchild — direct successors look "dead" in the new
// semantics, but their descendants are alive.
//
// Tie-break across multiple live candidates (rare — at most one node
// should be effectively live in a well-formed chain): (NotBefore desc,
// content_hash asc) for cross-impl determinism.
func FindLiveHead(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	startHash hash.Hash,
	start types.AttestationData,
	asOf uint64,
) (hash.Hash, types.AttestationData, bool) {
	return FindLiveHeadWith(cs, li, ix, startHash, start, asOf, Policy{})
}

// FindLiveHeadWith is FindLiveHead under a consumer's Policy: the forward
// walk follows only successors that count (companion DRAFT 3 item 15).
func FindLiveHeadWith(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	startHash hash.Hash,
	start types.AttestationData,
	asOf uint64,
	p Policy,
) (hash.Hash, types.AttestationData, bool) {
	return FindLiveHeadCtx(context.Background(), cs, li, ix, startHash, start, asOf, p)
}

// FindLiveHeadCtx is FindLiveHeadWith under the caller's context, which
// reaches every verification the walk makes (IsAttestationLiveCtx).
func FindLiveHeadCtx(
	ctx context.Context,
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	startHash hash.Hash,
	start types.AttestationData,
	asOf uint64,
	p Policy,
) (hash.Hash, types.AttestationData, bool) {
	now := asOf
	if now == 0 {
		now = uint64(time.Now().UnixMilli())
	}
	r := reader{ctx: ctx, cs: cs, li: li, ix: ix, asOf: asOf, p: p}
	return r.findLiveHead(AttestationRef{Hash: startHash, Data: start}, now)
}

func (r reader) findLiveHead(start AttestationRef, now uint64) (hash.Hash, types.AttestationData, bool) {
	visited := make(map[hash.Hash]struct{})
	var liveCandidates []AttestationRef
	var walk func(cur AttestationRef)
	walk = func(cur AttestationRef) {
		if _, seen := visited[cur.Hash]; seen {
			return
		}
		visited[cur.Hash] = struct{}{}
		if r.liveAt(cur, now) {
			liveCandidates = append(liveCandidates, cur)
		}
		for _, succHash := range r.ix.FindBySupersedes(cur.Hash) {
			succ, err := loadAttestation(r.cs, succHash)
			if err != nil {
				continue
			}
			succRef := AttestationRef{Hash: succHash, Data: succ}
			if !r.supersedes(cur, succRef) {
				continue
			}
			walk(succRef)
		}
	}
	walk(start)

	if len(liveCandidates) == 0 {
		return hash.Hash{}, types.AttestationData{}, false
	}
	best := liveCandidates[0]
	for _, c := range liveCandidates[1:] {
		if successorWins(c, best) {
			best = c
		}
	}
	return best.Hash, best.Data, true
}

// pickLiveSuccessor selects deterministically among live successors:
// most-recent NotBefore wins; ties broken by lowest content_hash.
func pickLiveSuccessor(succs []AttestationRef) AttestationRef {
	best := succs[0]
	for _, s := range succs[1:] {
		if successorWins(s, best) {
			best = s
		}
	}
	return best
}

func successorWins(a, b AttestationRef) bool {
	an := uint64(0)
	if a.Data.NotBefore != nil {
		an = *a.Data.NotBefore
	}
	bn := uint64(0)
	if b.Data.NotBefore != nil {
		bn = *b.Data.NotBefore
	}
	if an != bn {
		return an > bn
	}
	return hashLess(a.Hash, b.Hash)
}

// TerminatePredicate is invoked by WalkAttestingChain at each link to decide
// whether the walk has reached its end. Consumer-supplied per §5.1.
type TerminatePredicate func(att AttestationRef) bool

// FindAuthorizingFn returns every attestation that may authorize the given
// peer in the consumer's graph, in the order the walk tries them; empty when
// none exists. Consumers MAY override the default per §5.1.
type FindAuthorizingFn func(peerHash hash.Hash) []AttestationRef

// DefaultFindAuthorizing implements §5.1 as amended by companion DRAFT 3
// item 16: every admissible live head of an attestation targeting the peer,
// in ascending content_hash order — not the lowest one alone.
// WalkAttestingChain tries them depth-first and returns the first chain that
// terminates, so a chain is valid if one exists. The case it closes: under a
// single lowest-hash pick, any party able to bind its own correctly signed
// attestation about a controller, with a lower hash, made the controller's
// genuine chain fail — verification alone does not stop that. It also
// resolves the multi-context-peers note: the walk through the wrong identity
// does not terminate, and the walk moves to the next candidate.
func DefaultFindAuthorizing(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	asOf uint64,
) FindAuthorizingFn {
	return DefaultFindAuthorizingWith(cs, li, ix, asOf, Policy{})
}

// DefaultFindAuthorizingWith is DefaultFindAuthorizing under a consumer's
// Policy: a candidate and its head count only if admissible.
func DefaultFindAuthorizingWith(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	asOf uint64,
	p Policy,
) FindAuthorizingFn {
	r := reader{ctx: context.Background(), cs: cs, li: li, ix: ix, asOf: asOf, p: p}
	return func(peerHash hash.Hash) []AttestationRef {
		seen := make(map[hash.Hash]struct{})
		var heads []AttestationRef
		for _, c := range FindAttestationsTargeting(cs, ix, peerHash, nil) {
			if !r.admissible(c) || !IsAttestationLiveWith(cs, li, ix, c.Hash, c.Data, asOf, p) {
				continue
			}
			headHash, headData, ok := FindLiveHeadWith(cs, li, ix, c.Hash, c.Data, asOf, p)
			if !ok {
				continue
			}
			if _, dup := seen[headHash]; dup {
				continue
			}
			head := AttestationRef{Hash: headHash, Data: headData}
			if !r.admissible(head) {
				continue
			}
			seen[headHash] = struct{}{}
			heads = append(heads, head)
		}
		sort.Slice(heads, func(i, j int) bool { return hashLess(heads[i].Hash, heads[j].Hash) })
		return heads
	}
}

// WalkAttestingChain walks back via `attesting` until the consumer-supplied
// terminate predicate matches. Returns the chain [start, ..., terminating]
// or false when no chain terminates within maxDepth. Per §5.1.
//
// Termination semantics (per v1.1 §5.1, SI-8): when terminate(current)
// returns true, the chain terminates with `current` included as the last
// element. `chain[-1]` IS the cert at which the predicate matched;
// `chain[-1].Data.Attesting` is the predicate's target value (e.g., the
// quorum_id for identity's IdentityIsQuorumLink predicate). The walker
// does NOT advance one further step after the predicate matches.
//
// findAuthorizing locates the attestation that authorizes a given peer; pass
// DefaultFindAuthorizing(cs, li, ix, asOf) for the normative behavior, or a
// custom function for consumer-specific topologies.
//
// maxDepth defaults to DefaultMaxChainDepth when zero, and never exceeds it.
func WalkAttestingChain(
	startHash hash.Hash,
	start types.AttestationData,
	terminate TerminatePredicate,
	findAuthorizing FindAuthorizingFn,
	maxDepth int,
) ([]AttestationRef, bool) {
	// §9.1 (proposal POST-0.8.3.31-A §3): an implementation MAY lower
	// max_depth and MUST NOT raise it above 32, so a larger argument is the
	// default, not a wider walk.
	if maxDepth <= 0 || maxDepth > DefaultMaxChainDepth {
		maxDepth = DefaultMaxChainDepth
	}
	// Existential, depth-first (companion DRAFT 3 item 16): the candidates
	// findAuthorizing returns are tried in its order, and the first chain
	// that reaches terminate is returned. maxDepth and a visited map on
	// content_hash bound it (§5.1, v1.6): the map holds the smallest depth
	// each attestation was explored at, and an attestation is explored again
	// only when a path reaches it at a smaller depth. A node that failed with
	// more steps remaining cannot succeed with fewer, so no chain within the
	// bound is lost, and each attestation is expanded at most maxDepth times
	// (cycles included). A set keyed on content_hash alone prunes a node first
	// reached deep, and rejects a chain the text accepts; a path-local set is
	// complete but exponential.
	visited := map[hash.Hash]int{}
	var walk func(cur AttestationRef, depth int) []AttestationRef
	walk = func(cur AttestationRef, depth int) []AttestationRef {
		if d, seen := visited[cur.Hash]; seen && d <= depth {
			return nil
		}
		visited[cur.Hash] = depth
		// The bound before the predicate, as §5.1 orders them: depth counts
		// edges from start, so the chain holds at most maxDepth attestations.
		if depth >= maxDepth {
			return nil
		}
		if terminate(cur) {
			return []AttestationRef{cur}
		}
		if depth+1 >= maxDepth {
			return nil // no parent can be within the bound; do not ask for any
		}
		for _, parent := range findAuthorizing(cur.Data.Attesting) {
			if rest := walk(parent, depth+1); rest != nil {
				return append([]AttestationRef{cur}, rest...)
			}
		}
		return nil
	}
	chain := walk(AttestationRef{Hash: startHash, Data: start}, 0)
	return chain, chain != nil
}
