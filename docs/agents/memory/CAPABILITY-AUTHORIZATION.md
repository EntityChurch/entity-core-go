# Capability Authorization

Capability grants, scope matchers, exclude semantics, and presented/delegated authority. Arrive here when a 403 is wrong, a grant is silently widened or narrowed, or you are changing a matcher or the PD-2 outbound gate.

_Moved verbatim from `AGENTS.md` during the 2026-09 memory split; content unchanged. Find an entry by its symptom._

---

## Tightening a shared matcher ripples to every grant authored against its loose semantics

- **Tightening a shared MATCHER/predicate ripples to every GRANT authored against its loose semantics — the same blast-radius discipline, one axis over from data-shape refusals (earned 2026-08-18 (o), the §5.4 self-match).** Removing `MatchesPattern`'s bare-prefix self-match (`X/*` no longer matches bare `X`, restoring canonical §5.4) was a *correctness* fix on one function, but authorization is CHECKED through that function, so it silently invalidated every capability grant whose scope relied on the loose match. It 403'd `maintain-peer`/`status`/`reconnect` because `ext/network`'s handler grant listed `system/network/*` as its resource and depended on that covering the BARE `system/network` the ops actually target — seven tests red in a package the matcher fix never mentions. The producer-set of a data-shape refusal is "every place that MINTS the shape" (the rule above); the producer-set of a matcher-tightening is **every grant, default-connection-grant, and scope config whose include/exclude patterns were written against the OLD behavior**. Enforcement: when you tighten a shared matcher/canonicalizer/predicate, `git grep` the grant constructors (`CapabilityScope{`, `Resources:`, `Handlers:`, default-grant builders) for patterns that lean on the loosened case, and run the FULL suite — the authorization tests that move live nowhere near the matcher's own package. The tell you got it right: rust/py already carried the tight matcher, so their grants already list the bare path explicitly — a cross-impl divergence in the *permissive* direction is a grant you are about to have to make explicit. (max_ttl this same session was the sibling data-shape case and re-applied the existing D11/D12 sweep verbatim — no new discipline there; and the published-root peer-id-segment fix re-applied the double-qualify D12 + "shared writer/reader helper passes Go-on-Go deceptively, the cross-impl FAIL is the true signal" disciplines — **no new discipline earned on either**, recorded per the close-out floor.)
  > **Inverse axis, 2026-08-23 (candidate — rust caught it in their tree, and go had the identical defect): making a check READ a field it never read before turns every existing SPELLING of that field from documentation into an enforcement input, and a spelling that is harmless as prose can be wrong as a ceiling.** (o) above is "the matcher changed, so grants written against the old semantics broke." This is the other direction: the matcher did not move — `49d4a03` (§5.2 Dimension 3 binds in-process sub-dispatch) simply added `Resource:` to the `ExecuteData` literal `makeLocalExecute` hands `CheckPermission`, and **`CheckResourceScope` began reading the `Resources` field of the §6.9 default per-handler self-grant, which until that commit nothing had ever read.** §6.9 describes that default as "all resources" and `createHandlerGrants` encoded it as bare `"*"` — but §5.5/PR-8 `capability.Canonicalize` resolves a bare `*` in a cap RESOURCE to `/{granter}/*`, i.e. **own namespace only**, so a default-scope handler could no longer write the foreign-namespace subtrees its own store legitimately holds under V7 §1.4 (Category A — a `follow` mirror at `/{them}/app/...`, a cached foreign content site). Measured, not reasoned: ceiling `["*"]` → `/2K8tBrDD.../*`, target `/2KJSNFpW.../app/test/...`, `IsCoveredBy` false, `403 capability_denied` on `system/tree:put`, while the identical binding through the bootstrap `LocationIndex` path succeeded — **the control is what makes the 403 attributable to the authorization encoding rather than to the store** (carry-the-teeth, ADR-0012). Two enforcement points. **(1) When you make a check consult a field it did not consult before, `git grep` every PRODUCER of that field and re-read each spelling as an enforcement input, not as a description** — the type change forced no call site here, so nothing pointed at the producers. **(2) Before writing a fresh encoding of a scope field, grep the same file for an existing correct one:** `createSeedPolicyEntries`'s §6.9a self-owner entry has carried the dual form `{"*", "/*/*"}` since v0.8.0, ~160 lines away in `core/peer/peer.go`, and the default self-grant never inherited it — the same sentence rust wrote about their own `debug_open_grants` R-5 note. Method note worth keeping (A1, trace before you theorize): this was answered by an **instrumented denial** — a real peer, a real handler, printing the ceiling's canonicalized pattern beside the target — not by reading `MatchesPattern`, and go's full suite was green for five days across the defect. Fixed: `defaultHandlerSelfGrant()` (peer-wildcard `/*/*`), teeth `core/peer/handler_grant_ceiling_test.go` — mutation A (restore bare `*`) reds the foreign-namespace row alone, mutation B (neuter D1's `Resource:`) reds both narrow-deputy controls, so "widening the default" and "putting a hole in D1" are pinned in opposite directions. **Peers is deliberately NOT widened**: §5.2 Dimension 4's absent→`{include:[local]}` is *correct* for a self-grant (the peer under test is `extract_peer` of the dispatch TARGET, not the namespace being written), so "completing" the fix there is an escalation, and a test says so.
  > **Third surface of the bare-`*` class, 2026-09-17 (no new discipline — a re-application of the PR-8 own-namespace-only trap above; workbench-go routed it as "core-go row 22" after a §1.3 falsifier).** The same defect as `defaultHandlerSelfGrant` and `createSeedPolicyEntries`, now on a scope-builder facing OUTWARD: `advertisedServedScope` (`core/peer/peer.go`) — the peer's §3 served-scope advertisement, the PARENT side of the `filterAdvertisedGrants` subset check — derived its resources axis as bare `"*"` for every handler with no manifest `MaxScope` (i.e. all of them). §5.5/PR-8 `Canonicalize` resolves that to `/{local}/*` (own namespace only), so `coversFourAxes`/`scopeCovered` canonicalize the advertised `*` down to the local namespace and DROP — not narrow — any grant whose resource names another peer's namespace (a §1.4 universal-address-space path this peer's store legitimately serves: a cached-remote entity, a `follow` mirror at `/{them}/...`). Consequence workbench-go measured: an operator who WIDENS a grant by adding a foreign-namespace resource row has the whole entry deleted — a widening that silently narrows, surfacing as a 403 on a row the added grant never touched. **This is the same ceiling facing outward with the old spelling**, exactly as workbench-go said. go-on-go never saw it (go's own default grants sit in the local namespace); rust discharges the §3 discipline by construction rather than by filtering, so it has no equivalent site. Fixed: `advertisedServedScope`'s fallback resources → cross-peer `/*/*` (operations stays bare `*` — not a path axis, `MatchesPattern` short-circuits it). Teeth: `core/peer/advertised_scope_test.go` (`TestAdvertisedServedScopeResourcesIsCrossPeer`, mutation-verified RED against the bare-`*` spelling) + `core/protocol/advertisement_filter_test.go` `TestAdvertisementFilterForeignNamespaceResource` (the coverage relation retains a foreign resource against `/*/*`, drops it against `*` — pinning both directions). Gate a true `PASS 0..5 exit 0` on free ports. **Enforcement (the concrete sweep this class now earns): a bare `"*"` on a GrantEntry's RESOURCES axis meant as "serves/all resources" is the bug — `grep -rn 'Resources:.*Include:.*\[\]string{"\*"}' core/ ext/` in any non-test grant builder, and each hit is either wrong (rewrite to `/*/*`) or a DELIBERATE own-namespace confinement that must say so.** Remaining hit after this fix: `OpenAccessGrants`'s `queryGrant` (`core/peer/builder.go`) — a dev/testing-only helper whose `general` entry already carries `/*/*` as a backstop, left as a deliberate local-store query scope, not a production authz surface.
  > **Third axis, 2026-09-11 (RATIFIED — an exclude-semantics fix's blast radius is a MATRIX, not a site, and BOTH siblings found go's incomplete sweep, the two-siblings-agree form of "the cross-impl FAIL is the true signal").** go's first H1 pass (`77380ba`, 0.8.2.21) fixed `isExcluded` — ONE exclude-reading site — and routed *"0.8.2.21 absorbed, nothing owed back"* upstream. It was owed at FOUR more coordinates, and rust and py **independently** found the identical set: (G-1) `CheckPathPermission`'s resource-exclude loop had no NEVER_MATCH arm — the §6.3 site that IS the enforcement once the dispatch resource dimension is vacuous (0.8.2.20), live via `handler.go:386` and every tree/content/compute/history/subscription/httplive caller; (G-3) the *handlers* dimension dropped exclude entirely at BOTH read sites (`scopeContains` dispatch + `CheckPathPermission`); (G-2) the validity walk `FirstUnmatchableScopePattern` walked resources but not handlers; (G-4) `CheckResourceScope` had no §5.2 pattern-target arm, so a pattern target re-spelled straight past a concrete grant exclude (`system/tree/*` bypasses an exclude of `system/tree/secret`). Plus rust's listing/extract gap: EXTENSION-TREE §8.2's per-entry `can_get` filter was unimplemented, so a listing/extract shipped every entry under a covered prefix regardless of the cap's excludes. The blast radius of an exclude-semantics / path-scope rule is **{every exclude-reading site} × {both scope dimensions: handlers AND resources} × {both target shapes: concrete AND pattern} × {three consumer surfaces: dispatch, §6.3 handler-level, listing/extract per-entry}** — a fix at one coordinate is 1 of a 2×2×N matrix, and go-on-go stays green across the empty cells because go's own callers never author the excluded shape. **Two enforcement points, both re-applications (no novel discipline — the "enumerate every surface a rule names / sweep the class not the instance" family + "the cross-impl FAIL is the true signal," recorded per the close-out floor): (1)** fixing a fail-open at one exclude-reading site obliges a grep of the whole matrix — `git grep -n 'Exclude' core/capability` for every read site, and confirm BOTH scope dimensions (handlers via `scopeContains`, resources via `CheckResourceScope`) and BOTH target shapes carry the arm, and the per-entry consumers (`handleListing`/`handleExtract`) filter. **(2)** *"nothing owed back"* on a SECURITY ruling is a claim about the whole matrix that go-on-go cannot verify — declaring the board closed on go's local view while sites sit open is the "board closed on one party's view" process defect (registry drip-feed audit), and here it cost a full extra cohort round; do not route "absorbed, nothing owed" on an authz sweep until the matrix is grepped AND driven cross-impl. Fixed `<this commit>`: G-1/G-3 (`CheckPathPermission` + `scopeContains` NEVER_MATCH + handler-exclude), G-2 (`FirstUnmatchableScopePattern` walks handlers), G-4 (`CheckResourceScope` concrete/pattern split, spec §5.2), §8.2 filter (`handleListing` filtered `count`, `handleExtract` re-roots over filtered bindings). Teeth: `core/capability/h1_scope_test.go` (4 tests, each with a discriminating well-formed control) + `core/tree/listing_extract_filter_test.go`, all six mutation-verified RED against `77380ba` via `git stash`.
  > **The matrix bit AGAIN one round later (2026-09-12) — the "consumer surfaces" and "read sites" axes were UNDER-enumerated by three, and both siblings found go's remaining cells by re-running the grep the ratchet above prescribes (the two-siblings-agree signal, second occurrence → the enforcement is sharpened, not re-derived).** My matrix (above) listed the consumer axis as "{dispatch, §6.3 handler-level, listing/extract per-entry}" — three surfaces, chosen by intuition. There were more: (rust) the **query** handler's step-6b filter (`checkQueryPathPermission`) consulted the request's `Resource` field and returned true when ABSENT — the bulk-read enumeration surface, and it never called the capability at all (a caller-request narrowing masquerading as authorization); (py) **snapshot** built its trie over every binding under the prefix, and since §11 exempts `diff` from path checks, `snapshot + diff-against-empty` leaks the excluded key and its content hash — the widest metadata surface; (py) **`CheckPathPermission` itself has the G-4 pattern hole** on its own axis — EXTENSION-SUBSCRIPTION §2.3 hands it a PATTERN subject (`data/*`), and the concrete-only exclude test let it re-spell past a concrete grant exclude, so an `include_payload` subscription shipped the excluded body on every write, forever. So G-4 had TWO sites (`CheckResourceScope` AND `CheckPathPermission`), and the consumer axis is not a fixed list of three — it is **every handler that authorizes a path against a cap**, enumerated by `git grep -n 'CheckPathPermission(' core/ ext/` (tree get/put, content, history, subscription, compute, httplive, query) PLUS every BULK reader or COMMIT surface (listing, extract, snapshot, query results). **Two enforcement points: (1)** the read-sites/consumer axis of a path-authorization sweep is enumerated by the `CheckPathPermission(` call-site grep and the bulk/commit-surface list, NOT by intuition — a security-sweep close-out names the ENUMERATION METHOD and its RESULT ("grepped N call sites, all filter"), not "swept," so the next seat sees which cells were checked; **(2) NEW candidate — a path-check EXEMPTION is a claim about its UPSTREAM producer.** `diff` is exempt from path checks (§11) ONLY because a snapshot is supposed to commit to nothing the caller cannot see; the exemption was sound in prose and false in fact because snapshot was unfiltered. When you exempt an operation X from an authorization check, name every operation that COMMITS the data X consumes (here: snapshot → the root diff reads) and confirm IT filters — an exemption that rests on an unenforced upstream invariant is a hole with a rationale. First bite 2026-09-12 (py's snapshot/diff drive). Fixed `<this commit>`: query consults the cap (`CheckPathPermission("get", …)`, request-resource demoted to an optional narrowing), snapshot per-binding filtered with the tracked-root fast path bypassed under a scoped cap (a filter on only the rebuild branch would be skipped through the O(1) path — py flagged that too), `CheckPathPermission` gains the §5.2 pattern arm (overlap→deny, no caller-exclude at that site). Also corrected: the listing/extract citation was EXTENSION-TREE §8.2 (View Trees, §12.2-scoped to peers that implement them — the citation under which a no-view-tree seat concludes the obligation does not bind it); the unconditional rule is core §6.3. Teeth (all three mutation-verified RED against `b8ee9e5`): `TestCheckPathPermission_PatternSubjectHonorsOverlappingExclude`, `ext/query.TestCheckQueryPathPermission_ConsultsCapabilityNotRequest`, `core/tree.TestSnapshot_FiltersExcludedBindingsFromRoot`.
  > **The matrix bit a THIRD time, 2026-09-13 — the SENTINEL cell at EVALUATION (0.8.2.22 J1/J3, arch's ruling that round; no new discipline, recorded per the floor).** The 2026-09-12 pass added the §5.2 pattern arm to `CheckResourceScope` (G-4) and `CheckPathPermission` — the OVERLAP→deny half — but wrote the unmatchable-exclude sentinel arm one line too LATE in both: `PatternsOverlap` `continue`s on a sentinel, so an unmatchable grant exclude (`*/secret` → NEVER_MATCH) skipped the deny and the pattern target/subject was ALLOWED (the fail-OPEN direction of the sentinel). The concrete arms had it via `isExcluded`; the pattern arms deferred it to `FirstUnmatchableScopePattern` at MINT, and 0.8.2.22 is the ruling that a received cap not minted locally reaches EVALUATION, so the sentinel MUST also deny there — "a control fails closed on its own input at the evaluation site, not only at authoring." Fixed `<this commit>`: `IsUnmatchablePattern(cge)`→`return false` before `PatternsOverlap` in `CheckResourceScope`'s pattern arm (J1), and `IsUnmatchablePattern(cexcl)`→`excluded=true` before the overlap test in `CheckPathPermission`'s `IsPattern` branch (J3). Teeth: `TestCheckResourceScope_PatternTargetUnmatchableGrantExcludeDenies` + `TestCheckPathPermission_PatternSubjectUnmatchableExcludeDenies`, both with a well-formed-exclude ALLOW control, mutation-verified RED (remove the arm → the overlapping row flips to ALLOW). The matrix's cell list gains a fourth axis: for each {exclude-reading site}×{scope dim}×{target shape} the sentinel arm is a control-flow OBLIGATION (before the overlap/match test), not a line — grep each pattern arm for `IsUnmatchablePattern` preceding `PatternsOverlap`.
  > **Two K1-wire-probe harness lessons, 2026-09-13 (the `resolution_integrity` category).** **(a) A wire forgery / negative-authz probe must be constructed so EVERY pre-existing guard PASSES it and ONLY the new guard refuses — and mutation-verified by DISABLING the new guard and confirming the forgery is ACCEPTED (200), not merely that it is refused (re-application of "a negative authz test can pass for the wrong reason", 0.8.2.19(b), on the wire-forgery axis).** My first author-forgery construction signed with the attacker's key AND named the attacker as the signature's `Signer` — so `signer != author` caught it, redundant with the existing `signer_author_mismatch` check, and it would have read PASS against a binding-DISABLED peer (refused for the wrong reason). The isolated K1 vector sets `Author = victim` AND the signature's `Signer = victim` (via `signEntity(execHash, attackerKP, victimIdentity)` — claim victim, sign with attacker), with `included[victimHash] = attackerIdentity`: now `signer==author`, the attacker's own key verifies the signature, and NOTHING but the map-key binding distinguishes accept from refuse. Proven by driving a peer with all three binding guards neutered → forgery ACCEPTED 200; restored → refused. The signer-mismatch control (same signature, CORRECT victim identity filed) stays refused in both, anchoring attributability. **Enforcement: a forgery/substitution probe names the guard it isolates, shares every other input with a positive control, and its teeth are a peer-side mutation that makes it ACCEPT — a probe that only ever observes "refused" cannot tell the guard-under-test from a sibling guard.** **(b) NEW candidate — a validate-peer category whose expected refusal is a receive-boundary CONNECTION CLOSE must run on a DEDICATED `newClient` connection, never the shared suite connection.** go binds the included map at `validateRecv` in `serve()` (core/peer/connection.go) and CLOSES the connection on failure (the deferred `c.Close()`), rather than emitting a coded §5.2a DENY — fail-closed, the pre-existing behavior for any receive-time hash-validation failure. On the SHARED pass-1 connection that close cascaded EOF into EVERY later category (exclude_matrix, attestation, quorum, … — 20+ unrelated categories RED, `PASS 1 exit 1`), and the per-category `FAIL` lines carried no detail, so it read like a broad regression. Fix: `runResolutionIntegrity` takes `s.newClient`, connects a sacrificial client, runs all arms there (forgery last), and `Close()`s it — the close is isolated. **Enforcement: if a category's conformant outcome INCLUDES a connection close (a receive-boundary/decode-boundary refusal, an intentionally-corrupt frame), it takes a dedicated connection; a close on the shared connection is a false cascade, and the tell is a contiguous block of unrelated categories failing from one line onward with empty detail.** (The separate finding — whether §5.2a's decode-boundary row MUST return a coded 400/401/403 rather than a bare close, per §4.1 "every EXECUTE receives a response" — is decision-gated and routed to arch, not a go discipline.)

---

## A value routed through a shared derivation is honored only where the input reaches it intact

- **A value routed through a shared derivation function is honored ONLY where the input reaches the function intact — a dispatch-time struct REBUILD that copies some fields and drops others silently defeats the function, and the unit suite is structurally blind to it because the unit calls the function with a full struct (candidate, first bite 2026-09-11 — my OWN wire vector caught it; the F68 `effective_targets` fix).** Landing `capability.EffectiveTargets` (§5.2, 0.8.2.20) as the single subject-derivation point for the authorizer (`CheckResourceScope`) and every handler (`hctx.ResourceSubject`/`ExtractResourcePath`) was unit-green, vet-clean, race-clean — and INERT on the wire, because `normalizeResourceTargets` (`core/protocol/dispatch.go`) rebuilt `types.ResourceTarget` as `&types.ResourceTarget{Targets: ...}`, dropping the caller's `Exclude`. So the handler's `hctx.Resource.Exclude` was always empty, `EffectiveTargets` skipped nothing, and the self-excluded (a) and case-D (b) WIRE vectors answered 200/403 where they must answer path_required / read-Q. Every unit test PASSed because they call `EffectiveTargets`/`ResourceSubject` directly with a fully-populated struct — the drop happens only on the dispatch path a unit never exercises. This is the exact wire-only sibling of the two-layer drift `effective_targets` was built to close: the fix needed a THIRD site (the dispatch normalizer) the design named only two. Enforcement: when you route a value through a shared function that reads a struct field, `git grep` every site that CONSTRUCTS or REBUILDS that struct on the dispatch/handler path (`normalize*`, cloners, `&types.X{...}` field-by-field copies) and confirm it preserves EVERY field the function reads — a field-dropping rebuild defeats the function silently; and prove the fix with a WIRE vector (positive AND negative), because a unit test handed a full struct cannot see a producer that drops the field. Same family as "Go-on-Go passes deceptively; the wire/cross-impl drive is the true signal," on the axis of a struct-rebuild that starves the shared function of its input. Teeth: `resource_effective.resource_effective_self_excluded_path_required` + `resource_effective_case_d_witness` (both mutation-verified RED against the exclude-dropping normalizer AND against a handler reading `Targets[0]`).

---

## A defense-in-depth panic on a path is a remote DoS unless every channel validates it

- **A defense-in-depth `panic`/assert guarding a path (or any value) is only defense-in-depth if that value is validated on EVERY channel that reaches it — a handler that derives a SECOND path from params is a channel the resource-target pre-validator does not cover, so the assert becomes a remote DoS (candidate, first bite 2026-09-11 — rust's panic-shape grep routed the class; the reachability was CONFIRMED, not assumed).** `core/store/namespaced.go:canonicalize` panicked on a malformed path under a comment asserting *"external input is validated at the dispatch layer before reaching any handler."* False: the dispatch pre-validator (`core/protocol/execute.go`) validates only `Resource.Targets`, and `system/tree:extract` (`paths[]`) and `:merge` (`target_prefix`+source-envelope bindings) hand a caller-controlled PARAMS path straight to the location index — so a control char or non-peer segment in params reached the assert and unwound the connection task, for ANY authenticated peer holding a normal grant (extract unconditionally; merge with a wildcard `put` grant). The tell it was reachable, not theoretical: a subagent traced the concatenation `fullPath := prefix + relPath` with `relPath` from unvalidated `extractReq.Paths` to `LocationIndex.Get` → panic, with the DispatcherLocationIndex confirmed to be a `NamespacedIndex`. **Two enforcement points. (1)** `git grep 'panic('` in any store/path/index/canonicalizer code and, for each hit, ask *can a caller-controlled value reach this?* — the answer is not "the dispatch layer validates it" unless you have confirmed the dispatch layer validates THIS channel; a params-carried path is a DISTINCT channel from the resource target and the resource-target pre-validator says nothing about it. **(2)** the fix is to make the boundary TOTAL (rust's exact "make the boundary function total, not an assert" shape, applied to go's store): a malformed path is untrusted input to REFUSE, not a programming error to assert on — reads fail closed to absent, writes return an error, the handler shapes the 400. Same family as "a control MUST fail closed on its own config" and rust's `qualify_path`-total fix; the new axis is *which channel carries the value the assert guards*. Teeth: `core/store.TestNamespacedIndex_TotalOverMalformedPaths` (boundary total, mutation-verified) + `core/tree.TestExtractMalformedPathIs400NotPanic` (handler 400, and a green run IS the no-panic proof).

---

## An unmatchable/sentinel value's safety is directional (fail-closed in include, fail-open in exclude)

- **An unmatchable/sentinel value's safety is DIRECTIONAL: fail-CLOSED in an include/allow position, fail-OPEN in an exclude/deny position — so a matcher that returns false for it silently WIDENS a grant when the pattern sits in an exclude, and the whole cohort shipped it (ratified 2026-09-11 — arch shipped the fail-open in 0.8.2.20 over rust's fail-closed reading, corrected it cohort-wide in 0.8.2.21 H1; go had it).** §5.4 canonicalizes `*/`/`./`/`../`-leading patterns to NEVER_MATCH, and `matches_pattern` returns false for it. In an `include` that is fail-closed (covers nothing → grants nothing). In an `exclude` it is fail-OPEN: carves out nothing → the grant is silently wider than its author wrote, with no error anywhere (a granter writing `exclude: ["*/secret"]` gets an exclusion that excludes nothing). go had exactly this: `isExcluded` ran the unmatchable exclude through `MatchesPattern` → false → not excluded → allow. **Two enforcement points, both required by the spec as TWO LAYERS because a single layer author-or-caller input can make vacuous is not a gate. (1) Evaluation:** an exclude/deny arm MUST treat an unmatchable pattern as matching EVERYTHING (deny), never defer to the matcher's false — `git grep` every exclude/deny-position use of the shared matcher (`isExcluded`, `matches_scope`, any `Exclude` loop) and confirm the unmatchable case is handled explicitly. **(2) Authoring/verify:** a capability any of whose scope patterns (include OR exclude) canonicalizes to the unmatchable value is INVALID `[MUST]` — refuse `400 invalid_path` at mint/delegate (§6.2) and treat as invalid at verify (§5.5), because the two readings (refuse vs honor-a-wider-grant) are **different authorization decisions on the same bytes across a peer boundary**. It is a MUST, not a MAY, for exactly that reason. Same family as "a control MUST fail closed on its own config" and rust's "make the boundary function total, not an assert," on the new axis of *which side of a set-membership test the unmatchable value sits on*. The discriminating test control is a WELL-FORMED exclude beside the malformed one (`/*/secret` denies `/{peer}/secret` but not `/{peer}/public`), or the row cannot tell a working exclusion from a grant that denies everything. Teeth: `core/capability.TestCheckResourceScopeUnmatchableExcludeExcludesEverything` (eval, mutation-verified) + `TestFirstUnmatchableScopePatternDetectsAllForms` (validity, all three forms). The wire-drivable vector `CORE-EXCLUDE-UNMATCHABLE-1` is keystone's per arch's assignment.

---

## PD-2 presented authority: root-not-leaf granter, and the confused-deputy oracle class (E1/E3/F70)

  > **RATIFIED 2026-09-10 — a new authorization ARM must be tested against the base gate it could BYPASS, or the cohort ships the bypass: F67, keystone caught it, and go+rust+py all had it.** PD-2's 0.8.2.17 presented arm said a target-minted credential's *"own four dimensions authorize the sub-dispatch"* while exempting the handler's `peers` scope by name. go implemented `presentedAuthorizes` as a STANDALONE authorizer — a valid presented cap `return`s authorized at `core/protocol/outbound_authz.go:46-50` BEFORE the ambient handler-grant check (`:59-72`) ever runs — i.e. the credential became the whole gate. That is the confused deputy with the ceiling removed: the credential arrives as a caller-supplied param (the scaffold's `dispatch-outbound`), so a caller holding any `T→P` cap steers ANY handler on P past its own grant. **All three ground-up impls implemented the identical bypass** (rust `connection.rs:3545-3557`, py `peer.py:3635-3650`), two with design prose defending it — a spec-licensed defect the whole cohort took. `entity-core-keystone` caught it by reconciling the AUTHORITY MODEL (§3.6b Level-1/Level-2), not the arm's prose; 0.8.2.19 (`4242b18`, E1) fixed it: **the handler grant is the gate on all four dimensions (§6.8); a valid target-minted credential relaxes Dimension 4 (peers) ONLY.** The D1 root-granter reading in the note above STANDS; what was wrong is `presentedAuthorizes` authorizing *alone* — "the leaf granter is then used only for PR-8 canonicalization in the coverage step" described the bypass, now corrected. **Three enforcement points, each a discipline we already held, unapplied: (1)** when you add an authorization ARM (a second way to authorize a dispatch), the mandatory teeth are the COMPOSE-vs-BYPASS discriminator — a case where the new arm's credential is VALID but the base gate (the handler grant) does NOT cover; assert REFUSE (compose), because the bypass form authorizes it. go's probe and unit test had only {credential+covering-grant → succeed} and {no-credential → refuse}, the exact two vectors that cannot see a bypass (arch's F63; and verbatim our own "both arms or it does not discriminate" / "the arm you do not exercise ships wrong" / "carry the teeth" family, now on the multi-authority-composition axis). **(2)** a two-half positive MUST ("the decision is made ON X, never on Y") is not satisfied by answering the negative half — §6.8's "made on the executing handler's grant" is unconditional; go answered only "a credential isn't the propagated caller_cap" and never gated on the handler grant. When a ruling touches a § we implement an adjacent arm against (we implement the ambient arm against §6.8), OPEN that § and reconcile — over-broad arm prose ("its own four dimensions authorize") reads as licensing, which is a spec-issue to ROUTE, not implement from. **(3)** N-way convergence on an authorization arm is NOT validation when the shared reading came from one spec sentence — three impls agreeing on an over-broad clause is cohort-consistency (ADR-0012), and here it MASKED the hole; report `2026-09-09-e`'s "both arms converged" was convergence on the bypass. Do not claim a PD-2 arm converged without the confused-deputy discriminator in the drive. Sweep-method corollary (arch's L23 self-diagnosis, adopt it): a pre-fold/impl sweep keyed on the rule's VOCABULARY (`PD-2`, `presented authority`, `sub-dispatch`) misses homes that state the rule in other words (§6.8 "the executing handler's grant"); paraphrase the SUBJECT with none of its own vocabulary ("what decides whether an outbound sub-dispatch is allowed") and search THAT — if you can't write the paraphrase you haven't found the subject. Owed: the E1 rewrite + the discriminator vector + the 3-way re-drive (recorded in the cohort-wide confused-deputy audit and its handoff).
  > **APPLIED 2026-09-10 (b) — E1 + the unit discriminator landed, and building it earned one sharper enforcement point: a negative SECURITY test can PASS for the wrong reason, so the mutation against the bypass form — not the observation that it refuses — is what proves the discriminator reaches the gate.** The E1 rewrite (`core/protocol/outbound_authz.go` — `presentedAuthorizes` no longer returns authorized; it feeds a `relaxPeers` bit into `capability.CheckPermissionRelaxPeers`, which gates Dims 1-3 on the handler grant unconditionally and relaxes Dim 4 iff a valid target-minted credential covers the target) is structural: there is no code path for the credential to authorize alone, so reintroducing the bypass requires a NEW early return, which the discriminator reddens. The confused-deputy discriminator FIRST passed with a 403 that never reached the outbound gate at all — the relay grant was unsigned, so `VerifyHandlerGrant` refused the handler at grant-load (once `LocalIdentityHash` was wired) BEFORE the sub-dispatch. "Refused" is the expected outcome of a negative authz test, so an *upstream* refusal is indistinguishable from the refusal under test — the exact shape by which F67's blind vectors passed. **Enforcement (a sharpening of carry-the-teeth for negative authz tests, already covered by the compose-vs-bypass rule above; recorded because it bit while applying that very rule): a negative authorization test is not done when it refuses — it is done when the mutation that REMOVES the protection reddens it. Mutation-verify in both directions (restore-the-bypass reddens the confused-deputy test; neuter-the-relaxation reddens the peers-relaxation control), so the two are pinned in opposite directions and neither can pass vacuously.** No novel discipline (the compose-vs-bypass discriminator is enforcement point (1) above; this is its per-negative-test corollary). The general oracle-class defense — *an authorization arm is not conformance-testable until its bypass discriminator is in the oracle; a gate with N authority sources needs N such vectors* — is written up in `docs/reviews/2026-09-10-b-pd2-e1-implementation-and-the-confused-deputy-oracle-class.md` §3. Still owed: the WIRE discriminator (needs arch's `dispatch-outbound` scaffold contract so all three oracles carry one identical vector — session-b review §4), E4, E3, and the 3-way drive with the discriminator in the set.
  > **APPLIED 2026-09-10 (c) — E3 + E4 landed to cohort parity, and E3 was a LIVE over-acceptance go's own E1 close-out walked past: the enforcement is enumerate the ROOT-GRANTER SHAPES a target-minted relaxation accepts, because the shape the discriminator does not exercise is the one that over-accepts.** go's E1 discriminator exercised a *single-sig* target-minted credential (confused-deputy + relaxation control) but NOT a multi-sig-rooted one — and `presentedAuthorizes` called `VerifyChain(cap, included, targetPeer)`, so a K-of-N multi-sig ROOT that merely INCLUDES the target as one signer landed in `verifyRootGranter`'s M6 "frame peer among signers" branch and relaxed Dimension 4. A K-of-2 credential where the target is one of two signers was accepted as "target-minted." **This was LIVE in go, rust, and py simultaneously** — the cross-impl drive (rust + py) found it; go's own tests were green across it, and go's handoff had framed E3 as *"audit `ResolveGranterPeerID`/`VerifyChain` root handling; confirm fail-closed"* — a verification framing that presumed a no-op. It was a fix. 0.8.2.19 makes it fail-closed: a multi-sig root is not "minted BY the target peer" (D1). Fixed at the GATE, not in M6 (M6 is correct for a peer participating in its own group root; the over-acceptance is only in reading a group root as *target-minted*): `core/protocol/outbound_authz.go` rejects a multi-sig chain root in the presented arm; teeth `TestPD2_E3_MultiSigRootCredentialDoesNotRelax` (a K-of-2 root both-signed so `VerifyChain` accepts it → the `IsMulti` gate refuses; mutation reddens with a 200 — which also proves it reaches the gate, not refused upstream). **Two enforcement points, both re-applications of standing disciplines on a new axis (no novel discipline; recorded per the close-out floor): (1)** the arm-you-do-not-exercise, on the *root-granter-shape* axis — when you test an authority-relaxation predicate, enumerate the root-granter shapes it accepts/rejects (single-sig-target, multi-sig-including-target, multi-sig-excluding-target, foreign-single-sig) and exercise each; the fail-closed obligation differs per shape and the skipped shape over-accepts. **(2)** a deferred delta of a *security* ruling is a presumed defect until DRIVEN — "audit and confirm fail-closed" is the framing that ships the live one; the cross-impl drive is the true signal (verbatim this repo's standing rule, here on go's own deferred delta). E4/F64 (EXECUTE_RESPONSE included-ingestion) landed the same session — enumerated the response reception surfaces (keepalive/wire_event/dispatch-reject consume no `included`; `decodeExecuteResponse` + `connectionDispatcher.Execute` do) and ingested at the two that decode a wire response with auth material; teeth `TestDecodeExecuteResponse_IngestsIncludedSignatures`, mutation `left: None`. Reconciliation and the open arch items were routed upstream.
  > **APPLIED 2026-09-10 (d) — the E1/E3 WIRE discriminators landed (F63 + E3), closing the "owed" wire vectors from (b): an in-process compose-vs-bypass discriminator, even mutation-verified, is NOT cross-impl evidence until the SCAFFOLD grant is shaped so the discriminator is constructible on the wire — a wide scaffold grant makes the compose and bypass readings agree for every input, which is precisely how the F67 bypass passed two green wire rows cohort-wide (no new discipline — this is arch's §7a.1 ⛔ generalization "a gate admitting N authority sources needs N discriminators, and the scaffold must make them constructible," applied and confirmed).** go carried `TestPD2_ConfusedDeputy…` and `TestPD2_E3_MultiSigRootCredentialDoesNotRelax` (both mutation-verified) for the whole arc while the WIRE evidence did not and COULD not exist: the `system/validate/dispatch-outbound` scaffold ran the WIDE default self-grant (`/*/*`, ops `*`), so `dispatch_outbound_reentry` (all-sources-agree→allow) and `dispatch_outbound_ambient_refused` (no-source→refuse) were the only two rows, and both are blind to a bypass. Landed: (1) `ext/conformance/handler.go` `DispatchOutboundHandler.Manifest().InternalScope` is NARROW (echo only, §7a.1 ⛔) — the enabler; teeth `TestDispatchOutboundManifestGrantIsNarrow` (mutation: drop InternalScope → wide default → reddens). (2) `origination.go` `dispatch_outbound_narrow_grant_refuses_out_of_scope` — the F63 wire discriminator, **self-validating**: it drives BOTH arms on ONE target-minted credential — the in-scope op (echo) must return 200 + exactly one reentry (proving the credential is valid+covering, so the out-of-scope refusal is attributable to the narrow grant, not a bad credential — the built-in form of "a negative authz test can pass for the wrong reason", 0.8.2.19 (b)). (3) §7a.1 plural carrier (`reentry_granters`/`reentry_cap_signatures` arrays; all-or-none; partial→400) across the handler + all three oracle producers; teeth `TestDispatchOutboundPartialTripleRejected` + `…AmbientProceeds`. (4) `dispatch_outbound_multisig_root_refused` — the E3 K-of-2 wire vector the singular carrier could not express. **Both wire vectors mutation-verified IN BOTH DIRECTIONS ON THE WIRE, not just in-process** (restore the pre-E1 bypass → only F63 reddens with `BYPASS`; neuter `IsMulti()` → only E3 reddens with `over-acceptance … outer 200 inner 200`); the full gate is a true `PASS 0..4 exit 0` on free ports at the commit, 0 scored FAILs. §7a.2a **ratified shape (a) in-band params** (go's call; cohort already implements it). **Enforcement (re-application, on the wire axis): an authorization discriminator's CONFORMANCE value is zero until it is driven over the wire against a scaffold whose grant is narrow enough for the two readings to diverge — an in-process mutation test proves YOUR gate, never the cohort's; a wide scaffold grant is itself the ⛔ non-conformance, and the wire check FAILs it (message names both causes so a wide-grant peer is not mislabeled a code bypass).** Cross-impl sequencing this creates: rust+py owe the ⛔ narrow grant + plural carrier before the 3-way drive is valid; go built the portable oracle (both vectors run against any `--validate` peer, no oracle change) but has NOT driven them 3-way yet — do not read a green/absent 3-way that does not exist. Reconciliation, the §7a.2a ratification and the sequencing were routed upstream.
  > **APPLIED 2026-09-10 (e) — F70: the E3 wire vector was DENY-ONLY and gained its own positive control (arch's §2.4b, keystone's option (b)); no novel discipline — it re-applied carry-the-teeth + mutation-both-directions — but it earned one candidate: a bare `§X` in a check's `Declare` string binds to the NEAREST PRECEDING doc name, so citing a guide section after a protocol citation mints a phantom `ENTITY-CORE-PROTOCOL §X` → `missing-section` → PARTIAL → pass 0b RED (self-inflicted, cost a gate cycle this session).** keystone filed and arch re-verified at the line that `dispatch_outbound_multisig_root_refused` asserted only a refusal (`!(200/200)`, `hits==0`, 403 shape) with its antecedent — *"even though `VerifyChain` accepts the root"* — stated in the declaration and established NOWHERE: if `mintMultiSigReentryCap` produced a credential invalid for any unrelated reason (malformed granter, wrong-bytes signature, grantee mismatch, non-covering resource), every conformant peer refuses it for THAT reason, `hits`=0, outer=403, and the check reports PASS cohort-wide having measured nothing about E3 — a driving-side fault wearing a green three-way. This is §2.4b (a deny-only check MUST establish its own antecedent), §2.4a's mirror: §2.4a scores a correct peer badly (a red gets investigated), §2.4b scores EVERY peer well for the wrong reason (the more impls agree, the more confident the wrong conclusion). Fix per the ruling (option (b), the wire differential; option (a) — an in-process `VerifyChain` assert — accepted as a cheap FLOOR beneath the control, refused AS the control: your construction validated by your verifier catches a typo, not a shared misreading): `SendDispatchOutboundE3MultiSig` now drives TWO presented sends over the same echo op/target/scope through the existing `sendDispatchOutboundPresented` — **single-sig target-minted first as the positive control** (MUST succeed 200/200, reentry `hits`→1), then the K-of-2 multi-sig over the identical request, **granter form the ONLY variable** (`mintReentryCapForOps` and `mintMultiSigReentryCap` are byte-parallel except `Granter`). The check FAILs if the control does not succeed (antecedent not established → the refusal is unattributable), FAILs on over-acceptance (`hits` 1→2, both succeed), carries-the-teeth (`hitsAfterMultiSig` must stay at the control's 1), else PASS on either refusal shape / WARN on an unexpected one. Mutation-verified ON THE WIRE: neuter `IsMulti()` → E3 reddens on the over-acceptance branch *while the single-sig control passes* (so the red is attributable — exactly what §2.4b buys) and **only** E3 reddens (F63 stays green); the mechanical tell arch named — grep declarations for *"even though" / "while" / "despite"* and ask which arm establishes the clause — now finds the E3 row's antecedent established by its own single-sig arm. Enforcement for the candidate: when a `Declare` string cites a guide section by bare `§number`, qualify it with the doc name (`GUIDE-CONFORMANCE §2.4b`) OR state the rule in words without a `§` — never leave a bare `§X` downstream of a different doc's citation, and after touching any `Declare` run `go run ./cmd/conformance-register -check` to a true exit before the gate (the trap is invisible to `go test`/`go vet`; only pass 0b sees it). `origination.go` `dispatch_outbound_multisig_root_refused` + `conformance_handlers.go` `e3Outcome`/`SendDispatchOutboundE3MultiSig`; the in-process `TestPD2_E3_MultiSigRootCredentialDoesNotRelax` stays as the option-(a) floor. Full gate a true `PASS 0..4 exit 0` on free ports @ this commit. Reconciliation to arch (discharging §2 of the previous round) and the relay of arch's §4 to rust+py were both routed upstream.
  > **AMENDED same session — arch caught that this fix DISCHARGED the §2.4b grep-tell by DELETING the antecedent instead of ADDING the control, and amended §2.4b (arch `2c941a6`): a declaration satisfies §2.4b only if it KEEPS the antecedent AND names the arm that establishes it.** The first cut of the fix rewrote the `Declare` from *"MUST NOT relax Dimension 4, even though `VerifyChain` accepts the root"* to a bare description of the pairing — check conformant, control real — but arch's own mechanical tell (grep declarations for *"even though" / "while" / "despite"*) then no longer found this row, so a seat could clear the tell by deleting the clause rather than building the control. **A rule's first real application is the first measurement of it** (arch's framing): §2.4b as shipped 2026-09-10 was defeatable by its own tell. The amended rule, now in GUIDE-CONFORMANCE and re-applied here: the E3 `Declare` keeps *"even though `VerifyChain` accepts the root"* AND states *"that antecedent … is ESTABLISHED, not merely asserted, by the single-sig target-minted positive control … this row names the arm that does"* — the grep tell finds the clause, and the clause names its establishing arm. Enforcement: when you write or edit a deny-only check's declaration, keep the *"even though / while / despite"* antecedent clause in the prose (do not sanitize it out) AND, in the same declaration, name the positive-control arm that establishes it; a declaration a `git grep 'even though\|while\|despite'` cannot find is not §2.4b-conformant no matter how good the control is. Applied at `<this commit>` (`origination.go` `dispatch_outbound_multisig_root_refused`), no logic change (the check body is unchanged; only the declaration prose), gate re-run to a true `PASS 0..4 exit 0`, register still matches baseline. (arch's second finding — a bare `§X` binding to the wrong DOCUMENT is the sibling of a citation resolving to the wrong SECTION, invisible to every gate one level up — is filed by arch as an arch-tools candidate, not go's to build.)
  > **DISCHARGED + a harness bite, 2026-09-09 (b): the 3-way drive ran (go↔rust↔py), PD-2 converged on the root reading at all three — AND it caught a harness defect that is the "a shared verification harness inherits the PRODUCER's shape" family (B4 federation-publish) on the conformance-CHECK axis.** go's `dispatch_outbound_ambient_refused` check understood only go's OWN scaffold result shape — the ambient Dimension-4 refusal WRAPPED as outer 200 + inner 403 (go, rust) — and wrongly SKIPped py, which RELAYS the same refusal as the outer status (403 capability_denied). A conformant peer scored "unmeasured" because the check read the authoring seat's shape as the only shape. **The rule: a cross-impl conformance CHECK for a scaffold whose result shape the spec does not pin MUST enumerate and score every shape the cohort emits — not only the authoring seat's — or it mis-SKIPs/mis-FAILs a conformant sibling; the cross-impl drive is what exposes it, a go-on-go run never can (it only ever sees go's shape).** Enforcement: `dispatch_outbound_ambient_refused` now passes on outer-403-capability_denied (relayed) OR outer-200+inner-403 (wrapped), and SKIPs only a genuine outer-400 param-validation refusal (`conformance_handlers.go`/`origination.go`, `2243a50`); the unpinned scaffold shape is routed to the cohort (report `2026-09-09-e` §2) to pin one. Re-application of the producer-shape-leniency family + "the cross-impl drive is the true signal" — recorded per the close-out floor; no novel discipline. (The register `ambiguous_resource`-vs-`path_required` split this cycle re-applied D12 "read the explicit spec section, don't follow the sibling's count" — §3237 explicitly pins `ambiguous_resource`, so go kept it and routed the §3237-vs-§3.3 contradiction rather than flipping to py's `path_required`; spec-issue `2026-09-09-b`. Also no novel discipline.)

---

## A hash-determining rule we already implement once is the canonical source — read our own tree

- **A hash-determining rule we already implement ONCE is the canonical source — read our own tree before reaching for a stdlib or an external standard, and never cite the external one as authority when our own code answers it (ratified 2026-08-18 (g), and it bit for MONTHS).** `ext/revision/globMatch` was written at v0.8.0 on Go's `path.Match` — a **segment-scoped `*` that does not cross `/`** — and then grew a `**` token to recover the crossing behavior. But our canonical path-glob rule is `ENTITY-CORE-PROTOCOL` §5.4 `matches_pattern`, and `core/capability/check.go:MatchesPattern` + `ext/subscription/engine.go:matchPattern` have BOTH used it since v0.8.0: there `*` is a **subtree wildcard that crosses `/`** (`prefix/*` → `HasPrefix`), and `/` is special only in the leading `/*/` peer form. So `system/revision/*` already reaches any depth and the whole `**` apparatus was buying back what §5.4's `*` gave for free. **Two things made it invisible and both are the discipline:** (1) the matchers live in different packages and **nothing compared them**, so a hash-determining concept had two contradictory implementations — `*` crossing `/` in capability/subscription, not crossing in revision — which is a version-hash fork by configuration waiting to happen; (2) when the operator challenged it I argued **bash / gitignore / `path.Match` semantics** instead of opening our own §5.4 matcher, which — once read — showed the operator was right and the token was never ours. **The rule, both halves: (a)** for "what is *our* rule for X," the canonical source is our own spec + the existing implementation of X in this tree, checked FIRST; an external convention informs but never *defines*, and citing it as authority when `git grep` finds our own rule is the anti-pattern (D12, read canonical sources — applied to our own code, not just the spec). **(b)** a hash-determining concept (a glob, an encoder, a canonicalizer, a path resolver) implemented in more than one place MUST either share the implementation or carry a cross-implementation consistency test with a deliberate, named divergence — two silently-diverging implementations of a hash-determining rule is a DAG fork nobody sees until a peer does. Enforcement: the revision matcher is now §5.4's four forms plus one *named* addition (`*<literal>` suffix, §2.4 form 3), `glob_test.go` pins the REV-GLOB-* vectors, and `auto_version.exclude_pattern_four_forms_enforced` measures the write-time `**` rejection three ways on the wire. Before adding a matcher/encoder/canonicalizer, `git grep` for an existing one and diff the semantics; a divergence you did not deliberately choose is a bug you have not noticed yet.
  > **Broadened 2026-08-18 (r), earned by a third bite — the trap is NOT unique to hash-determining rules.** `ext/registry`'s `name_format_dispatch` matcher (§4.1a) was on `path.Match` since v0.8.0 — the *same* `path.Match` stdlib-semantics mismatch as the revision `globMatch` and the §4.6 `type_pattern` matcher — but a dispatch filter is a **resolution-routing** concept, not hash-determining, so (g)'s "hash-determining concept" qualifier would have skipped it in a proactive sweep. It hid until read at the call site. Arch ruled it closed at [REGISTRY 1.13] (`*`-only, every other byte literal incl. `/`, no invalid pattern), landed at `08684b2` as `matchDispatchName` + `REG-DISPATCH-GRAMMAR-1`. **The correction: (g)'s enforcement — `git grep` for an existing matcher and diff the semantics before reaching for a stdlib glob — applies to ANY matcher/predicate for a spec-defined field, hash-determining or not.** That grep is what surfaced the FOURTH matcher, `name_constraints` (§6a.9), still on `path.Match` and its grammar unruled — routed as a deliberate, named divergence (spec-issue `2026-08-18-e`, call site commented), not converged unilaterally, per the divergence rule. **No novel discipline earned** — the route-don't-ship call (arch ruled, then I landed) re-applied the divergence rule; the wire check honestly under-claiming the `/`-crossing row (unbindable per §6.3, so pinned in-tree not on the wire) re-applied ADR-0012 don't-overclaim. The only earned change is dropping "hash-determining" from (g)'s scope.
  > **CLOSED 2026-08-19 (a): `name_constraints` is ruled + landed, and the divergence-route paid off.** Arch ruled it onto §4's ONE matcher at [REGISTRY 1.15] (`c984f93`) — confirming spec-issue `2026-08-18-e`'s "most likely" reading — and go landed it at `fbaf838`: `name_constraints` now calls the SAME exported `registry.MatchName` as dispatch (shared, not a second matcher — the one-matcher ruling made D1 of (g)/(r) literal), and the `path.Match err→500` arm is deleted as unreachable. The §4.1 step 2 *filter* was ruled the same round at [1.14] (`86643f8`) — confirming spec-issue `2026-08-19-a`'s security argument — and go deleted the `any` guard so an unmatched name narrows to empty → `chain_exhausted` (teeth: `ext/registry/dispatch_filter_test.go`, RED against the reintroduced guard). **The whole worklist re-applied existing disciplines and earned no new one** (per the close-out floor, recorded as such): one-matcher = share-don't-duplicate (g/r); the `/`-row pinned in-tree = §6.3-unbindable (the dispatch-grammar disposition, now also filed as spec-issue `2026-08-19-b` for §11.1 to mark both `/`-rows in-tree-only); the deferred filter wire-vector = the deceptive-green rule below. Cross-impl on the new `name_constraints_grammar` vector: **go + py PASS (32/32), rust FAIL row 1** (`a?c` admits `abc` — rust still `?`-as-wildcard, the divergence 1.15 closes; arch had not measured rust) — `docs/validation/reports/2026-08-19-*`.


---

## An included-map entry resolved by hash for an authority decision must have its key bound to its recomputed content hash (identity forgery)

- **An entity resolved from a wire-supplied `included` map BY HASH for an authority decision MUST have its map key bound to its recomputed content hash at the trust boundary — self-consistency (`Validate`) is NOT that binding, and skipping it is a capability/IDENTITY FORGERY, not a robustness nit (candidate, first bite 2026-09-13, core-rust routed it and go confirmed it LIVE by drive).** The `included` map is keyed by wire hashes; `VerifyRequest` (author), `VerifyChain` (root granter / per-link signer / grantee), and `CheckCreatorAuthority` (writer) all read `included[h]` and trust that the entity there IS `h`'s. It is not: `Entity.Validate()` recomputes `hash(type,data)` vs the entity's OWN `content_hash` field (self-consistency), which a substitute passes — it hashes to its own content and is wrong ONLY under the KEY it was filed at; and `content_hash` is a `cbor:"content_hash"` WIRE field, so it is attacker-controllable too. An attacker who knows a victim's identity hash (the **public grantee field** of any cap the victim presents) files their own `system/peer` under the victim's hash; the peer then verifies the attacker's own signature against the attacker's own key while attributing it to the victim — full impersonation, wielding the victim's own cap, no victim key needed (`VerifyRequest` returned `nil` pre-fix — DRIVEN in `core/protocol/included_key_binding_test.go`, not reasoned; rust asked go to drive, per "the cross-impl signal is the true signal / drive don't reason"). **Enforcement: `git grep 'Included\[' core/ ext/` and every `resolve(`/`IncludedResolver` over a wire map that feeds a signature verification or identity resolution — the map MUST pass `entity.VerifyIncludedKeyBinding` (each entry self-consistent AND `key == ContentHash`) BEFORE any such lookup.** Bind it at the boundary, NOT per-call-site (per-site is the fail-open matrix the H1 sweep taught): the receive path (`Envelope.ValidateAll`), `VerifyChain` (the §7a.2a presented-authority arm calls it directly with a merged bundle and relaxes root-trust — bites hardest there), and `VerifyRequest` (author fires before the chain walk; auth-class code because an author-identity forgery is an authentication failure). Teeth mutation-verified PER SITE (each guard neutered reddens exactly its probe), each with a correctly-keyed positive control so the refusal is attributable to the substitution. Fixed `3067ec1`; cohort — rust `0fc01ad`, go here, py unchecked (routed). `verifyRootGranter` was already safe (it re-derives peer_id from the resolved entity and compares to the trusted `localPeerID` — a substitute derives a different id) — which is exactly why the vuln hid: the ONE site that compares against a trusted constant looked like the pattern, and the sites that verify a signature against a resolved-by-hash identity (no trusted-constant comparison) are where it bites.

---

## A presented/delegated "granter = X" test is on the chain ROOT granter, enforced via VerifyChain — not a leaf-granter equality check

- **When a presented/delegated capability must satisfy "granter = X" (PD-2 §5.2, and any presented-authority arm), X is the chain ROOT granter — enforce it via `VerifyChain(cap, included, X)`, NOT a leaf-granter equality check — because a re-attenuated credential's leaf granter is the DELEGATOR, not the minter (candidate, first bite 2026-09-09, the release gate's `rexec_delivered` caught it; go unit suite stayed green).** PD-2's presented arm admits "a capability minted by the target." The single-link reentry cap (root = leaf = target) passes a leaf-granter check, so a leaf check LOOKS right — but a continuation `dispatch_capability` (EXTENSION-CONTINUATION §4.2 case 3) is rooted at the target and re-attenuated down to a leaf granted to this peer, so its leaf granter is the installer, and a leaf-granter==target check REFUSES it → falls to ambient → the whole cross-peer continuation dispatch dies. `VerifyChain` with the target as the local reference already enforces root-granter==target (verifyRootGranter) AND rejects the confused-deputy caller_capability (root ≠ target), so it is the ONE check; the leaf granter is then used only for PR-8 resource canonicalization in the coverage step, and the target is the peers/extract_peer reference. **This bit exactly the way this repo's standing "Go-on-Go passes deceptively; the wire/gate drive is the true signal" predicts:** the full go unit suite was green (no unit exercises a cross-peer re-attenuated presented cap), and only `validate-complete.sh`'s `convergence.rexec_delivered` (A hosts a continuation, sub-dispatches tree:get to B) went red — so **run the gate to a true PASS 0..N exit 0 before believing a new authz gate is correct; a green `go test` cannot see a re-attenuated cross-peer presented cap.** Re-application of the wire-drive rule (no new discipline there); the earned, concrete point is the root-not-leaf granter reading with its enforcement (`VerifyChain(cap, included, target)`), teeth in `core/protocol/outbound_authz.go` + the two-arm `origination` check. Owed onward: the 3-way drive vs rust/py once they land PD-2 (the presented-arm root/leaf reading is a likely cross-impl divergence point — measure it, do not assume convergence).

---

## A rule that decides by who the caller is, instead of by what the token grants, is a rule you will keep patching (core rev 7–12, 2026-10-09 → 2026-10-11)

The seam rule (system/validate/* reachable only for a party the operator named) was built, extended to "every root this peer mints", swept for six doors, gated — and withdrawn by revision 11 and deleted in revision 12: *a token grants what it grants; whoever minted it answers for it.* What survives:

- **For every write a rule causes, ask which token authorizes it.** If the answer is "none" or "it depends on who the caller is", stop and route that before building. go built revisions 4–10 asking whether each mechanism could be built and held on the wire, never whether its writes needed a token.
- **The subset relation makes a child inherit every parent exclude** (`idScopeSubset`). A rule written as token content becomes an obligation on every delegator, forever. Price that before encoding a rule in a token.
- **When a sibling reports one door, enumerate every site of the shape** before answering — then ask whether the doors exist because the rule is wrong.
- **A classification gate makes sure a site has a reason; it does not make the reason true.** The mint gate (`TestEveryMintSiteNamesItsAuthority`) now accepts only a named test that exists, never a sentence.

## Deleting a default means finding every reader of what it fed — and an empty value must not read as an absent one (core rev 14, 2026-10-12)

**Symptom.** Revision 14 deleted the `/*/*` default self-grant. After the deletion the unit suite was green, but
the first gate run failed 56 checks in `history`, `query` and `compute`, and `rexec_delivered` in `convergence`.

**What the default was actually doing.** In go a handler's own grant is read in three ways, and the default had
been answering all three without anyone saying so:

1. **as the authority of a sub-dispatch** the handler makes (`makeLocalExecute`'s L1 check), and as the
   dimensions-1–3 gate of every **outbound** one, even under a presented credential (§5.2 E1,
   `outbound_authz.go`);
2. **as the serve bound** of every handler that declares no `max_scope` (`capability.ServeBound` →
   `CheckCallerPathBounded`). That is what took down `history`, `query` and `compute`;
3. **as a caller capability one handler presents to another.** Subscription delivery presented the *inbox's*
   grant on its `inbox:receive`, which worked only because the inbox held everything.

The find was a grep for each reader, not a reading of each handler: `hctx.ServeBound` / `CheckCallerPath`,
`hctx.Execute(` without `WithCapability`, and `system/capability/grants/` + a pattern used as a presented cap. **My
first serve-bound grep covered one package and missed three.** Grep the whole tree for the reader, never the
neighbourhood you expect it in.

**The fail-open the deletion would have opened.** `CheckCallerPathBounded` reads a **nil** bound as "none
populated" (hand-built test contexts) and applies no ceiling. An empty own grant decodes as nil grants, so a
handler declaring nothing would have served everything its caller's token allows — the opposite of rev 14 §5.
`ServeBound` now never returns nil. Gate: `TestEmptyOwnGrantServesNothing`. **Whenever a control uses nil to
mean "not configured", ask what produces an empty value, and make sure it never travels as nil.**

**The trap to avoid while declaring.** Do not re-create the deleted default under a declared name. The tree
needs a *serve bound* (`max_scope`), not authority. `ext/revision`'s manifest had in fact carried *"the default
self-grant, verbatim"* as a declared entry since 0.8.2.19, which is exactly that trap. The one place go declares
the whole space (`system/continuation`) does it because E1 requires it, says so in the manifest, and is routed
(go `ROUTING-2026-10-12-a-…` §4.1).

## A ruling's list of sites is a lower bound on yours — sweep the class with a check (F159, 2026-10-18)

**Symptom:** the `0.8.3.29` F159 ruling (§5.5 `signature_verifies`: any verifying signature by the named signer
suffices) named four sites. go fixed those four, and the gate was green. The two sibling implementations then counted
nine and seven sites in their own trees, each correct about their own code. A second sweep of go found three more:
`AcceptReentryGrant` (the `authenticate.grant` acceptance and the reentry-grant frame), which is live on the wire; the
library's pre-session `handleAuthenticate`, which also used the verifying signature's unbound `signer` field as the
connecting identity; and the validator's `authenticate_capability_signature` oracle.

**The rule:** a site list in a ruling or a relay is a starting point. When the defect is a *shape*, the sweep is a
check over that shape, not a re-read of the list. Here the check is `TestNoSignatureLoopCommitsToTheFirstCandidate`
(`cmd/internal/hygiene`): an AST scan for a loop over signature candidates that returns on the first one that fails
`Verify`. It fails closed below 20 loops (27 when written). `Envelope.FindSignatureFor`, the first-pick helper, was
deleted rather than left for the next caller.

**The second half — a severity estimate travels worse than a defect.** go reported F159 as intermittent ("about half
the time"), because Go's map iteration order is random. An implementation that iterates `included` in received ECF
key order loses every time to a decoy whose hash sorts first: one packet gives a reliable remote denial. When you
route a defect, say which part of its consequence comes from your own language's runtime.

**The third half — the scan sweeps one spelling of the shape (post-0.8.3.29 F160, 2026-10-19).** Arch named the
initiator's check of the responder's proof (§4.7) as a site. Its signature loop was already any-candidate, and the
scan was green. The defect was one step earlier: `VerifySessionHello` took the **first** included `system/peer` that
derives to the proof's peer_id, then `break`, and judged only that one. Two `system/peer` entities derive to one
peer_id when one carries an extra data member (decoded and ignored), and a signature names exactly one content hash,
so a decoy sorted first ended the handshake. **The scan looks for `if !Verify → return` inside a signature loop. Here
a candidate was selected by another key (the derived identity) before any verify ran, and the scan has no rule for
that.** Fixed at `fa80b4f`; `TestSessionHelloAcceptsAnyDerivingIdentity`. When you sweep F160's class, the question
is *"is anything chosen before the verify?"*, not *"does the verify loop return early?"*

**The fourth half — the shape had a third spelling, and now it has a check (2026-10-20).** `AcceptReentryGrant` took
*the one* `system/capability/token` in `included` and refused a second — chosen by **type**, before anything
verified it — while the frame's root already named the cap by hash. A planted second token ended an honest grant.
Fixed to resolve the cap by the hash the caller names (`AcceptGrant`: the frame's root, or the authenticate's
`grant.token`); `TestF160_ReentryGrantPlantedCapTokenDoesNotDropIt`. **Gate:** `TestNoIncludedLoopChoosesBeforeItVerifies`
(`cmd/internal/hygiene`), over `core/` and `ext/`: a `break` out of a loop over `included` must sit under a
verification, and nothing refuses a second candidate of a kind. Mutation-checked against this fix and against the
pre-`fa80b4f` `VerifySessionHello`; it fails closed below 12 loops (18 when written).

**The fifth half — "any candidate that verifies" was itself one step too wide (DRAFT 3 F170, 2026-10-21).** After
`fa80b4f`, `VerifySessionHello` kept the first candidate that derived the peer_id AND had a verifying signature. A
decoy that also signs the proof satisfies both, so map order picked which entity the session kept — and a session
that keeps the decoy discards every later response, signed under the honest hash. Arch closed it from the
definition: the candidate is **the identity entity**, whose hash is the floor hash of exactly `{public_key,
key_type}`, so at most one per key qualifies. Fixed by `isFloorIdentity` (the construction S-2 step 2 already used on
the responder side). Teeth: `TestSessionHelloKeepsTheDerivedIdentityWhenTheDecoySigns` (guard removed → red on try
1); wire `liveness.session_hello_decoy_identity_initiator_completes`, rebuilt so the decoy signs, sorted before and
after, with a no-decoy control. **Our earlier unit and wire rows both planted a decoy that signed nothing, so neither
could see this** — a decoy row must give the decoy every property except the one the rule turns on.

**The sixth half — the readers of a question, not the callers of a function (repair set §7.12, cut G, 2026-11-10).**
§7.12 rule 2 listed five readers of *"who holds F under Q now"*. go built one walk (`functionHolders`) and moved the five
onto it. py then found a sixth that no seat had listed: ROLE §4.7's recognition walk, which is the same at all three
seats. **A scan found a seventh at go:** v3.8 §12.3's grantee binding (`CheckGranteeBinding`). Both match
`identity-cert` only, so neither can see a handoff. **ROLE's walk hid its controller test in a predicate passed by
name** (`controllerCertPredicate`). A scan keyed on the function that looks up attestations misses it, and so would a
grep for the lookup. **Gate:** `TestNoHolderLookupOutsideTheWalk` (`cmd/internal/hygiene`): `FindAttestationsBy`
lives in the walk; any other function that looks up attestations and names `FunctionController` (directly, or
through a same-file function it references) is the walk or a listed site with its reason. It fails if the walk's own
lookup is not found. Mutation-checked on three plants. **When a ruling defines a set once, sweep for every reader of
the question, including the ones it does not list, and give each unlisted one an entry or a routed ask.**

## An ordered refusal list leaks whatever it checks before authorization (post-0.8.3.30 D, 2026-10-26)

**The shape.** A spec lists an operation's refusals in order, and a check that reads the peer's state comes before
the check that says the caller may act at all. D DRAFT 1 put `expected_hash` before the path check on `tree:put`,
while its own §1 said the path check comes first so an unauthorized caller *"learns nothing about the tree"*. With a
zero hash, a caller who may not write P got `409` when P was bound and `403` when it was not. go's `handlePut` was
already path-first. **D §4's five rows passed under both orders**, so no check would have caught it.

**When you review an ordered list, ask: which of these reads state the caller is not entitled to, and is every such
read after the authorization check?** Then build the input that tells the two orders apart. Here that was the zero
hash on an unwritable path, bound and unbound. If the text contradicts the safe order, hold that row and route the
text (see `CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md` on not gating an unruled discriminator). `keep` got this right:
C's ruled order puts every check that reads only the request before the one that reads the peer.

## A quorum's authority is what verifies, and a hook that resolves state carries the caller's bound (companion DRAFT 10, 2026-11-01)

Two holes in one walk, both live at go until `94124b1`, both found by building item 26 and not by any review of it.

**An index is not a validation.** QUORUM §4.2 reads the live `quorum-update` head out of
`find_attestations_targeting`, and its trust model says every update there was validated on arrival. ATTESTATION's index
holds every attestation bound anywhere, `attestation:create` writes without verifying, and go's `:update` binds before a
signature exists and clears the cache itself. One unsigned update made any key the quorum. **The rule:** a statement is
counted only where it is verified, every time it is read; *"it was checked when it came in"* is a premise to prove, never
to assume. The tell was in our own tests: the historical fixture's comment said it signed K-of-N, and it signed nothing,
so the tests passed *because* of the hole. Gate: `TestCompanionD10_AnUnverifiedQuorumUpdateChangesNothing`; wire row
`convergence.quorum_unsigned_update_changes_nothing`.

**A recursion bound that a hook restarts is not a bound.** QUORUM §5.2 bounds depth and cycles *per
`current_signer_set` invocation*. Item 26 makes the default verifier resolve a signer set, and the walk runs liveness, which
runs the default verifier: each hop started a fresh invocation, so one unsigned `{attesting: Q, supersedes: <Q's update>}`
overflowed the stack and killed the process (a Go stack overflow is fatal, not a panic). **The rule:** any hook that can
reach back into the computation that called it takes the caller's `ctx`, and the bound lives in the `ctx`. *Visited* means
*in progress* (popped on return), or a diamond reads as a cycle and a genuine revocation stops counting. Gate:
`TestCompanionD10_AStatementThatNeedsItsOwnSignerSetTerminates` (its plant kills the test binary); wire row
`convergence.quorum_walk_terminates_on_a_statement_about_its_own_update`, run last because a peer that loops stops
answering.

**Where to look next time:** every place the substrate calls back into an extension that resolves state, which today is
the registered attesting verifier and the signer resolver. The `ctx` parameter is the review question: a hook signature
without one cannot carry the bound.

## Live is not valid, and a link counts only from a counted parent (companion DRAFT 11, 2026-11-02)

The 11-01 entry above fixed one instance of a class. Within a day, the same class turned up four more times in four
shapes, all live at go through `b064d0d`, and three of them sat at authority sites:

1. **The walk judged a link without asking whether its parent was a link.** The 11-01 fix verified each indexed
   `quorum-update` over its predecessor's set, and it started a chain at every update in the index. An unsigned U1
   naming X, then a U2 `{supersedes: U1}` signed by X: U2 verifies over U1's [X], and X owned the quorum in two writes.
   **Forward from the root, and a link counts only if its parent counted.**
2. **The identity-resolved resolver took a live controller cert as the controller.** IDENTITY §3.6's walk keeps
   candidates by `is_attestation_live`, which never checks the statement's own signature (ATTESTATION §4.3, *"Signature
   validation is not part of liveness"*). One unsigned cert made any key a member's controller in every group.
3. **ROLE recognition read liveness and a field**, so two unsigned certs bypassed `identity_required`. Its docstring said
   verification was *"the substrate's job at controller-cert ingestion"*, which is the very premise the 11-01 entry calls
   one to prove.
4. **The binding checker counted live certs**, so one unsigned cert re-bound a grantee whose agent cert had been revoked.

**The rule:** *find the live X* is not *find X*. Every lookup that filters on liveness also verifies the statement as its
`attesting` party's (item 26's default, with the reader's `ctx`), or names where that happens. Every walk counts a link
only from a counted parent. **Enforced, not agreed:** `TestNoLivenessFilterCountsAnUnverifiedStatement`
(`cmd/internal/hygiene`) fails any function outside `ext/attestation` that calls `IsAttestationLive*` without a
verifier, unless a `liveness-only:` comment names where the verification happens (configure: phase 3). It fails closed
below 6 call sites.

**How it was found, which is the reusable part:** a unit row that should have recursed nine deep **passed when it should
have failed**. Instrumented, it went one level deep: the resolver had never verified anything, so it never recursed. The
11-01 tell was a fixture that signed nothing while its comment said it did. **Both were tests passing for the wrong
reason. When a row about depth, cycles or refusal passes on the first try, trace how deep it actually went before you
believe it.**

**Related, also from DRAFT 11:** ATTESTATION §5.3's literal `find_live_head` drops any successor that has a live successor
of its own, so started at the first update (item 30) it answers the entity's set for any chain of three updates. go
walks over *branches with a head* (`headFrom`). Routed: go `-11-02-a` §2.

## A derived write is §6.8 row 1, and the handler that serves the caller checks it (companion DRAFT 13 follow-up, 2026-11-03)

**`hctx.TreeSet` refuses nothing.** It records which capability authorized a write (`selectCapability`): the caller's
if it covers the path, otherwise the handler's own grant. Rev 14 / B-2 took most handlers' grants away, so "the
handler's own grant" is often nothing, and the write still lands. QUORUM's `update` and `publish` bound their event at
`system/quorum/{q}/event/{h}`, a path dispatch never saw, under no authority at all, until `428b73f` (rust G-R34-2
found it by asking, not by a row).

**The fix has three parts, and each one alone is wrong:**

1. **Check the derived path with `hctx.CheckCallerPath`** (caller capability ∩ serve bound), before anything else
   judges the request.
2. **Declare a `max_scope`.** With no grant and no `max_scope`, the serve bound admits nothing and every check refuses
   (rust's first fix: every wire update 403, every in-process row green on a fixture-supplied bound).
3. **The call site decides the row, so the operation comes from the handler the caller INVOKED.** `428b73f` checked
   inside QUORUM with `req.Operation`. IDENTITY's `create_quorum` composes QUORUM in-process with its own context, so
   the check asked for `system/identity:create`, which nobody holds. go's gate went red in five passes. **Every
   in-process row stayed green**: none presented a caller capability *through the composer*. `06dc70d`:
   `quorum.Create(hctx, params, authorize)`, where the serving handler supplies the authorizer and a nil one refuses.

**The test that would have caught it:** drive the composing operation (`identity:create_quorum`) with a real caller
capability and the serve bound read from the real manifest (`capability.ServeBound(h.Manifest().MaxScope, …)`), never
a hand-built one. `TestCreateQuorumChecksTheQuorumPathAsTheCallerInvokedIt`.

**Open, unbuilt:** IDENTITY's other derived writes (`create_attestation`'s tier path, lifecycle events,
`publish_attestation`) are still unchecked. Routed as A-G-03f-2 (go `-11-03-f` §3); do not build it before the ruling.

## A certified key never agreed to anything; a lifecycle event answers to the reader's anchor (companion DRAFT 15, 2026-11-04)

Both of DRAFT 15's holes were in the **landed** IDENTITY text and both had one root: **a quorum certifies any key
without that key signing**. So "Q holds a cert naming h" proves only Q's claim. DRAFT 14 seeded a contact's anchor for
h on exactly that claim (item 54), and a recovery or retirement by Q′ was judged only K-of-N over Q′ (item 55).
Neither a cert nor a chain's root is authority over a key; a chain's root is whichever chain the walk finds, and
anyone can add one.

- **The rule:** the claim *"h's recovery authority is Q"* needs **h's** signature over the publish. A lifecycle
  event by R is applied only where **the reader's own anchor** is R: a contacts entry for the **named** handle (named
  from the target, never found by walking), else `trusts_quorum`. `ext/identity/lifecycle.go`.
- **Where the door actually was at go:** not the controller walk arch asked about (configure counts a recovery only
  under `trusts_quorum`), but **`process_attestation`'s phase-2 side effect**: a retirement revoked the cap for its
  target's key. When a ruling says "check your walk", also check every side effect that acts on the event's target.
  The same row measured it live at rust and py.
- **The tell, at any reader:** a check that compares a statement to its own `attesting` (K-of-N over the event's own
  quorum) and never to something the reader held beforehand.
- **A verification with no attesting-verifier index reads a quorum as a key.** `identity_verify_cert` checked a
  `revocation` through `VerifyAttestationSignature(…, nil, …)`, so no quorum's revocation ever verified as a
  statement; step 3 verified revocations its own way and hid it for months. Item 52's phase 1 on a local revoke is
  what exposed it. Pass the index, or call `attestation.VerifiedAs` with it.
- **§5.1's MUST was not built either:** a retired controller cert was still enumerated live, so configure minted its
  cap again. Enumeration now excludes a cert with a verified retirement by the quorum being configured.

## A grant is found through what the peer granted, never through where it is bound (repair set §7.9, cut E, 2026-11-09)

**The defect, at all three seats.** Configure binds each controller's cap at its slot,
`peer-to-controller/{controller}`, and a later mint binds over it. Binding over a cap revokes nothing, because markers
are the only revocation authority. Both cascades found caps by walking the slots, so each reached only the last cap
per controller. A replaced record's cap was never marked, and that fails open (py's measured escape). go additionally
recomputed "the current record's cap" and compared hashes. With `created_at: 0` that found the current record's caps
only, and it made a revoked cap impossible to mint again.

**What go built (`ext/identity/granted_caps.go`):**

- **The index:** `system/identity/granted-controller-caps/{link_hex | own}/{cap_hex}` binds the cap. The cap names
  its grantee and the path names its link. §6.4 reads it by grantee, and §7.6 item 4 by link, to a fixed point,
  because a marker the cascade writes can end a link (self-rooted: K2 is minted under K1).
- **An index entry keeps its link's chain retained**, released when the entry is marked. Replacing `peer_config`
  ends the replaced record's retention, and a link that no longer resolves reads as revoked (`CheckParentLink`). An
  index that lets the link go therefore over-revokes, and `TestGrantedCaps_NoOverRevocation` asserts the retention.
  Asked of arch as rule 1's missing sentence (go `-09-h` §2.2).
- **Reuse, not a fixed `created_at`, makes re-apply idempotent.** An unmarked cap indexed under the **same** link
  with the same terms is the grant. A new mint takes the current time, and a later one if it would reproduce a marked
  cap or one under another link (*one grant, one link*).

**The general shape:** a slot is where something is bound, not a record of what was issued. A cascade that ends
authority must start from what the peer issued (core §6.2 CAP-4 already obliges a peer to name it), not from the tree
locations that happen to hold the latest one. **Look for it wherever a mint binds over a previous mint at a fixed
path.**

## An existential walk answers "is there a chain" — put the question in its terminate, never ask it of the result (repair set §7.14, cut H, 2026-11-10)

`attestation.WalkAttestingChain` is depth-first and existential: it returns the **first** chain
that reaches its terminate predicate. A caller that walks to *any* quorum and then asks a question
of `chain[len-1]` (*is this the trusted quorum?*) is asking it of one arbitrary chain. Cut H's first
ROLE recognition (`IdentityRecognizesAgentCert`, first form) did exactly that. Every unit row
passed, because each fixture certified the controller under one quorum. On the wire,
`role_stage2_recognize_on_attest_*` went red in pass 7b: its controller is the validator's own key,
which earlier rows certify under many quorums, so the walk ended at whichever was tried first.

- **The rule:** when the answer depends on *where* a chain ends, that condition **is** the
  terminate predicate, and every condition on a link is a filter on `findAuthorizing`. Then the
  walk finds a chain satisfying it whenever one exists.
- **The fixture that hides it** is a key certified once. Drive a key certified under several
  quorums, the wanted one not first. Gate: `TestCutH_ROLERecognizesAKeyCertifiedUnderSeveralQuorums`
  (red three of three against the first form).
- **Second bite, closed (repair set §7.15, cut H-6, 2026-11-10):** identity_verify_cert's own step 5
  walked to any quorum and verified each link *after* the walk, so a first chain failing step 3 or
  4a refused a cert another chain would verify. Ruled existential over **verified** links:
  `identityFindAuthorizing` now keeps a candidate only where `identity_verify_link` passes, and the
  post-walk loop is gone. Two shapes of one rule, so it is ratified for this repo:
  **a condition on a link is a filter on `findAuthorizing`, never a check on the chain the walk
  returned.** Gates: the ROLE row above, and `TestCutH6_ACertWithAGoodRoadVerifiesWhicheverRoadIsTriedFirst`
  plus wire `identity_r83_a_cert_verifies_when_the_road_tried_first_is_revoked` (red against the
  first-chain build, in exactly the one order). A fixture that never revokes the road that sorts first hides it, so
  the wire rows read the two certs' `content_hash` order and name the order each drives.

## A walk asks the verifier, never a list of the verifier's checks (repair set §7.15, cut H-6, 2026-11-10)

§7.7 ruled that a *link* is checked by what `identity_verify_link` omits, so a step added to the
verifier reaches every link. The holders walk (§7.12 rule 1) was left out: it listed what it kept
(admissible, live, not ended), so §3.6 step 3 and step 4a never reached it. The anchor's revocation
of a handoff left the new key holding controller, while every cert that key signed failed as
revoked. **Wherever a predicate re-states some of the verifier's checks, ask what it omits, and
whether that omission is deliberate.** The one deliberate omission is `identity_anchor_for`'s
certified check (`holderRead.ended == false`): step 3 asks it, so it cannot ask step 3.

- **The resolver cannot call `identity_verify_link`.** It runs inside a quorum resolution whose
  recursion bound rides `ctx` (DRAFT 11 item 29), and the verifier takes no `ctx`. Its K-of-N
  checks would start an unbounded resolution. The resolver's read (`holderRead.ctxOnly`) runs step
  3 (`revokedUnderRead`) and step 4a (`confinementRefusesRead`) under its `ctx` and `as_of`
  instead, threading the read through the certified check (`*Read` variants in `lifecycle.go`).
  **When you add a step to `identity_verify_link`, add its `ctx` form to the resolver's read, or
  say why it does not apply there.** Routed to the spec's authors as a reading. Gate: wire
  `identity_resolved_the_anchors_revocation_of_the_handoff_resolves_the_rotated_key`.
- **Fixture trap, hit while writing the step 4a row:** a key Q certifies as a top-level *internal*
  controller is in §9.2's set **and** holds controller through its own root, so "a handoff to it
  moves nothing" cannot be observed. Use a **sub-controller's** key (Q → M internal, M → S): it is
  confined and holds nothing on its own. Gate: `TestCutH6_AHandoffToAConfinedKeyMovesNothing`.

## A walk that stops at "attesting is a quorum" also stops at the statement that ended the key (repair set, after cut H, 2026-11-10) — CANDIDATE

**Symptom:** after Q retires controller C, an agent cert signed by C's key still verifies, and ROLE
recognizes its agent. Every seat's gate was green, because no row had a retired key sign anything
afterwards.

**Mechanism:** step 5's walk (`identityFindAuthorizing`) filters candidates by *verified* and *not
ended*, then terminates on *attesting is a quorum*. Q's retirement of C targets C's key, verifies as
Q's K-of-N statement, and nothing ends it, so it is kept, and its `attesting` is Q. The walk returns
`[agent cert, retirement]`: the statement that ended the key becomes the key's authority.

**The rule (proposed, not yet ruled):** every link of the walk must confer a function on its
`attested`: a cert, or a handoff or recovery that inherits one. A retirement confers none
(`IdentityConfersFunction` already says so). The proposed wire row is
`role_recognition_refuses_an_agent_a_retired_controller_signs`. It failed at two of the three seats
before the fix, and it passes with the one-predicate change.

**The general shape:** a filter that lists the statements to *exclude* (ended, refused) is open to
every kind it did not think of. Ask what a link must *be*, not only what it must not be. This is the
first time this has bitten us, so it is a candidate. If it bites again in another shape, ratify it.

## A third-party mint is judged at its granter, from what that peer holds (ROLE track, 2026-11-11)

Built from core post-0.8.3.33-A DRAFT 1 item 1. A presented link carrying `minted_under` is no longer refused outright.

- **The chain step** (`mintedUnderShape`, `core/capability/delegation.go`) admits it only as a third-party mint at
  its granter. Its grantee resolves from `included` and is not this peer: stored authority is still never presented.
  Its granter is this peer (`verifyRootGranter`). An unresolvable grantee is refused, because it might be this peer.
- **Dispatch then calls `MintedUnderLinks`** against the **durable** store, never the request overlay. A
  `minted_under` capability the caller carries in `included` is not held, so a forged or replayed one buys nothing.
  The links that walk reaches join the validity step and then the revocation step, under one depth budget.
- **Every road that verifies a presented chain must call it.** Today that is the wire entry (`execute.go`) and the
  stored-capability road (`storedCapabilityStanding`). A new road that runs `VerifyChain` alone admits a third-party
  mint without its `minted_under` check.
- **A mint at a caller's request retains the caller's chain under the mint's own binding** (`BeginBoundRetention` +
  `KeepCapability`, as `register` does). Unbinding the mint ends the retention. A mint whose `minted_under` is no
  longer held is then `capability_denied`, not `capability_revoked`. Revoke first, then unbind, as every ROLE path
  now does.

## A bound on a mint lives where the key signs, or on every road to it (AUDIT-2026-11-12-a, F-1) — CANDIDATE

**Symptom:** a mint site is bounded and its test is green, but a second operation reaches the same site with its own
caller-chosen input and mints unbounded. G-A5 bounded the continuation result `deliver_token` at **install**. `resume`
(§3.7) carries its own `deliver_to` to the same `mintDeliverToken`, and nothing bounded it: a resumer holding
`resume` and its own inbox had the peer mint and deliver into `system/inbox/victim`. The token's grant is any handler
× any operation on one path, not only `receive`.

**Why review missed it:** go's `-12-f` §4 answered *"what bounds this mint?"* by reading the install road. A mint
site's bound is a property of **every road into it**, and the mint-site gate counts per **file**, so a new road never
moves it.

**Rule:** when you bound a mint, list every caller of the minting function (`grep` its name and every `With…` option
that feeds it), and bound each road, or move the bound into the function itself, with the cause passed in. The
second is the only form a gate can check. **Gate:** `TestGA5_ResumeDeliverToBeyondTheResumerIsRefused`. The
enforcement point that would make this a ratified discipline is a single mint door (audit §8, G-1). Until then it is
a candidate.

**Related anti-pattern, a gate whose records are claims:** `TestEveryMintSiteNamesItsAuthority` stayed green while
naming a configure test for the `request` site, marking a built bound as owed, and calling a caller-driven mint the
peer's own wiring. A gate field that nothing re-derives is prose.

## A root is honored only while its issuer holds the record — and the roads that sign outside an operation write none (core -K, 2026-11-17)

**Symptom:** a token this peer's key signed answers `403 capability_denied` although its signature, chain and grantee
all verify. Or a revoked root answers `capability_denied` where `capability_revoked` was expected.

**The rule (-K K2/K3).** Every presentable root this peer signs is recorded at `system/capability/issued/{hex(h)}` → `h`
before it leaves (`capability.RecordIssuance`, or `HandlerContext.RecordIssuance` inside a handler). Every chain check
made against the local peer also calls `capability.IssuedHere`, which reads the DURABLE tree, never the request
overlay. Gates: `TestEveryRootMintSiteWritesItsIssuanceRecord` (the mint inventory names where each root's record is
written) and `TestEveryLocalChainCheckReadsTheIssuanceRecord`.

**What bit while building it:**
- **"Never presented" was wrong.** -K excluded handler grants, but `ext/network`'s self-execute presents one, so
  `maintain-peer` answered `403`. Go by the subject rule ("would honor if presented"), never by a list beside it.
- **Anything that unbinds the record changes a revoked root's code.** The record check sits in the chain step, which
  runs before revocation. Revoke's index housekeeping unbound whatever path the capability index held for the token,
  and the index had recorded the issuance path. `recordCapBinding` now skips `capability.IsIssuancePath`.
- **Off-protocol signing writes no record.** Tests that hand-sign a token with a peer's key, an SDK minting with an
  embedded peer's key, and the validator's multisig controls (which load the peer's on-disk key) all produce roots
  nobody recorded. The act that signs records: `RecordIssuance` in-process, or the owner's `tree:put` at
  `IssuancePathFor(h)` over the wire. Test helpers: `recordLocalRoots` (`core/protocol`), `DeliveryChain.RecordAt`
  (validator).
- **A reuse path must re-check the record.** The handshake's cached `minted_capability`, and IDENTITY's re-apply of
  an existing controller cap, are handed back only while the record is held. Otherwise the reuse hands out a token
  this peer refuses.

**DRAFT 2 (2026-11-19).**
- **The record check yields to a held marker.** Without that, *any* drop of a revoked root's record (eviction, the
  sweep, loss, not only revoke's housekeeping) turned `capability_revoked` into `capability_denied`. `IssuedHere`
  returns `ErrCapabilityRevoked` when a link carries a marker in the durable tree, and every caller maps the error with
  `errors.Is`, never a fixed `"capability_denied"`. Teeth: `TestKAMarkedRootAnswersRevokedWhetherOrNotItsRecordIsHeld`
  (`core/protocol`), `TestKDAMarkedRootWithItsRecordDroppedAnswersRevoked` (interop); both RED with the pin removed.
- **Records end.** `capability.SweepIssuanceRecords` drops records of roots expired past `expires_at + S`, at boot and
  every `peer.IssuanceSweepInterval`. A root with no `expires_at` keeps its record. Equal fields are one root with one
  record, so a drop ends every holder's presentation. The sweep drops only expired roots, so that ends nothing live.
- **A shortened listing is an absence.** Tree listing, snapshot, extract and `BuildTrieForPrefix` read through
  `store.ListChecked`, so a store read that stops partway answers `500 storage_error`. The other ~130 `List` callers
  have not moved yet (workbench-go K-3).

## A consumer of a tree event judges the writer the event carries, resolved when the write was made (binding-admission §16.1, 2026-11-23) — CANDIDATE

- **The hole:** the local-files reverse write read a blob from the store because a tree write named its hash, and
  wrote the bytes to disk. Every request-shaped road already admitted a named hash for the principal
  (`admitContentBlob`, `content.Readable`). The event-driven road had no principal at all, so it admitted everything.
  The sibling seats had the same shape (arch `-23-a` §2.1): a road ruled for one entry point and not enumerated for
  the asynchronous one.
- **The rule:** a consumer that acts on a tree-change event on someone's behalf asks
  `MutationContext.PrincipalMay` and `Supplied`. It never asks its own context, and never the store's contents. Both
  are set by `HandlerContext.mutationContext` on every `TreeSet`. `PrincipalMay` is resolved at write time, because
  the request's view (R-1 overlay, granter frame) is gone by the time the event is read. **A nil context or a nil
  `PrincipalMay` admits nothing.** The writes that build a `MutationContext` by hand (`ext/compute` reactive-eval,
  watchers) therefore admit nothing at such a consumer, which is the fail-closed answer.
- **Gate:** `TestReverseWrite_ABlobTheWriterCannotReadLeavesTheDiskUnchanged` (`ext/localfiles`), through core's
  `TreeSet`. Other event consumers that read entities a write names (history, subscription, publishers) have **not**
  been swept for this shape.

## A delegated link names its patterns in its own granter's frame, so "rooted here" does not mean "covers here" (2026-11-24) — CANDIDATE

The subscribe-time check proved a deliver token was rooted at this peer, and read the leaf's coverage as the uri was
spelled. This peer grants S `receive` on `/S/system/inbox/*`. S delegates back a leaf naming the bare
`system/inbox/*`. In S's frame (§5.5a) those are the same paths, so the leaf attenuates. `deliver_to` then names this
peer's `system/inbox/y`, the spelling matches, and the delivery lands in an inbox this peer never authorized S to reach.
**Coverage is decided where the frame is this peer's: the root this peer issued must cover the canonical target**
(`localRootCovers`, `ext/subscription/handler.go`). Read every spelling of the path at once, so an exclude written in
another spelling is not missed. Gate: `TestDeliverTokenProvenance_ALeafInItsGrantersFrameCannotReachAnInboxTheRootDoesNotCover`.
**It was found by writing down the claim "a frame mismatch only narrows" for another seat, and then trying to prove
it.** Write out a residual's reasoning before you send it.

## A revoke keyed on the record still misses a token when the mint is not one step (core -39-B B1, 2026-11-27) — CANDIDATE

**What bit:** -P revokes the token the per-remote slot names when a fresh one is recorded, and go wrote the slot before
delivery, so the revoke was already keyed on the record. It was still wrong: read the slot, mint, record, revoke,
write the slot was a span with nothing holding it. Sixteen concurrent `authenticate`s for one identity each read the
same prior, and **7 tokens stayed live**, with only the last one in the slot. Rust has the same shape (B1-a FAIL at
`fb2257b`). py passes only because its span happens to contain no `await`.

**The rule:** any rule of the form *"recording X ends every earlier X for this key"* is a read-modify-write of what
the key names, and it is one step under a per-key lock. **Every writer of the record takes that lock**, including
writers that only touch another field: `WriteHeldSession` rewrites the whole session entity and could put back a
stale `minted_capability`. A soft-failed slot write is the same defect by another road: the token it fails to name
is never found by the next mint or by a withdrawal. Make it a hard failure.

**Where:** `protocol.LockSessionSlot` (`core/protocol/session.go`), held by `issueConnectionGrant` and
`handshakeGrantFor`, and taken inside `WriteHeldSession`.

**Superseded 2026-12-07 by core -F:** the rule this lock made atomic (one live token per identity) is withdrawn; a mint
revokes nothing. The lock stays, because the session entity's two halves are still read-modify-written. The kernel
test is now `TestF1_ConcurrentAuthenticatesRevokeNothingAndEveryTokenIsNamed`; the wire row is retired (keystone
-07-b). The general rule above still stands for any *"recording X ends every earlier X"* rule.
**Not yet earned twice at go**: the earlier lost update (`ext/publishedroot`, 2026-08-23) was goroutine reordering,
not a record keyed per remote, so this stays a candidate.

## A decoder that reads fields reads every type: the type is tested where the entity is read as one (core -H, -F F12, 2026-12-07) — CANDIDATE

**What bit, twice in one pass, in two shapes.** `types.CapabilityTokenDataFromEntity` decodes the `data` of any entity,
and `verifyChain` never read `type`: an open-typed entity carrying a token's fields, signed by a holder for another
purpose, verified as that holder's delegation (keystone F336, core -H). The policy readers decoded whatever was bound
at a policy path the same way, and a type they could not decode was read as *absent*, so the identity fell back to
`default` (-F F12). Both are "a signature/entry means what its type says", read with the type skipped.

**The rule (candidate):** where an entity is read *as* a kind (a chain link, a policy entry, a stored grant), test its
type at that reader, and an entity that fails the test is refused or dead — never absent, never decoded anyway. The
typed decoders in `core/types` do not test the type and are not the place a reader may rely on it.

**Where:** `linkIsCapabilityToken` (`core/capability/delegation.go`), called by `verifyChain` and `CheckParentLink`;
`capability.DecodePolicyEntry` for both policy readers. **Gates:** `TestPost084H1_*`, `TestPost084H3_*`,
`TestHRowsPassAgainstThisTree`, `TestFAm3F12_*`. **Swept by -H Amendment 2 (H-5, 2026-12-07):**
`capability.CheckCreatorAuthority` refuses a link of another type as no chain, and the persisted-chain reader
(`capability.StoredAuthorityLive`, which subscription liveness and compute's re-evaluation share) tests every link.

**Third shape, same pass (review, -H H2):** the caller capability at every Level 2 path check and the in-process
L1 check, and compute/apply's override — capabilities that never pass through `verifyChain` — were decoded without
the type, so H1 alone did not reach them. Now `capability.DecodeCapability` at every reader of the caller capability.
**Enforcement point:** `TestNoCallerCapabilityCheckRunsOnlyWhenDecodeSucceeds` (cmd/internal/hygiene) refuses any
`CapabilityTokenDataFromEntity(…CallerCapability)` in core/ext. Bitten three times in three shapes: ripe for
ratification at the next process review; the sweep beyond the caller capability (stored tokens read by field) is
still open.

## A rule bound "when dispatch allows a request" binds on every road dispatch runs (-G G4, 2026-12-07) — CANDIDATE

The -07-f build read G4 on the wire road only and reported it conforming. `makeLocalExecute` (the SDK entry and every
§6.8 sub-dispatch) matched an entry and dropped it, so `query` applied no constraints at all in process. Same class as
the ratified "every §6.3 phase runs on every road" rule in `AGENTS.md`, reached through a different field
(`HandlerContext.MatchingGrant`). **Check:** a conformance claim about dispatch names the roads it read — wire
(`execute.go`) and in-process (`local.go`) — and the in-process loop is the wire loop. Gates:
`TestPost084G4_*` (core/protocol, ext/query); G-5 runs on both roads.

## The peer's own act is read from its mark, never inferred — not from a null, not from the author (-F F13, -07-h C-3, -F F17, 2026-12-07)

**Four sites in one pass, three shapes, all one mistake.** core -C Amendment 1 made the own act an explicit state
(`HandlerContext.Origin`, `PeerOwnAct()`), and `TestNoAbsentCapabilityReadsAsThePeersOwnAct` gates a branch on a
zero *caller* capability. It did not see: compute's evaluator skipping `lookup/tree`'s check, and compute/apply's
override ceiling, on a zero *evaluation* capability (`EvalContext.Capability`, a different field; arch -07-h §2 item
3), and `register` keying its unbounded mint on the **author** (`AtCallersRequest`): an autonomous sub-dispatch,
with no author and no caller capability, installed a handler holding anything it asked for (-F F17).

**The rule (the -C rule, restated at its widest):** whether an access is the peer's own act is read from
`PeerOwnAct`, and nothing else. A null authority is no authority. A presented capability is a request, whoever the
author is. A mint at no authority is refused. A handler acting on its own behalf mints under its own grant, which
the sub-dispatch check ran against (`HandlerContext.SubDispatchGrant`).

**Gates:** `TestNoAbsentCapabilityReadsAsThePeersOwnAct` also scans `ctx.Capability`.
`TestNoNewOwnActIsReadFromTheAuthor` is at zero: B-466 (2026-12-08, `969cf82d`) moved the last five author-keyed sites
(capability and IDENTITY configure, the signature keep, continuation `deliver_to` at install and resume) onto
`HandlerContext.ActAuthority`, and `AtCallersRequest` is gone. The test now also matches the inline comparison
(`AuthorHash == <local identity>`) and proves both shapes on fixtures, because an empty list must not read like a
scan that did not run. Rows: F-17, C-3; per-site tests `*_B466`.

**The case a reviewer misses:** at a site that already refuses "no capability, not the peer's own act" upstream
(capability configure's -41-C F2 path check), the author shape is still open for a request **authored by this
peer's own identity that presents a capability**. Drive that case, not only the sub-dispatch.

**And the case the upstream check hides (2026-12-09):** that same F2 check read the caller's capability alone, so
it refused a handler's **own-behalf** configure (no caller, not the own act) before the act's authority was read —
the `SubDispatchGrant` branch below it was dead, and revoke's S-7 check had the same shape. Fail-closed, so nothing
reported it; rust's audit found the twin at its IDENTITY configure. A path check ahead of an `ActAuthority` bound
judges under the same authority: `HandlerContext.CheckActPath` (`e20493eb`,
`TestAHandlersOwnBehalfConfigureAndRevokeAreJudgedByItsGrant`). Drive all three rows at every such site: caller,
own-behalf, own act. No scan checks the ordering yet.

**And the mark ends at the root (-C Am. 7 §13.1, ⛔ security, 2026-12-10).** The peer's own act is the dispatch the
peer itself makes — `DispatchLocalExecute` with `PeerOwnAct`, a context that is no handler — and the handler it
reaches. `makeLocalExecute` used to hand every child `callerCtx.Origin` and a cleared capability, so everything a
handler the peer started (a timer, a hook, startup) sub-dispatched passed every check. Now only the peer-root
dispatch skips the L1 check and yields an `OriginPeer` child; every dispatch a handler makes is `OriginRequest`
under §5.2 state (b) — the capability it supplied, else its own grant. The same pass found the root itself was
refused (403 at L1, read as state (c)): the own act through the SDK entry never reached a handler, so the
propagation was reachable only from hand-built contexts. **A chain the peer starts that now 403s is a grant
finding, never a reason to propagate.** Gates: `TestPost084CAm7Row64c_*` (arm (c) + the root control),
`TestPost084CAm7Row64b_*` (a supplied capability is the authority), the flipped arm of
`TestPost084CAm6Rows63And64_*`.

## A pass over the whole chain is not a step of the per-link loop (-41-B G4, -41-C G11, core -K K2, 2026-12-08) — RATIFIED

§5.5 runs the structural pass (type, M3, `NEVER_MATCH`) over **every** link, then the address-format pass over every
link, then the root's trust, and only then the per-link loop from the leaf. Go put each whole-chain test inside the
per-link loop at some point, so a leaf's own fault answered before an earlier pass's fault elsewhere in the chain:
the format test (G4), the `minted_under` test (G11), and then M3, `NEVER_MATCH` and the root's trust (K2). The
last two had no wire row, so arch read K2 as moving no kernel. Three bites, three shapes: **a whole-chain test
belongs in its own loop, ahead of `for i, current := range chain`.**

**Gates:** `TestVerifyChain_StructuralPassPrecedesFormatPass_K2`, `…RootTrustPrecedesThePerLinkTests_K2`; the
oracle row `chain_structural_pass_precedes_format_pass` (-K §6 CHAIN-PASS-1). Before adding a test to
`verifyChain`, find its pass in §5.5's pseudocode and put it in that pass's loop.

## A restriction the verifier cannot read decodes; it refuses what it restricts, and it never re-encodes (core -K K1, 2026-12-08) — CANDIDATE

A typed decode that fails on a mistyped or non-map `delegation_caveats` refuses the **whole token**, everywhere it
is decoded. That is wider than the restriction reaches (delegation from the carrier). `types.DelegationCaveats` now
decodes tolerantly and records what it could not read (`Unread`), and the delegation step refuses on the parent's
`Unread`. The other half is the leak: a tolerant decode followed by an encode silently drops the restriction, so
`MarshalCBOR` refuses a value with `Unread` set. Gates: `TestVerifyChain_CaveatBindsDelegationFromItsCarrier_K1`,
`TestDelegationCaveats_UnreadNeverReEncodes`; row `restriction_caveat_carrier_admitted`.


## An authority set keyed by content hash is granted to anything that reproduces the bytes (COMPUTE 3.41 §4.8 rule 3, 2026-12-09) — ANTI-PATTERN, first bite

COMPUTE's authorized set holds closures by hash. A `compute/closure` bound in the tree with the caller's lambda's
params and body, and a scope hash guessed from content as its `env` (CX-10's `H`), is byte-identical to the caller's
own closure when the guess is right. It is then in the set, and the caller's `apply(lookup/tree(P))` runs it with
authority: `7` on a right guess, `scope_unreachable` on a wrong one. That is a confirmation oracle. The rule's other
clause ("a closure read from the tree runs with none") cannot hold, because by hash there is no "which one". **A
hash taint does not fix it; it moves the oracle** (the caller's own closure then fails on a right guess). It was routed
to arch as a design question (go `-09-f` §2), and the text's answer is pinned in
`TestCX10_AsWritten_ATreeReadClosureThatReproducesAnAuthorizedOneRunsWithAuthority`.

**The check before you key any grant, admission or "created by" set by content hash:** can a party without that
authority compute the hash? If the content is guessable (low-entropy bindings, a known body), the set admits the
guesser. Found by writing the right-guess and wrong-guess arms of one row and asserting they answer the same.

## A hook's grant bounds the paths it writes, not what those writes mean (core -C Am. 8 §14, go -10-g, 2026-12-10) — CANDIDATE

§14 moved every hook, sweep and timer onto its handler's grant (`handler.OwnCodeContext`; `handler.OwnCode` for a hook
that runs on every write). That closes "no check at all". It does not bound three things, and each needs its own check:

- **A marker or issuance path is administration.** Revocation is a marker's presence (§5.1). A grant on
  `system/capability/revocations/*`, which IDENTITY's and ROLE's hooks need, can un-revoke anything. The own-code judge
  therefore binds a marker only at an unbound path and refuses every unbind or replacement there.
  Gate: `TestOwnCodeContext_NeverUnbindsOrReplacesARevocationMarker`.
- **A mint is bounded by the authority it acts for, never by the grant.** The grant judges where a minted cap is bound,
  not what it grants. IDENTITY's controller cap is bounded by the record's `minted_under` (§7.6, `-N` rule 4).
- **A write at a path a principal chose runs under that principal's stored capability**, re-verified at the write (§3j,
  COMPUTE's `StoredAuthorityLive`). Moving such a site onto the handler's grant would widen the grant to `/*/*` and drop
  the check that matters.

**And the defect this sweep found:** a fail-closed unbind must remove **the binding it judged**: the event's own path,
compare-and-remove against the event's hash. IDENTITY's hook sees every namespace, and stripping the namespace made a
foreign refusal unbind this peer's statement. Gate: `TestArrivalUnbindsTheBindingItJudged`.

**When you move a site:** declare exactly what it writes in `InternalScope`, give every fixture the grant (a fixture
with none now writes nothing), surface the refusal (never a debug-only log, never `_ =`), and run the refusal arm red
with the site pointed back at the peer's index.

## A rule that arms only what the validating operation wrote breaks every other writer of that record (NETWORK, 2026-12-10) — CANDIDATE, second bite

The never-armed row (binding-admits Am. 1 §4, Am. 7 §20.1) closed real holes at COMPUTE and CONTINUATION: a record
planted by `put`, beside a capability the peer retains for someone else, ran on that capability. The fix arms a record
only where a retention generation named by the record itself is held. **And then NETWORK's reconnect loop stopped**:
NETWORK binds its own continuations from its own code, under its own grant, and never through `install`, so none
of them had a generation. A dropped peer was never redialled. The per-extension rows were green; only the full unit
suite (`ext/network` lifecycle tests) saw it.

**Same shape as the LOCAL-FILES watcher one session earlier** (a hook moved under a fixed grant could not write where
the app tier mounts): **a tightened authority rule breaks a legitimate writer nobody enumerated.** Before landing one,
list every producer of the record or every place the code writes in deployment, not the extension the rule is
about. Then run the full suite, hygiene included, before the gate.

An extension that writes another extension's record from its own code is that record's validating operation, and
leaves the same proof (`ext/network` `bindContinuation`). Also: a structural refusal the record's own shape decides
(W9, no `dispatch_capability`) is judged **before** the arming check, or the arming check hides it as "no record".
Gates: `TestEveryArmedRecordWriterBeginsItsGeneration` (cmd/internal/hygiene), `TestW9IsJudgedBeforeArming`.

**Third site, IDENTITY `peer_config` (2026-12-11, b1011a).** Two lessons the earlier sites did not teach:

- **The proof gates the READER, not just the mint.** Arch's row named the arrival hook's controller-cap mint, but
  `peer_config.trusts_quorum` is also the agent anchor every recognition reads (ROLE §4.7's initial-role mint
  included). Put the check in the one reader every use goes through (`loadPeerConfig`), and an unproved record reads
  as "not configured" everywhere. Name the authority by the **record's** content hash: naming it by `minted_under`
  let a planted record that kept the caller's link and widened its grants keep the generation.
- **A proof named in the peer's namespace needs every reader to know the peer.** `BoundEffect` canonicalizes the path,
  so the anchor readers needed `self crypto.PeerID` threaded through identity's verification graph. Two traps came out
  of it. `Startup` had used the identity keypair's ID, which is not necessarily the peer's. Fixtures had dispatched as
  peer `"p"` against a handler wired as `""`, which nothing noticed until a check was named in a namespace. Also,
  `"peer1"` is not a decodable peer ID, so `CheckPermission*` answers false for it, silently: use `mustPeerID`.

Two gates disagreed about a hand-built `HandlerContext` (one wants `Origin` stated, the other forbids marking an
extension's code as the peer's). The fix was to build no context: `handler.BeginBoundRetentionIn` takes the store,
index and peer directly. Gates: `TestPeerConfigPlantedByPutConfersNothing`; the hygiene gate above now covers
`IdentityPeerConfigData`.

## A proof named so it survives the handler's own rewrite survives a replay (binding-admission §24.1, 2026-12-12) — ANTI-PATTERN, first bite

go's §20.1 proof is a retention generation named by (path, authority). To keep the kept chains from being re-kept on
every decrement, the authority leaves out what the handler rewrites in place: a continuation's `remaining_executions`,
a join's round, a COMPUTE installation's `status`. A SUBSCRIPTION's `Load` read no proof at all. **The property that
lets the handler's own rebind keep the proof is the same property that lets a `put` of the old bytes keep it.**
Measured: a continuation of two executions dispatched three times; a completed join round fired again; a frozen
installation re-evaluated; a cancelled or renewed subscription re-armed at the next restart. Rust found the same class
in its apply record (signature-only proof). Arch ruled it as §24.1: *the proof ends with the record.*

The fix keeps the generation for the chains and adds a **written mark** on the exact record a handler's own write binds
(`handler.BeginWrittenRecord` before the bind, `Bound` after). The next own write ends the previous mark, any other
committed write at the path ends it (`RetentionEndObserver`), and `ReleaseBound` ends it. A record arms with both. Two
side lessons:
- **A proof that ends only through a commit observer ends only where one is wired.** REVISION's apply record held at the
  peer and replayed in an observer-less fixture. End the proof at the removal itself (`endApplyRecord`).
- **The probe found a plain bug the rows never reached:** the join round reset rebound the pre-decrement count, so a
  counted join never counted down. A row that drives a count through more rounds than its count is what found it.

**When you name a proof, ask what else produces the same name.** If the handler's own rewrite keeps it, a writer of the
old bytes keeps it too. Gates: `TestEveryOwnWriteOfAnArmedRecordMarksIt` (cmd/internal/hygiene: every own write in the
four packages begins a mark); the `TestARMReplay1_*` rows in continuation, compute, subscription and revision;
`TestWrittenRecord_TheMarkEndsWithTheRecord` (core, memory and sqlite).

**Second bite, another shape (2026-12-13): a running registration is not the proof.** ARM-REPLAY-2 on the wire
(another writer's `put` or removal, old bytes bound back, the trigger driven) failed SUBSCRIPTION. The proof was right;
nothing read it while running. The engine delivered from what `subscribe` registered, so **an owner removing
`system/subscription/{id}` did not cancel the subscription**. ARM-REPLAY-1's in-process row asked `Load` only, the one
road that does read the record. Fixed: `OnTreeChange` reads the proof at each delivery (`recordArmed`). The same session
found a third shape: `terminateSubscription` ended the generation only on an index that could `Qualify`, and never the
mark, so on another index a limit-ended entry re-armed at the next start. **An ender's release may not depend on the
type of index it was handed.**

**So, for any armed record: the trigger reads the proof, and every ender ends it itself.** Ask of each site: does
the trigger read the stored record, or a copy registered earlier? And does each ender release the proof whatever is
or is not wired around it? Gates: the eight wire rows `{continuation,compute,subscription}_arm_replay_{1,2}_*`
(`cmd/internal/validate/arm_replay_{1,2}.go`), `TestARMReplay1_AnEntryItsLimitEndedIsNotReArmedByARestart`, and the
`TestARMReplay2_*` rows in revision, network and identity. Those three rigs now wire `RetentionEndObserver` as the peer
does: a rig without it tested a peer go does not ship.

## `x/*` does not cover `x`: a grant for a tree of paths names its root too (TREE §3.4.1, 2026-12-11) — ANTI-PATTERN, first bite

Arch ruled the root tracker writes under the tree's grant, `put` on `system/tree/root/*`. But `RootStoragePath("/")`
is `system/tree/root` itself, so every `"/"` tracker was refused. REVISION's universal-prefix row caught it
(`TestAutoVersion_TheUniversalPrefixDoesNotVersionALocalHistoryWrite`). **When you declare a grant for a family of
paths, list the family's members from the code that builds them (here `RootStoragePath`), not from the ruling's
pattern.** Gate: `TestRootTracker_WritesTheRootsUnderTheTreeHandlersGrant`, which writes `"/"`'s root.

A second lesson came from the same session. Arch's list of `ext/` sites sending around the outbound gate named three,
and the source scan found a fourth (`follow.Start`, through `RemoteExecuteWithIncluded`). **Build the gate first,
then fix what it finds.** The list is what someone saw; the gate is what exists.

## A consent rule read at the leaf is defeated by self-delegation (host/process §4.1, 2026-12-13) — ⛔ WITHDRAWN the same day

> **Withdrawn, 2026-12-13 (arch `AUDIT-2026-12-13-the-host-extensions-re-judge-the-grant-…`, the operator's ruling).**
> The rule below is a handler re-deciding what a grant says, which core §5.2 forbids: *a handler applies the terms of
> the entry that authorized the access, and any further decision from the caller's grants is made by
> `check_permission`, `check_grant_covers` or `check_path_permission`, never by matching grant fields itself.* The
> "hole" it closed was the broad grant working: a holder of `/{peer}/host/process/*` already reaches every process the
> grant names, and a leaf it delegates itself gains nothing. **The account stays as the record of how go built a rule
> twice without reading the core sentence against it.** The successor entry is the next one.


The process bridge admitted only a *literal* entry naming `host/process`, and judged the presented capability's
entries. A caller holding `{*, /*/*, *}` from the peer delegated itself `{host/process, /{peer}/host/process/{id},
input}`: literal leaf, wildcard parent, a valid narrowing, so dispatch admitted the chain, and the bridge typed the
bytes into another owner's shell. §4.1's literal rule exists for the **granter's** consent; a leaf the holder writes
carries none. This is the "granter = X reads the ROOT" rule (PD-2) in a second shape, so the invariant in `AGENTS.md`
now says it once for both: **who granted or consented is a chain test.** Allowances held the line for `run`/`spawn`
only because core G3 forbids widening them; any operation without one was open. Fix: walk `capability.ChainOf`,
require a literal admitting entry at every link. Gate: `TestALiteralLeafUnderAWildcardParentAdmitsNothing`
(`ext/hostprocess`), red before the fix. Routed to rust (G-13f-1) and arch (A-13f-1); held off the wire until ruled.

**Third shape, the same day (rust G-13k-1, arch Am. 4 §15.1):** the fix walked the chain for the *literal* question
and then asked the *owner's-path* question (`grantNamesPath`) of `links[0]` only, with a comment saying the links
above had admitted the operation. A holder of the namespace grant (`/{peer}/host/process/*`) delegated itself an
entry naming another owner's process path and typed into it: `200`. Admitting the operation is one question; naming
the path is another, and each is consent. **The rule is every question at every link, answered by one entry of that
link**, and a comment asserting what the links above checked is the smell. Fix `f7b81e64`; wire row
`proc_2b_every_question_at_every_link` (a second identity, granted by policy, delegating itself under each parent).
The mechanism is now `core/handler.LiteralChain` (branch `host-filesystem`), shared with host/filesystem §7.1, so
a third extension inherits the walk rather than re-deriving it.

## An extension never re-judges a grant: before any rule that reads a caller's grant fields, read core §5.2 (2026-12-13) — CANDIDATE, second bite

**What happened.** host/process (§4.1, Am. 4 §15.1) and HOST-FILESYSTEM 0.1 (§7.1) each had the handler walk the
presented chain and refuse entries the core admitted, on a "consent" theory: a broad grant written before the
extension existed could not have meant it. Go built both (`LiteralChain`, `namesHostProcess`, `namesHostFilesystem`),
found two "holes" in its own walk, patched each with more walk, and ratified the result in `AGENTS.md`. Core §5.2's
MUST had landed four days earlier. The operator had struck the same shape on 11-22 (a `*` grant not counting for four
`system/*` families). Two builds agreeing was the evidence; it is no evidence (`L18`).

**The rule.** A handler decides what the core cannot: its own domain (a disk path's containment, what an `allowances`
key means, OS behaviour). It never decides again what a grant already says. Grant too broad → the grant is fixed, or
guidance says so; an extension that wants different capability semantics proposes a core amendment. **Before writing
or building any rule that reads a caller's grants, open core §5.2 and ask: does the core already decide this?**

**Enforcement:** `TestNoHandlerReJudgesAGrant` (`cmd/internal/hygiene`, branch `host-process-am5` `230f34df`):
`ext/` and `core/handler` may not walk the presented chain (`ChainOf`) or rewrite a grant entry's scope, the two
shapes the withdrawn rule took. `LiteralChain` is deleted. Mutation: restore it → 7 sites red. A narrower syntactic
reading than "no `ext/` package reads `Grants`": compute and role read grant fields for their own domain (a token's
constraints, a requested scope's templates), and that is not re-judging.

## The first entry that covers an operation decides what it starts (process Am. 5, 2026-12-13) — ⛔ OVERTURNED 2026-12-14 by core `-P`; read the next entry

**What happened.** With admission the core's, host/process reads `allowances` from the entry dispatch hands it
(`hctx.MatchingGrant`: the first entry of the presented capability that passes `check_permission`, core §5.2).
`allowances` are not part of that check. Go's own PASS 10 then read 3 P · 17 F: the validator's handshake grant is
the floor **unioned** with its policy entry, floor first (`AssembleInboundGrants`, core §4.4), and under open access
the floor is `{*, /*/*, *}` with no allowances. That entry covers every `run`, so it authorized every `run`, and it
starts nothing. The bridge was right; the rows presented the wrong capability. The same rule inverted rust's and
go's shared G-13i-1 ("every admitting entry is judged alone").

**The rule.** When an operation reads `allowances` (or `constraints`) from the authorizing entry, the caller presents
a capability whose **first covering entry** is the one it means: a child holding that entry. Never send such an
operation under a connection grant whose floor covers everything. Whether the union's order is defined is arch's
(go `-13-l` A-13l-1); go keeps floor-first.

**Gate:** `TestTheFirstCoveringEntrysAllowancesApply` (`ext/hostprocess`) pins the bridge; the wire rows present a
child (`host_process.go`, `child`/`execAs`). Nothing yet stops a new row from sending under the connection grant.

## A grant grants what each of its entries grants: the authorizing entry is the first that ADMITS (core `-P` DRAFT 3, 2026-12-14) — RATIFIED by arch's draft, gated

**What happened.** The entry above was the rule for a day, and it was first-wins: an entry that passes the check and
grants less (`{*, /*/*, *}` with no allowances) hid a later one that granted the access. Delegation (§5.6) already
read a grant as a union, so a holder was refused what it could delegate to someone who then did it (M3). go's review
found four more holes in the first draft of the fix, each with a failing row: a narrowing term bounded at the entry's
value rather than the ask (COMPUTE's depth), "order never decides" overclaimed (it decides which entry narrows when
none admits as asked: `Q-P-6`), SUBSTITUTE reading terms it never declared, and QUERY's `scope` chosen by the entry
instead of the request.

**The rule.** Dispatch hands the handler every passing entry, in order (`hctx.Passing()`). A handler that reads
`allowances` or `constraints` picks with `capability.AuthorizingEntry`: the first that admits what the request asks
(each unnamed term asks its default), else the first that admits all but its narrowing terms, else the refusal
`passing[0]` gives. One entry's terms apply whole, never mixed. The access is bounded at the ask, never at a larger
value the entry allows. A request names every choice of meaning (QUERY's `scope`); an entry's terms admit, refuse or
narrow it, never choose it.

**Gate:** `TestNoHandlerReadsTermsFromTheFirstPassingEntry` (`cmd/internal/hygiene`) refuses a term read off
`MatchingGrant`. The rows: P-1…P-9, `Q-P-*`, `C-P-*`, `SUB-P-*`, `proc_2c` on the wire. **Before writing any rule
that reads a grant term, state its default ask and whether it refuses or narrows, or the order of entries decides it
again.** The fold waits on formalization's M1–M5 run (arch -14-h).


## A value returned beside a refusal is used by the caller that does not refuse (core `-N` Am. 4 13.2, 2026-12-20) — ANTI-PATTERN, first bite

`MintCaveats` worked out the depth before the denial loop and returned that partial carry *with* the refusal, so a
caller that does not refuse (the handshake; role `assign`/`reassign` with empty derived grants, N-e) could still use
it. Both handshake roads overwrote the depth with 0 (§10.4). Role did not, and minted a token carrying a depth read off
a chain that had denied: `no_delegation` on the leaf under a depth-5 link gave 4. Nothing on the wire could see it,
because an empty-grants token authorizes nothing. **The tell:** a function that returns `(value, err)` where the value
is meaningful on error, plus more than one caller that tolerates the error. **The rule:** compute a value only on the
path where it is valid, and make the refusal's value the conservative one *inside the function*, never at each caller.
Gates: `TestPost084N_ADenialKeepsTheTTLAndCarriesDepthZero`, the denial arms of
`TestPost084N_MintCaveatsDepthArithmetic` (`core/capability`).

## A walk over stored authority that follows `parent` stops at a handler's grant (core §6.2 rules 3 and 4, keystone F371, 2026-12-21) — ANTI-PATTERN, first bite

**Symptom:** a capability is revoked (or expires); the handler registered under it is refused, but a handler *that*
handler registered on its own behalf keeps dispatching. **Cause:** a handler's grant is a **root** (no `parent`) whose
authority is its `minted_under`. Any walk built from §5.5's chain (`CollectAuthorityChain`, `IsRevoked`, `chainRoot`)
follows `parent` and stops at that root, so the caller one `minted_under` further up is never read. go's rule-3 reader
`CheckParentLink` did exactly this until `658ddf1c`; rule 4's `ChainOf` was already transitive, so go's two readers of the
*same* stored chain disagreed, and no wire row could see it (nothing on the wire reaches an own-behalf mint).

**Rule:** a read of stored authority follows the chain root's `minted_under` at every hop, for validity, revocation and
caveats alike, fail-closed on a hop that does not resolve. **Gates:** `TestRule3ReadsEveryMintedUnderHop`,
`TestRule3MintedUnderWalkFailsClosed`, `TestPost084N_ChainOfFollowsMintedUnder` (two-hop arm).

**Open, not measured:** `storedAuthorityRoots` (`core/capability/issued.go`) still takes `chainRoot` of an entry's
`minted_under`, so an own-behalf grant names its parent *grant* as its root, not the issued root above it. It is covered
while the parent grant stays bound (that grant names the real root). It is wrong only if H1's grant is unbound while
H2's stays. Check `unregister`'s cascade before calling it a defect.
