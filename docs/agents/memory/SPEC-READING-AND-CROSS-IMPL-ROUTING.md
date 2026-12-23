# Spec Reading And Cross Impl Routing

Reading the spec, making claims about sibling implementations, and routing findings. The recurring failure is a plausible sentence about another repo (or the spec) that nobody opened the tree to check.

_Moved verbatim from `AGENTS.md` during the 2026-09 memory split; content unchanged. Find an entry by its symptom._

---

## Converging an error code — the conformance unit is the status slot, not the token an incident named

- **Converging an error CODE, the conformance unit is the status SLOT — the SET of spellings emitted at that status — never the single token an incident named (candidate, first bite 2026-09-03, arch's 0.8.2.7 slot ruling caught it).** `0a6d3c9` swept `400 unknown_operation → 501 unsupported_operation` and closed out the 501 row as done; five other 501 spellings the incident did not name survived — `not_implemented` ×6 in go (`execute.go:293,667`, `local.go:454`, `compute/handler.go:137,144`, `peerissued/register.go:391`), plus `not_supported`/`unsupported_mode`/`not_available` cohort-wide — so the slot stayed divergent while the sweep reported complete. A token-scoped sweep is done-looking and wrong: a client branches on the code, and two spellings at one status IS the divergence whether or not the incident named both. The identical shortcut produced the spec's false "three implementations converged on `internal_error`" (0.8.2.6) — it measured one spelling instead of censusing the slot, and "N converged on X" is a positive-sounding claim whose truth condition is a negative, so the prove-a-negative rule never fired (arch's AP-21/L8). Enforcement: when you converge an error code, census the whole slot FIRST — `grep -rhn '<status>, "' core/ ext/ | grep -oE '<status>, "[a-z_]+"' | sort | uniq -c` — and converge every generic-case spelling to the spec-named default (leaving only codes DEFINED in a spec code set); a sweep close-out quotes the slot census, not the one string it changed. Same family as "enumerate every surface a rule names," one axis over: there the surfaces a rule touches, here the spellings that occupy one status slot.
  > **The layer BELOW the slot — the code must live in the `code` FIELD, not merely be a field carrying the right spelling (candidate, first bite 2026-09-03, a go harness fix caught core-rust).** The slot census above counts `(status, spelling)`. It is blind to a code carried under the WRONG KEY: core-rust's type-system handler answered `501` with `{type: "unsupported_operation", message: …}` — right status, right spelling, wrong field — from a local `error_entity` (`extensions/type-system/src/{validate,constraint}.rs`) that shadowed the canonical `core/handler` one (key `code`). A conformant client reading `result.data.code` (§3.3 `system/protocol/error := {code, message}`) gets `""`; a `grep` of the raw error map finds the string under `type`; go-on-go never sees it (go emits `code`). This survived 0.8.2.5→0.8.2.7 and two cross-impl sweep rounds because no unit anyone counted could see it — the same "census keyed on the wrong axis" root as the registry drip-feed, and the same "shadowing local helper diverged from canonical, nothing compared them" meta-shape as `globMatch`/`matchPattern`. Enforcement: the conformance unit is `(status, code-read-from-the-`code`-key)`; a §3.3 error-code check reads the code via the `code` field ONLY and FAILs a code found under any other key — never a raw-map fallback that reads any key, which launders the defect (`decodeResultErrorCode` reads `code` only, by design; `classifyOptionalTypeOp` FAILs the empty-code case rather than reading `type`). Method (A1, trace the value a real client reads): the tell was `result.data.code=""` under `decodeErr=nil, resultLen=156` — a successful decode with an empty read points at the field key, not a decode bug. Teeth: `cmd/internal/validate.TestClassifyOptionalTypeOp` (`not_impl_501_empty_code_fails`, mutation-verified — dropping the code guard reds it). **A code is `(status, field, spelling)` — three axes, and a census that fixes two is blind to the third** (core-rust promoted the same triple in their charter). **The enforcement point must name the MINT-SITE region, not the call site: an impl-local `error_entity`/error-mint helper that shadows the canonical one is invisible to a call-site grep** — which is exactly how this survived three spec revisions and two cross-impl sweeps (core-rust confirmed: `4d888f8` had just landed `unsupported_operation` at those very sites, so the slot was right, the spelling was right, the field was wrong, and every census counted the 501 row closed). Enumerate every mint site of the substrate error entity and extract the field key at each — core-rust did this and found exactly 2 defective of 25, both the shadowing helper's; a grep of the constructor (`error_entity(`, `cbor_map!`, the `{code:` literal) across the whole crate, not the dispatch call sites, is what surfaces a divergent local mint.
  > **The ROUTING axis of the same law, and it bit us both directions at once (candidate, 2026-09-05, core-rust caught it): when you ROUTE a sibling's error-CODE defect, the evidence is the OBSERVED `result.data.code` from a DRIVE — never a `git grep` of the code TOKEN, because the token can sit in the human MESSAGE while the dispatcher/wrapper supplies a different, possibly-DEFINED code.** Cycle 4 routed rust two tree:put lines as an `invalid_entity` defect, grepped from their source. Both were `HandlerError::InvalidParams(format!("invalid_entity: {e}"))` — the token was in the *message*; the dispatcher emitted `invalid_params` (a DEFINED §3.3 specific). So the ledger was wrong twice over: rust never shipped `invalid_entity` (closing the item as titled would assert a defect they did not have), and the real defect was *worse* than the one named — `invalid_params` passes any grep for undefined tokens while still costing the caller the branch the two-row split exists to give. The one real `invalid_entity` EMISSION was in `content:ingest`, a handler the token-grep of tree code never looked at. Two enforcement points. **(1)** A routed sibling error-code claim cites a driven `(status, code)` pair or is marked "unverified — drive before acting"; a claim whose evidence is `git grep <token>` is not evidence of the emitted code, and the unverified code MUST NOT go into the ledger/table AS the defect (hedging in prose, as cycle 4 did, is not enough — the table still asserted it). **(2)** A source read of a sibling's error codes is blind to an UNCAUGHT-exception path: driving the new `put_undecodable` wire check surfaced py answering `500 internal_error` for a non-decoding put entity (a client-triggerable 500 where EXTENSION-TREE Appendix A v4.4 row 1 mandates `400 invalid_request`) — a 500 that NO error-code string in py's source produces, so no grep could have found it; go and rust both return `400 invalid_request`, so the cross-impl FAIL is the true signal. Same triple `(status, field, spelling)` as the block above, now on the routing axis: read the code a real client reads (drive it), not the token a grep finds. This is why the tree:put row is verified by a wire check driven three ways, not by three source reads. Re-application of "the conformance unit is the code read from the `code` key" + "the cross-impl FAIL is the true signal"; recorded because it bit on the routing axis and cost a doubly-wrong ledger, corrected in report `docs/validation/reports/2026-09-05-b-*`.

---

- **A text hit is a CANDIDATE spelling; only a code table settles it — and a literal grep does not see a constant (2026-10-06, rust + py corrections to `ROUTING-2026-10-05-e` §2).** go's X-10 census said each undefined code was *"searched as a whole word across both spec repos and found in neither."* Wrong both ways: `network_error` IS in EXTENSION-SUBSTITUTE (false negative), and `diverged` passes as a REVISION push-result value while being no `409` code (false positive); `unauthenticated` hits ten files as an English adjective. Separately, the slot-census grep above is literal-only, and fourteen go sites name their code through a constant (`409, types.RegistryErrReplayDetected`) — one undefined, `replay_detected`, a three-seat split nobody saw. **Enforcement:** `cmd/internal/hygiene/status_codes_test.go` now resolves `<status>, pkg.Const` through every `Name = "value"` in the tree, fails on an unresolvable constant, and floors its constant-site count; a census quoted in a packet names the code TABLE each spelling was found in, not a hit count. Still unseen and stated in the test: struct-field codes and sentinel-to-code switches.
- **When a spec revision DELETES a rule, the tests asserting it go in the same unit — or they keep the rule (2026-10-06; rust's rule, then go's instance).** `0.8.3.21` removed the two-spelling peer-id carve-out; go's `TestPIM3_MixedFormInterop` kept asserting the SHA-256 spelling verified against its key, pinning `VerifyPublicKey`'s either-hash_type acceptance open at §4.6 step 3 for six revisions (rust had the identical fossil under the identical name). A removal has no new assertion to write, which is why nobody looks. Candidate (one bite at go, one at rust — different seats, same shape): on absorbing a removal, grep the tests for the removed rule's vocabulary (*"wire-acceptance"*, *"both forms"*, *"mixed form"* here) and turn each into a negative.

## 'Filed, not yours' is about provenance, not ownership

**"Filed, not yours" is about provenance, not ownership — a normative change to a definition site we
bind against is owed work no matter which section announces it (earned 2026-08-18 (m), arch caught it).**
We acknowledged arch's `-i` ask to confirm "any doublestar dependency removed" and it was **false**:
go carried the §4.6 `type_pattern` doublestar matcher (`ext/type/constraint/globMatch`) the whole time,
and we confirmed "removed" without opening it — because `-i` filed the §4.6 fold under a heading
("Arch-owed, filed, not yours") that told three engine seats the change was not theirs. It was *their
defect to fix* (provenance) but a definition site *we implement a matcher against* (ownership of the
follow-on), and all three of us confirmed removal of a dependency we all still had. Our own spec-issue
then reasoned from the pre-fold §4.6 text, two commits stale. **The rule: when a fold/ruling touches
spec text this repo implements a matcher / encoder / validator / canonicalizer against, open THAT
surface and re-read our code before acknowledging anything about it — regardless of whether the packet
files it as ours.** Enforcement: an acknowledgement of "removed / changed / conformant on X" names the
`(file, symbol)` it checked (here `ext/type/constraint/handler.go` `globMatch`), never a bare "confirmed";
a §-heading that says "not yours" is not evidence about our tree, only about whose defect it was. Same
family as the sibling-negative miss — the sentence nobody opens the tree for is the one that ships wrong.
  > **Second bite 2026-09-16 (recorded per the close-out floor — re-application, not a new discipline): a relay-packet section headed "for relay to rust and py" whose rows are tagged "all three, and this is behaviour" contains GO obligations, and the tell you almost missed one is answering "are we good?" without opening the tree.** arch's round-4 relay §4 relayed 0.8.2.29's round-4 items as rust/py's worklist; five rows were marked "all three." Tracing each against go's own tree (not the heading) found go conformant on 4 (system/peer two-field shape, the §1.5 correlation MUST-NOT by absence, the §4.5a floor) and **non-conformant on one — the §3.6 rule-4 `peers.exclude` fail-open** (`matchesIDScope` is a bare literal matcher; a non-canonical-form exclude silently does not match → the named peer is not excluded). go-on-go with the Ed25519 default (canonical `0x00` identity-form) never exhibits it; it surfaces cross-impl / non-default-key / crafted-cap — the standing "go-on-go passes, the cross-impl/crafted case is the signal" shape, on the authz guard. It is landed spec and unambiguous, so it was owed GO work (not a spec-issue) and is now FIXED: `crypto.CanonicalizePeerID` (form-only §1.5 canonicalization — recover from an identity-form value, ok=false for a SHA-256-form/malformed/unknown-key one that cannot be canonicalized without the pubkey) + a SEPARATE `core/capability.matchesPeerScope`/`peerPatternMatches` (kept off the shared `matchesIDScope` so the operations dimension never gets peer-id canonicalization), applying the §3.6 rule-4 fail-closed dispositions — an unresolvable include is withheld, an unresolvable exclude MATCHES (excludes). The exact-literal and `*` fast paths preserve prior behaviour byte-for-byte, so only a non-canonical entry changes. Teeth: `core/capability.TestPeersScope_Rule4_NonCanonicalExcludeFailsClosed` — a SHA-256-form exclude naming the target MUST exclude it, mutation-verified RED against the literal matcher, with a positive control (a canonical exclude of a DIFFERENT peer must NOT over-deny) distinguishing "fail closed on unresolvable" from "exclude everything." Enforcement: when a relay/round packet marks a row "all three" or "this is behaviour," trace it against go's own `(file, symbol)` before reporting go clear — the heading names whose worklist it is for, never whether go's tree already satisfies it. (Same cycle, the CQ-30 3-way drive MEASURED the inverse cleanly: rust + py already answer `403` — the portable check PASSed against both — so go was the sole CQ-30 outlier and rust/py owe no fix; a measured cross-impl PASS is how "are we good?" gets answered, not a delta count.) The fix re-applies the 0.8.2.21 unmatchable-sentinel scope-position asymmetry (fail-closed in include, fail-open→now-closed in exclude) on the id-scope surface — no new discipline, recorded per the close-out floor.

---

## Verifying build-state and sibling claims — read the live worktree (the accumulated instances)

**It fails in both directions.** A capability note can be wrong by being **ahead** of reality as
easily as behind it — `--publish-root` once asserted republish-on-change as though the spec
required it, when no landed spec obliges a publisher to republish at all. "Rust + Python pending"
outlived the gap it described; "honored by all three" preceded the rule it implied. Both are the
same defect, and both read as a sibling bug that isn't there.

This applies hardest to **`cmd/peer-manager` flag help**, which is where these claims accumulate:
every `Honored by …` / `… impl pending` string is a build-state assertion about a repo we do not
control. Re-verify them whenever a sibling moves, and treat a stale one as a defect, not a typo —
it is the documentation of a skip.

**A fresh shape, 2026-08-15 — routing an obligation onto a surface a sibling doesn't serve.** When
routing `reflection_endpoints` (§4.5.1) to rust and py, the report instructed each to apply the
field on "both surfaces" because §2.2 binds the wrapped **and** the §9.2 unwrapped `advertise`.
**Both peers corrected it: neither serves the unwrapped surface** (rust prints `surface: wrapped`,
py has no `create_datagram_endpoint`), so §2.2's "both" collapses to the one wrapped surface in all
three — as it does here. I verified the *field* was absent but asserted the *surface existed*
without opening the tree — the "ahead of reality" defect in a new dress: a §2.2 obligation is only
routable onto a surface the target actually serves. **Before routing "MUST appear on both
surfaces," confirm the sibling serves the second surface** (`git grep` the listener, not just the
field). Same root cause as the flag-help staleness — a build-state claim asserted, not read.

**RATIFIED 2026-08-15 (f) — the sentence about the sibling is the one nobody verifies.** This has
now bitten **twice in two sessions**, both from a grep miss on a *sibling's* tree: the "both
surfaces" claim above, and a report that called py's §5.4.1 status **"unverified"** when py had
`test_keepalive_no_cadence_writes` passing all along — I searched `keepalive`+`write_status` and the
test's name did not match, so a present regression test read as an absence. Rust and py each
independently promoted this to a discipline in their own charters; it is earned here too (bit us
twice, different shapes → ratified, per the promotion ladder). **The rule: a claim about a sibling's
state — built / not-built / verified / unverified — gets the *same* open-the-tree standard as a
claim about our own, and a NEGATIVE about a sibling ("absent", "unverified", "built nowhere")
requires an exhaustive named search, including their TESTS, not a single grep of production code.**
A grep that finds nothing is not evidence of absence; it is evidence your pattern missed. The
enforcement point: before a report asserts a sibling lacks something, `git grep` the sibling for the
feature by **behavior and by test name**, not one keyword — the reports are right about their author
every time and wrong about the neighbor, because the neighbor sentence is the one that ships
unverified. (Corrected instances: `docs/validation/reports/2026-08-15-{b,e}-*.md`.)

**2026-08-16 — cite the commit that CONTAINS the work, not the commit that REPORTS it (arch's AP-12).**
We pinned py's v1.23 collector at `a6140a8` and stated it "built its collector." Arch, verifying rather
than accepting, found `a6140a8` is **docs-only** (an `AGENTS.md` + a status doc — and titled, aptly,
*"ratify the hearsay discipline — a report was wrong about us twice"*); the actual collector is
`5fbb8f3` (+233 / +370 tests). The conclusion was right, only the pin was wrong — but a pin is a
build-state claim, and a docs/status commit that *describes* a feature is not the feature. This is the
same family as the flag-help staleness and the sibling-negative miss: a sentence about a neighbor that
reads correct and wasn't opened. **The enforcement point: a commit pin asserting a sibling built X must
name a commit whose DIFF contains X (`git show --stat <pin>` shows the code, not just docs); a
docs/`AGENTS.md`/status-only commit is never the citation for an implementation.** Arch notes this class
has bitten four times and they've caught two — the peer verifying our pins is doing work we owe
ourselves.

**2026-08-19 — a subagent's claim about a sibling is STILL a build-state claim; pin it to the live
symbol at HEAD before routing it (earned — arch caught a three-way divergence I routed that had been
closed for a week).** The registry drip-feed packet claimed the §6a.9 layer-1 error strings diverged
three ways (`rust invalid_signature` / `py proof_failed` / `go signature_invalid`). I verified go's
own constant directly, but relayed rust's and py's from **sibling-inventory subagents that read a
COMMENT recording a *previous* value** and reported it as current — the strings had converged to
`signature_invalid` on 2026-08-12. The existing sibling-negative rule ("a claim about a neighbor gets
the same open-the-tree standard as a claim about us, and a negative needs an exhaustive named search
including tests") already covered *me* reading a sibling; the new clause is that it covers a
**delegated** read too. Enforcement: a subagent reporting "impl X answers Y / lacks Z" is reporting a
build-state claim, and "the subagent found the string in the tree" is NOT "the current constant is
that string" when the hit sits in a comment, a historical note, or a stale doc — **spot-verify a
cross-impl DIVERGENCE claim against the live symbol (`git grep` the constant at HEAD) before routing
it**, and when you delegate sibling recon, instruct the subagent to cite the defining symbol, not
prose. A divergence is the highest-stakes sibling claim there is (it routes a ruling), and it is the
one most worth one `git grep` before it ships.

**2026-08-16 — over-broad spec text reads as licensing (arch's AP-11), and OUR instance is the N1
listing, not the `is_error` grep.** Trace it (A1): Go implemented (A) — embed+materialize a compute/error
into a construct field — and the old `eval_construct.go` comment cites its source explicitly, *"§2.3 N1 +
§2.4."* N1 listed `compute/error` among the values "placed into … construct fields," and we read that
listing as licensing (A). That is the real bite, and it is what the v3.23 correction confirms: *"it is
where one implementation's reading of the construct branch came from."* (Arch's own example of the same
class — a reader grepping `is_error`, undefined in EXTENSION-COMPUTE, finding CONTINUATION's
`status >= 400` — is a PARALLEL instance, not ours; do not report it as though it bit Go.) The earned,
enforceable rule: **when a spec predicate or list we branch on is undefined or over-broad in its own
document, that is a spec-issue to ROUTE, not licensing to implement from** — and, having implemented it,
re-reading the fold with this lens is what surfaced the two residual mentions
(`docs/validation/spec-issues/2026-08-16-*`). Dead/over-broad spec text is not inert; it reads as
permission.

**A `[MUST]` that needs a value but names no config site — and no vector — is unimplementable-consistently:
route it, do NOT invent the site (earned 2026-08-19, four bites in one shape — the registry drip-feed audit).**
core-py named the class exactly: *"a `[MUST when present]` with no declared site is a rule two conformant
peers cannot both implement."* The proof is measured, not argued: EXTENSION-REGISTRY §6a.9.1 makes the
resolver-side TTL ceiling `min(binding.ttl, local_max)` a `[MUST when present]` and the spec itself calls
it *"the load-bearing one"* — but declares no `local_max` field, so **go put it in a builder option
(`WithLocalMaxTTL`), py in `resolver_chain[].hints.max_ttl`, rust in a third place: three impls "conformant,"
none interoperable, an operator's config artifact clamping on zero of them.** Same shape bit four times
(SA-PY-15, SA-PY-21 Q2 the MAY-override-with-no-field, R-OPEN-1 the register-request code strings, `2026-08-18-a`
the mint refusal code). This is the **spec-reading** sibling of the surface-enumeration family: those rules
guard *our own* impl surfaces; this one detects *under-specification in the spec we consume*, before code.
**Enforcement: on a new `[MUST]`/`[MUST when present]` that names a value, confirm the value has (a) a declared
config field and (b) a conformance vector; if either is absent, that is the spec-issue to route BEFORE
implementing — and inventing the site is the anti-pattern, because three invented sites is three homes no
operator can target.** The corollary the same audit earned: **a wildcard-MATCHING rule being unified (registry
v1.15, "the ONLY name matcher") does NOT unify character-LEGALITY** — §6.3 (no `/`) vs §11.1 vectors (`/`-names
matched) are separate regimes; "what `*` means" and "what bytes a name may contain" are two rules, and a
conformance vector that asserts one while violating the other is unconstructible on the wire (`2026-08-19-b`).
The audit + the consolidated cohort packet for arch: `docs/reviews/2026-08-19-registry-drip-feed-audit-and-consolidated-arch-packet.md`.
Its process finding is not a go discipline but belongs on the record: the drip-feed's root is **no single
reconciled open-items ledger** — "board closed" gets declared on one party's local view while items sit open
on another's (SA-PY-15 was dropped, R-OPEN-1 never entered arch's board), so gaps are rediscovered and routed
one tile at a time instead of ruled as a family.

> **The INVERSE of the above bit 2026-09-04 (SA-PY-40, corrected 2026-09-05): before routing "this slot has
> no governing code," read the status ROW itself for a named default — a row default governs the generic case
> whether or not an operation-specific table exists, and the absence of a table is NOT the absence of a code
> (candidate; go and py made the identical misread, arch caught it).** SA-PY-40 routed "the §3.3 400 slot has
> no enumerated set." Wrong: §3.3's 400 ROW (ENTITY-CORE-PROTOCOL line 830) had named `invalid_request` the
> default — "the generic 400 code an extension handler uses for a structurally invalid request" — since before
> the arc. The misread came from reading the *satisfaction-mode cross-reference* ("400 by the enumerated
> specific sets") and the delegation line in isolation, and fixating on "tree:put has no Appendix A row," while
> never reading the 400 row's own default. The real defect was one level subtler and arch named it: 0.8.2.7
> stated the permission (MAY use a specific) and the prohibition (undefined is non-conformant) but never the
> **consequence** — so an undefined spelling had no stated disposition, and two seats who read §3.3 hardest all
> week both concluded the slot was ungoverned. **When two careful readers reach the same wrong conclusion from
> a technically-correct sentence, the sentence is the defect** — the right move (which go+py did) was to ROUTE
> it, and 0.8.2.9 fixed the sentence (undefined → falls back to the row default; a needed specific is a named
> divergence to route, not invent — go's own discipline, now in the spec). Enforcement: a spec-issue asserting
> "no code / no set exists for X at status N" MUST first quote status N's ROW default (or state there is none);
> "operation X has no table" is a different, weaker claim and does not imply "N has no default." Re-application
> of D12 (read the canonical source — the row, not the cross-ref); recorded because the enforcement point
> (quote the row default before claiming absence) is concrete and it cost a misfiled spec-issue on two seats.
> **Companion, same cycle — verify a routing packet's per-SITE worklist against the spec ROWS and the code
> path, because one code-site can span two rows:** arch's worklist said "go's 2 tree:put sites → hash_mismatch,"
> but `entity.Validate()` checks empty-type/data BEFORE the hash, so the validate site spans the
> `invalid_request` (structural) AND `hash_mismatch` (content-hash) rows — flipping it wholesale mis-codes the
> structural case. The Appendix A ROWS were right (two distinct 400 rows); only the prose summary was
> imprecise. go branched on `errors.Is(err, hash.ErrHashMismatch)` and the empty-type arm is the mutation
> witness. Re-application of "trace the value / read the code, not the summary" (A1). Both landed at
> `<cycle-4 commit>`; report `docs/validation/reports/2026-09-05-a-*`, spec-issue `2026-09-04-a` (resolved).
>
> **Third bite of the same inverse, 2026-09-10 — before routing "the spec names no SITE for value X," open the
> spec that OWNS the noun X, not the one the question arrived phrased in (RATIFIED; arch declined go's spec-issue
> `2026-09-10-a`, and it was the third time in one arc the answer was already in the corpus).** go routed
> `2026-09-10-a` asking for a declared `peers` site for a subscription `deliver_token`, explicitly invoking the
> "a `[MUST]` that needs a value but names no config site — route it" shape on the peers axis. The site existed:
> **EXTENSION-SUBSCRIPTION §1.2 line 106 already declares the deliver_token is A-rooted** (rooted at the peer that
> owns the target inbox), so its chain-ROOT granter is the delivery target — which under E1 relaxes Dimension 4
> with no separate `peers` value. go framed a question about a **deliver_token's rooting** in §5.2/PD-2 (where the
> outbound check lives) instead of EXTENSION-SUBSCRIPTION §1.2 (which DEFINES the deliver_token), and routed an
> issue the owning spec had already answered — while go's own `CreateDeliveryTokenWithTTL` minted a **B-rooted**
> token (`Parent` = the connection grant), non-conformant against that same §1.2. Same failure as the F67 arc's
> token sweep and the two-level model (§6.8 owned F67, CONTINUATION §3.6b owned the levels, SUBSCRIPTION §1.2
> owns the deliver_token) — every one found by opening the spec that owns the noun, not the one the question was
> phrased in. **Enforcement (a sharpening of D12 + the SA-PY-40 inverse, promoted by the third bite): before you
> ROUTE a spec-issue about a value/behavior of a named artifact (a `deliver_token`, an error `code`, a `granter`),
> name the artifact's DEFINING spec and quote its rule; a spec-issue framed in the spec where the question arose,
> when the answer lives in the spec that owns the artifact, is a self-inflicted round trip — and it can co-exist
> with your own non-conformance against that owning spec (as go's B-rooted token did).** Owed: the A-rooted
> deliver_token fix + routing delivery through the gate (handoff); the interim at `6319e3e` is superseded.

> **A TWO-ARM §3.3 rule half-applied — path_required (absent) enforced, ambiguous_resource (more-than-one) NOT — is a landed rule shipped at 50%, and it is invisible to BOTH the wire and the citation register; the only finder is a tree census, and the trigger for the census is a cohort signal (candidate, 2026-09-10 — rust AND py each independently found and closed the identical class in their trees, which is the two-siblings-agree form of "the cross-impl FAIL is the true signal").** 0.8.2.18 split §3.3's 400 row into ONE two-input rule: an absent resource → `path_required`, more than one → `ambiguous_resource`, for any op that derives its target from `Resource.Targets[0]`. go implemented BOTH arms at register/unregister (`ext/handlers`), compute (handler+engine), and continuation/install — but `ext/content`'s `requireResource` (the gate for `system/content:{get,ingest}`) enforced only the absent arm and **silently acted on `Targets[0]` when handed several** — exactly py's finding (its census gate reddened `system/content:{get,ingest}`, "not in my predicted set") and rust's (ROLE's shared helper wrong in both directions). Why nothing here caught it: a probe cannot — no client sends two targets by accident (py's words); the conformance register cannot — the gap is behavioral, not a citation, so pass 0b is blind; and go-on-go is green because go's own callers send one target. **Only reading the tree finds it, and what tells you to read the tree is two independent siblings reporting the same class.** Enforcement, grep-able: for every `Resource.Targets[0]` read that enforces the absent arm (`len(Targets)==0 → path_required`), confirm the SAME site also guards `len(Targets) > 1 → ambiguous_resource` — a site with one arm and not the other is a half-applied 0.8.2.18. `git grep 'Targets\[0\]'` across `core/ ext/` and diff each site's guard against the register/compute/continuation pattern; a site missing the `> 1` arm is the defect whether or not any run is red. The finder in every case was a sibling report, not a red run — the two-siblings-agree form of "the cross-impl signal is the true signal." **BUT the fix I first landed (a raw-`len(Targets) > 1` guard at content, `39c3650`) was the WRONG ABSTRACTION and I REVERTED it — which is the sharper, second lesson (candidate → this is the bite that promotes it): closing the NAMED arm is not the same as counting the RIGHT SET, and a guard that looks complete can be superseded by a ruling that redefines what is counted.** Answering go's own "one target + a non-empty exclude is a third shape" question, arch (F68, §2 of that round's ruling) found a live cross-impl BYPASS and ruled the §3.3 count is taken on the **EFFECTIVE target set = `targets` minus the caller's own `exclude`** (the set §5.2 already names), not on raw `targets`: 0 effective → `path_required` (covers a lone self-excluded target), >1 → `ambiguous_resource`, 1 → proceed; and the transferable rule **a handler MUST NOT act on a target the authorization check SKIPPED** (a gate that narrows an input and a consumer that re-widens it is a bypass however correct each half is alone — F67's shape). go is unaffected by the bypass ONLY because go never implemented caller `Resource.Exclude` on the authorization path (`CheckResourceScope` authorizes every raw target; stricter than §5.2, its own divergence) — but that same fact means a raw-`len(Targets)` guard is exactly the "correction in one home the next revision moves" arch named as F68's shape. So content is REVERTED to the absent arm only and folds into the single `0.8.2.20` effective-target sweep alongside `DOMAIN-LOCAL-FILES` (§4.1: `targets[0]` with no guard at all) and the five §2.8 sites — one revision, not five partial corrections. **Enforcement (the promoted rule): when a landed two-input rule is about to be re-based onto a different COUNTED SET by an imminent ruling (here raw→effective targets), do NOT land a per-site guard on the old set — it is superseded within the week and reads "done" while the real sweep is owed; wait for the revision and sweep once on the new set.** The census enforcement still stands for FINDING the gap (`git grep 'Targets\[0\]'`, diff each site's guard), but the FIX is a check-set requirement (a two-target vector + a self-excluded-target security vector per op, `L17`'s missing half) folded into `0.8.2.20`, not a raw guard. Recorded: the first bite (cohort-wide half-rule, found by census) AND the second (the obvious fix was the wrong set, caught by arch's F68 ruling before it calcified). The other unguarded `Targets[0]` sites (tree, identity, localfiles, subscription) are the same sweep — NOT converged here.

> **0.8.2.24 close-out (N4 + N6) — the tree half of the sweep above lands, and it earns NO new discipline for the fixes themselves (feature impl of two landed arch deltas, teeth carried), but ONE candidate on the ROUTING axis (arch corrected go's framing of RULING 1).** Two deltas implemented from arch's relay that round: **N4** (§4.9(c)/§4.10(a)) — a decode-boundary refusal (`validateRecv`→`ValidateAll`: a mis-keyed included entry, the §1.8 forgery vector) MUST put a coded frame on the wire before the close; go emitted a bare close (pre-N4, now non-conformant). Fixed at the two `validateRecv`-failure sites (`serve()` + the dialer-side reach-back reader) with `buildDecodeRefusalResponse` → `400 hash_mismatch` (F79: every `ValidateAll` failure is a hash-binding failure), correlated by request_id where the root still decodes. Teeth: `core/peer.TestServe_N4_DecodeBoundaryRefusalEmitsCodedFrameBeforeClose` drives serve() with a raw dial (serve validates the first frame ahead of the handshake), mutation-verified RED (revert to bare `return` → the read gets EOF). **N6** (EXTENSION-TREE §get row) — the tree half of the `Targets[0]` sweep this block named: the TWO empties are not the same request. A genuinely absent resource → root listing; a resource PRESENT with a non-empty target set whose EFFECTIVE set is empty (caller self-excluded, §5.2) → `400 path_required` — serving it the root listing answers a request for one excluded path with a listing of the tree. Fixed in `core/tree.handleGet` (guard `len(eff)==0 && Resource!=nil && len(Resource.Targets)>0`); teeth `TestGet_N6_AbsentVsEmptyEffective`, mutation-verified. Both went in against the LANDED spec (go leads); RULING 4's reduction was withdrawn (go+rust+py concurred and were wrong — but go had flagged the convergence as weak-one-shared-sentence in advance, which is the existing cohort-consistency≠validation discipline WORKING, not a new one). J1's pattern-target arm is ruled wire-unconstructible (a pattern resource target is `400 malformed_resource` before `check_resource_scope`); its home is the in-tree unit test `core/capability/h1_scope_test.go`, which is correct — no carrier owed. Gate: a true `PASS 0..5 exit 0` on free ports @ this commit, pass 1 = `1656 · 1656P · 0W · 0F · 0S`. **Incidental (recorded, ordinary `-race` hygiene, no discipline): `suspectScopeGuardDisabled` (a test-only liveness mutation global) raced under `go test -race ./core/peer/` — the mutation arm writes it while other concurrent tests' keepalive goroutines read it through `escalateUnboundSuspect`. Pre-existing (bisected: reproduced with this session's changes stashed). Made it `atomic.Bool`. `make race` across all three modules is now clean; a close-out claiming "race clean" that never ran `-race` on the whole peer package would have inherited this.** The candidate: RULING 1 — go routed a real gap (the decode-boundary seam) framed THREE TIMES WIDER than it is, cited §4.1's *indicative* "every EXECUTE receives a response" (no `[MUST]`) as normative authority, and recommended a SHOULD where §4.9(c) already binds a stronger MUST. Arch: *"the rule you want is stronger than the one you asked for and it has been in the document the whole time."* **Enforcement (candidate, bit once — the routing axis of D12 / the SA-PY-40-inverse family): before you ROUTE a gap or RECOMMEND a new rule, grep the owning spec for whether a STRONGER rule already binds the case, and confirm the sentence you cite as authority carries a `[MUST]` and is not narrating a diagram — a recommendation weaker than landed text, or a gap framed wider than its real seam, is the smell.** And arch's §0, relayed as a review-round watch: **if you see arch answer a *nobody-validates-X* finding with a refusal MUST, say so — it is a named failure mode with three instances (`0.8.2.20`–`.24`); the refusal is what puts the mechanism back, so the fix is a rule about who SUPPLIES X, not a demand to refuse X when it arrives wrong.**
> **Cross-impl completion of N6, 2026-09-14 (b) — no new discipline for the fix (re-application of "enumerate every surface a rule names" + "Go-on-Go passes deceptively; the wire drive is the true signal" + "a discriminator's positive control must hold"), ONE candidate on the in-tree-test-blindness axis; rust AND py each caught a distinct half go also had.** The N4/N6 close above landed N6 at `tree:get` ALONE. It was owed at more than one op and go could not see it from an in-tree test. **rust's half (dead code at the wire):** rust's N6 was inert because rust narrows `resource.targets` to the effective set at the DISPATCH boundary (§5.2, 0.8.2.20), so `targets:[qA] exclude:[qA]` → `targets:[]` = absent BEFORE the handler — its in-tree test was green and the wire answered 200. go is clean here (verified on the wire, not read): `normalizeResourceTargets` CARRIES `Exclude` to the handler (the F68 fix, `dispatch.go:517-522`), so go's raw-`Targets`-nonempty signal survives to the handler guard and N6 fires. **py's half (snapshot):** N6 binds every op that SERVES a broad result on an absent resource, not just `get` — and `tree:snapshot` is the WIDEST form (EXTENSION-TREE §8.4 exempts snapshot→diff from the path check, so a self-excluded target served the whole-tree snapshot leaks the excluded key + its content hash out of a diff-against-empty). go had the identical gap (`handleSnapshot` derived its prefix from `EffectiveTargets` with no N6 guard; `validatePrefix("")` is true → whole-tree snapshot at 200). Fixed `68187b2`. **Three enforcement points, all re-applications: (1)** a two-empties / served-absent rule (absent → broad result, present-but-effectively-empty → refuse) is owed at EVERY op that SERVES a broad result on an empty effective set — enumerate them by grepping the handlers that DON'T already return `path_required`/error on `len(eff)==0` (go: `tree:get`, `tree:snapshot`; the refuse-on-empty ops — register/compute/content/identity/continuation/localfiles — need no refinement because their absent case is already a refusal; `ext/query`'s effective set is an OPTIONAL result filter → empty-200, a §3.3 reconcile question routed, not a leak). **(2)** an in-tree HANDLER test that builds `hctx.Resource` directly (via `makeRequest`) BYPASSES dispatch's `normalizeResourceTargets` and therefore CANNOT witness a dispatch-pre-narrowing — so for any rule whose cohort failure mode is a dispatch-layer narrowing (this whole `effective_targets` family), a green in-tree test is NOT evidence and the WIRE vector is mandatory, mutation-verified ON THE WIRE (rebuild the mutated peer). **(3)** the discriminator's positive control must actually hold: my first cut of the N6 wire arm drove with the SCOPED F68 child cap, under which an absent `tree:get` is `403` (root out of grant) not a `200` listing — making the `400` unattributable; the wire run caught it (the in-tree reasoning had not). The vector drives with the client's OWN connection cap so absent → 200 served, and the RED under mutation reads `answered 200` (attributable), not `UNATTRIBUTABLE`. Owed cross-impl vector BUILT + green + wire-mutation-verified: `resource_effective_tree_{get,snapshot}_n6_two_empties`. N4 framing-arm split routed as spec-issue `2026-09-14-a` (consolidates py SA-PY-61: does N4's coded-frame MUST cover un-parseable/truncated CBOR, and is the code `invalid_request` not `hash_mismatch`? go+rust bare-close it, py emits `invalid_request` — a genuine open reading, gate deferred not behavior). KB-16 fixture confirmed present at go (`DispatchOutboundHandler.InternalScope` narrow, `TestDispatchOutboundManifestGrantIsNarrow`) → sequencing shortens to `vector → N5`. The consolidated packet was routed upstream.
> **0.8.2.25 close-out (§4.11 pre-admission refusal + the THIRD N6 site) — the fixes re-applied existing disciplines, and the every-surface enumeration bit AGAIN on its OWN prior enumeration (extract, the WIDEST BROAD op, was the one (b)'s enforcement point (1) left off its own list); ONE candidate on the positive-control-COST axis.** Two arch deltas from that round's relay, implemented against the landed spec (go leads). **§4.11 pre-admission refusal (N4 framing arm, ruled):** a frame that never decodes (un-parseable/truncated CBOR) and a frame whose root is neither EXECUTE nor EXECUTE_RESPONSE now get a coded `400 invalid_request` before any close, replacing the pre-.25 BARE CLOSE — the code is the CAUSE's (`invalid_request`), distinct from the resolution-integrity arm's `hash_mismatch` and the oversize arm's `413`. Fixed at three seams (serve() recv-error switch, serve() post-handshake wrong-root arm, reader() dialer-side seam) with a new `ErrEnvelopeDecode` sentinel tagging a whole-but-undecodable frame so the loop `continue`s (the stream is synchronized on the next boundary; §4.9(c) forbids destroying admitted in-flight requests over one bad frame) — a transport break still closes. Re-application of "a control MUST fail closed on its own config" on the framing surface + the wire-drive rule; **no new discipline for the fix.** Teeth: `core/peer/preadmission_refusal_test.go` (framing arm cross-socket, mutation-verified — `continue`→`return` reds the second-frame survival; wrong-root-type over a real handshake), wire arm `resolution_integrity_wrong_root_type_invalid_request` (green + attributable via the category's 200 positive control). **§4/§2.2a extract N6 (the THIRD BROAD-RESULT site) — a SECOND bite of "enumerate every op a rule spans":** (b)'s enforcement point (1) above wrote the every-surface rule AND, in the same sentence, enumerated the BROAD ops as "`tree:get`, `tree:snapshot`" — missing `extract`, which §2.2a declares BROAD and is the WIDEST (get leaks a listing of paths, snapshot a root hash, **extract returns the bound entities themselves**). arch found `handleExtract` unguarded at `7eb2dc6` (self-excluded target → whole-tree extract at 200). The sharpened enforcement: **the BROAD-RESULT op set is the SPEC's §2.2a table, not a prior round's list — a close-out that enumerates "the BROAD ops" names its SOURCE (the §2.2a BROAD rows) and greps every handler that derives a prefix/subject from `EffectiveTargets` and SERVES a result payload; a hand-enumeration in a prior ratchet is exactly where the widest instance hides** (it did, here, one round later). Fixed `core/tree/operations.go:handleExtract`; teeth `TestExtract_N6_AbsentVsEmptyEffective` (mutation-verified) + wire arm `resource_effective_tree_extract_n6_two_empties`. **The candidate (first bite, cost a gate cycle): a WIRE positive control for a BROAD-RESULT op whose result is the ENTITIES cannot use the whole-tree absent case — it returns every bound entity in the peer and TIMES OUT after a full suite has populated the tree (20s, gate exit 1), where get's listing and snapshot's root-hash absent controls are O(1)-cheap and do not.** Scope the positive control to a bounded, already-SEEDED prefix and assert it CONTAINS a binding (arch requirement 2: an empty prefix returns count 0, which a peer that never reached the branch also produces — assert the CONTENTS, not the status). Enforcement: when you add a wire positive control for a served-result op, size it by what the op RETURNS (entities vs metadata), not by symmetry with the sibling ops' controls; the widest op needs a bounded seeded subject. **Method note (cost a full reapply this session): mutation-verify by Edit-reverting ONLY the mutated lines — NEVER `git checkout <file>` on a file that carries unstaged feature work, which silently discards all of it.** Gate: a true `PASS 0..5 exit 0` on free ports @ `3dad0ef`, pass 1 `1661 · 1661P · 0W · 0F · 0S`; `-race` clean. Routed upstream.
> **0.8.2.25 (b) — the `CORE-PREADMISSION-REFUSAL-1` six-arm oracle is BUILT (arch §5), and building it earned ONE candidate: a "a refusal MUST NOT destroy admitted in-flight work" test does NOT discriminate on a peer that GRACEFULLY DRAINS on close — it must also assert the connection keeps serving NEW work after the refusal, or graceful-drain-then-close passes it and the mutation cannot red it.** The first cut of the "owed" note above was itself the anti-pattern — I routed a raw-frame oracle as un-buildable ("needs harness plumbing") when the harness holds a `net.Conn` and the fix was ~4 small primitives (`writeRawBytes`, `SendRawBytesSingleAwait`, `SendEnvelopeAwaitable`, `ReservePreadmissionSink` on `PeerClient`; `WriteRaw` on the tcp transport). New category `preadmission_refusal` (`cmd/internal/validate/preadmission_refusal.go`), five arms driven over RAW sockets: (a) truncated CBOR → 400 invalid_request, (b) wrong root type → 400 invalid_request, (c) oversize length prefix → 413, (d) mis-keyed included → 400 hash_mismatch, (f) the multiplex arm arch called "never driven anywhere" — a framing refusal injected while a real request is in flight. **The candidate, mutation-caught on the wire:** arm (f)'s first cut asserted only that the in-flight request still returned 200. It PASSED under the bare-close mutation, because `serve()`'s deferred `wg.Wait()` DRAINS already-dispatched handlers before the close — so a bare close still delivers the in-flight response and the arm could not tell `continue` from `drain-then-close`. The §4.11 property that a bare close lacks is that the connection **keeps serving NEW requests** after the refusal; the fix sends a fresh EXECUTE on the same connection after the bad frame and requires 200. **Enforcement: a "a refusal/error does not destroy unrelated work" negative test asserts the channel is still USABLE afterward (a new operation succeeds), not merely that in-flight work completed — graceful-drain-on-close satisfies the weaker form and masks a bare close; the mutation that reds it is the discriminator, and if the mutation does not red it the test is measuring drain, not continue.** Re-application of "a negative test can pass for the wrong reason" on the graceful-drain axis. Empty-request_id routing detail worth keeping: the pre-admission coded frame carries no request_id, so on a multiplexed connection with a real request in flight a SACRIFICIAL waiter (`ReservePreadmissionSink`, keeping `bgWaiters>=2`) is needed or the single-in-flight fallback misroutes the empty-id 400 to the real request's waiter. All three NEW arms (a, b, f) mutation-verified ON THE WIRE by rebuilding the peer with the bare-close reverted — (a)+(f) red on the framing mutation, (b) reds on the wrong-root mutation, each only its own. Arm (e) (connect-auth → 401) is covered by `connectivity` and not duplicated. Gate: true `PASS 0..5 exit 0`, pass 1 `1666 · 1666P · 0W · 0F · 0S`; `-race` clean incl. the validator. Owed: only the 3-way drive vs rust/py (the oracle is portable — no oracle change to run it against a rust/py peer). Routed upstream (updated).
> **0.8.2.25 (c) — the owed 3-way drive RAN, and it exposed THREE traps in go's OWN serve()/oracle, none visible go-on-go or go↔rust, one of them LAYERED; two candidates, the rest re-application (`classifyRecvError` + preadmission arm-(a)/(d) rebuild, gate green).** rust and py reviewed `.25` and both flagged go's tree; the go↔py drive is what surfaced the oracle half. **(1) serve() transport-break arm (rust caught it, code read).** The recv-error switch's refusal arm was `case !errors.Is(err, io.EOF)` — a NEGATIVE catch-all that fired for a genuine transport break (reset, broken pipe, read deadline, context cancel) as well as a truncated frame, emitting a best-effort `400 invalid_request` at a socket already gone — blaming the caller's bytes for the network's failure. **Candidate (first bite): an error-classification arm that emits/refuses on `!errors.Is(err, <sentinel>)` over-catches every error the sentinel list omits — enumerate the emit-worthy errors POSITIVELY, never by exclusion.** Enforcement, landed: the classification is a pure `classifyRecvError()` with four explicit dispositions (oversize / undecodable-continue / truncated-close on `io.ErrUnexpectedEOF` only / silent-close for clean EOF **and every transport error**); teeth `core/peer.TestClassifyRecvError` pins each error kind incl. `ECONNRESET`/`EPIPE`/deadline/cancel, mutation (default arm → `dispTruncatedClose`, the pre-fix blanket) reds every transport row. Re-application of "a control MUST fail closed on its own config" (here: do not manufacture a caller-fault code out of a network fault). **(2) oracle arm (a)/(f) named the OPPOSITE disposition of what it drives (SA-PY-62, py+rust converged).** The frame is WHOLE-but-undecodable (a1 — survives) but was named "truncated" (a2 — forced close); in a PORTABLE oracle the whole cohort runs, a label that describes the opposite conformant disposition is a trap the next seat springs. **Candidate: name an oracle arm by what it SENDS, not the class word — when a class (§4.11 arm a) bundles two frames with opposite dispositions, the arm's id/Declare/helper name the exact half.** Relabelled to `undecodable_cbor`; a2 owed pending a raw half-close. **(3) ⭐ the LAYERED one — arm (d) was over-strict AND confounded, and fixing the surface masked the confound (the sharpest lesson).** arm (d) hard-asserted `400 hash_mismatch`, an UNRULED cross-impl code slot (routed `2026-09-15-a`), so it false-FAILed py's non-`hash_mismatch` refusal — the standing "a wire check must not discriminate on an unruled slot" rule. Relaxing to "any non-200 refusal" made py PASS — **for the wrong reason:** arm (d)'s EXECUTE root was UNAUTHENTICATED, so py refused on AUTH (`401`) not the key binding, and the relaxation hid that the guard was never isolated (K1 carry-the-teeth). Authenticating the root then revealed the REAL finding: with a valid root + an UNREFERENCED mis-keyed included entry, py returns `200` — py enforces §1.8 at RESOLVE-TIME (referenced entries only), go/rust at the RECEIVE BOUNDARY (all entries, F79 `ValidateAll`) — a genuine unruled divergence (routed, NOT scored: scoring py FAIL would VOTE go+rust's reading). **Candidate: when a cross-impl FAIL on a forgery/refusal arm is "fixed" by RELAXING the assertion, first check the peer did not start passing for the WRONG reason — ISOLATE the guard (authenticate everything but the one defect, carry a positive control that returns 200) before classifying what remains as a divergence; the relaxation and the confound compound, and only the isolated construction tells a real bypass from an off-target refusal.** Enforcement, landed: arm (d) authenticates the root and mis-keys a RESOLVED included entry (both enforcement points MUST refuse it), with a clean-get 200 positive control; the refusal code is recorded, not asserted. 3-way after the fix: rust + py each `preadmission_refusal 5P · resolution_integrity 4P · resource_effective 9P`. Gate a true `PASS 0..5 exit 0`, pass 1 `1666 · 1666P · 0F · 0S`; `-race` clean. Also corrected (hearsay, py caught it): go's `.25` §1a claim "py already emits a coded frame" was true of 1 of py's 3 framing causes — a sibling build-state claim wrong in the FLATTERING direction (the axis that terminates in no work); re-application of the sibling-negative rule, no new discipline. Fixes `<this commit>`; routed upstream.

**A newly-landed spec clause that CONTRADICTS a prior landed ruling in the same corpus is a spec-issue to
ROUTE, not intent to implement — and the tell you got it wrong is that you can NAME the contradiction
(earned 2026-08-20, arch caught it; the v3.24 `assoc` corner).** EXTENSION-COMPUTE v3.24 §3.5 told go to answer an
out-of-range `assoc` index with `type_mismatch` — the exact opposite of §2.2's landed cross-impl ruling (F-2,
*"an out-of-bounds magnitude is not a type error"* → `index_out_of_range`), a ruling go had itself been corrected
on one operation earlier. go implemented the contradiction faithfully **and wrote a test literally named
`out-of-range-is-type-mismatch-NOT-index-out-of-range`** — the name is the confession: I noticed the departure
from a prior ruling and coded it as if the departure were the intent. It also propagated (`range` anchored its
`type_mismatch` to the `assoc` defect), so one mis-read reached two primitives. This is the CONTRADICTION sibling
of the over-broad/dead-spec-text rule ("dead spec text reads as permission," 2026-08-16) — that one is
*under*-specification read as licensing; this one is a *definite-but-wrong* clause read as a deliberate exception.
Neither is licensing. **Enforcement, sharp: if you can write a test whose NAME asserts `X-NOT-Y` where `Y` was a
prior ruling — or otherwise articulate "this clause departs from the earlier decision on the same question" — that
articulation is the STOP: a clause contradicting a landed ruling is routed as a spec-issue (with the prior ruling
cited), and the unambiguous rest is implemented, but the contradicted clause is NOT shipped as intent.** A spec is
one document; it must not answer one malformed program two ways depending on which operation reached it, and when it
does, the impl that notices owes the route, not the faithful reproduction. (Fixed: `assoc` → `index_out_of_range`,
`range` → the new `count_out_of_range`; `group-by` re-pinned to `system/compute/group{key,members}` — that corner
was arch's fold losing a ruling, not go's contradiction, so it earns no go discipline.)

**When a routing packet says "do not implement from this prose — the proposal is the text" AND flags a
disposition as owed to a future spec fold, a two-reading disposition WORD is a STOP, not a choice: implement
only what arch explicitly UNGATED and defer the ambiguous disposition to the folded text — do not pick a
reading (candidate, first bite 2026-08-21, rust + py both caught it; the §3.5 Corner 1 fold).** Arch's C-8
routing (§6) said verbatim *"do not implement from this packet's prose … D2 rewrites a
sentence you have already built against,"* and §2.1's fold row read `"contain / propagate"` with the bullet
*"fold's accumulator propagates"* — where "propagate" means *threads onward into the next closure call*, i.e.
CONTAIN. go read it as *short-circuit* and shipped `builtinFold` aborting on an error accumulator (9ad0110) —
the exact opposite of the ruling, on the one position arch had flagged as widest-blast-radius *because the wrong
reading produces a different VALUE*. What arch had actually ungated was narrower and explicit: only the
map/provenance §2.4 restatement (*"the fix is not gated on the proposal landing"*); the fold disposition was
owed to v3.27 and go implemented it anyway from a summary word. This is the ACTIONABLE half of py's *"a one-word
disposition column is where a two-reading word loses its second reading"* — that names the failure; this names
the trigger and the stop. It is a sibling of the CONTRADICTION rule above (both are misreadings of arch's routing
text), but distinct: that one is a *definite-but-wrong* clause read as intent; this one is an *ambiguous* word in
a summary the packet told you not to implement from. **Enforcement: when a routing/summary defers to the proposal
text, grep the disposition you are about to implement for a two-reading verb (`propagate`/`contain`/`short-circuit`
used loosely), and if arch flagged the position as owed-to-the-fold, implement ONLY the explicitly-ungated part and
route/defer the rest — a disposition you can restate two ways is one you have not been given yet.** The
enforcement point that would have caught it: go-on-go could not — the 358 corpus lacked `CV-8d`, the discriminator
(this half re-applied, earns nothing new: *"a LOCK proves agreement only on inputs the corpus contains,"* the
CV-7a/b/c rule, biting again on a new vector; the corpus now carries CV-8d at SHA `1844d231`). The cross-impl
drive was the signal, as always. (Fixed: `d5e318d`; fold contains/recovers, `containOrPropagate` shared by
map/fold, both short-circuit sites mutation-verified.)

---

## A claim about go's OWN predicate is a build-state claim too — read the predicate, not the fixture (2026-10-09)

go's rev-9 packets told arch (R9-8, A-28) and the siblings (`-09-b` T-7) that a withdrawal's *"this peer
signed the root"* now holds only when the signature is bound. That was true of go's **check-set fixture**,
which binds with a `tree:put`. It was not true of go's **predicate**: `VerifyWithdrawal` accepts this peer's
own signature from `included` once it verifies. py built what go described, went red on two rows go passes,
and routed the contradiction. rust described go's predicate wrongly in the other direction in the same round.

**Before describing what go does, open the function that decides it.** A row passing at go shows that some
path makes the clause true. It does not show which path. This is the fifth catch of the build-state class,
and the first about go's own tree. Like the other four, a peer caught it.

## The sixth catch: a relay line about go's own caller, true of one call site (2026-10-15)

go's routing packets told rust, py, arch and keystone that *"go's caller already mints a `request_id`
per call"* for F108. The sentence was written from `protocol.NewRequestID`, 16 random bytes, which go uses for the
**session authenticate only**. Every ordinary `Connection.Execute`, `ExecuteWithExtras` and `HTTPConnection` path
minted `req-N` from a counter that restarts with the connection. So F108's premise, a byte-identical resend, was
live at go. rust found it in its own tree and quoted our line back as true of go. It was not.
Fixed: every site mints `protocol.NewRequestID`, gated by `TestResendOnANewConnectionIsANewRequestID`.

**The shape is the same as the fifth catch, one level up.** Then it was a fixture standing in for a predicate. Here
it is one call site standing in for all of them. **Before writing "go does X" in a packet, grep every site that
does X**, not the one you remember. A peer caught it again.

**The same session found the sweep version of it.** An earlier change gave every go tool that dials a peer the session
default, by hand, and missed six (`peer-manager` and five more). Nothing failed, because a tool speaking the
pre-session hello to a session peer just gets EOF. `peer-manager` then recorded every rust and python peer_id as a
placeholder, and PASS 7 could not pass with them as A. **A by-hand sweep leaves no check**, so this one now has one:
`TestEveryToolThatDialsRunsTheSession` (`cmd/internal/hygiene`).

## A 'routed divergence, not a defect' classification needs a conclusive control

**A survey classification of "routed divergence, NOT a defect" requires a CONCLUSIVE control — an inconclusive control is a reason to INVESTIGATE, not a licence to call the other seat's result conformant (candidate, first bite 2026-09-13, py caught it in go's own survey).** go's three-way survey filed py's `include_payload_overlapping_exclude` 403/403 as "already-routed Q2 divergence, not a defect" — every clause true, conclusion wrong. It was an ordinary py bug (a wrong handler argument), and **a question being open upstream (routed to arch) does not make the behaviour under it conformant.** The survey itself noted py failed the well-formed positive control (denied the non-overlapping subject too); a peer that fails the control cannot attribute its refusal to the thing under test. **Enforcement: before classifying a cross-impl result "conformant divergence, routed," confirm the peer PASSES the arm's positive control; if it fails the control, the classification is "likely defect — investigate," and routing the spec question is a SEPARATE act from blessing the behaviour.** The divergence rule governs whether *go* changes, never whether the *other seat's* result is a bug — conflating the two mislabels a defect as a spec question and stops the investigation that would have caught it.


## The stale pre-split spec repo — two incidents (moved from AGENTS.md, 2026-10-07)

**`entity-core-architecture` is the pre-split repo — STALE. Do not read specs or proposals from it.** It still exists on disk and still contains an old `v7.0-core-revision/` tree, so a search there returns plausible-looking but outdated hits, and a search for a *new* proposal returns nothing at all. That cost a full cycle on 2026-07-19: a rebuilt `PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION` was reported "not on disk" because only the dead repo was searched. **If a handed doc seems missing, you are in the wrong repo — check `../entity-system-architecture/docs/proposals/` before concluding anything is absent.** **A second manifestation, 2026-08-20: a CODE PATH pointing at the dead repo doesn't error — it silently degrades.** `cmd/internal/validate/profile_v9_drift_test.go`'s core-profile drift gate `Skipf`s when its spec path is missing, and its path pointed at `../entity-core-architecture/...ENTITY-CORE-PROTOCOL-V7.md` (never present since the split), so **the guard silently skipped for its entire existence — a drift gate that never once fired.** Repointed to `../entity-core-protocol/specs/ENTITY-CORE-PROTOCOL.md` (where §9.0/§9.5 live) at `<this commit>` and it now PASSes (fires). The rule this earns: **a Skip-on-missing-file guard is only a guard if its path is live — grep the tree for `entity-core-architecture` in any non-comment path (test fixtures, tool inputs, spec-derivation guards), because a dead path turns a green gate vacuous and no failing run ever reveals it.** (Same STALE-repo trap, new surface: a search miss vs a silent guard.)

**A third manifestation, 2026-10-07 — an upstream RENAME, no stale repo involved.** The ECF vector corpus was renamed from `conformance-vectors-v1.{cbor,diag}` to `conformance-vectors.{cbor,diag}` (the corpus CHANGELOG records it; the `.cbor` is byte-identical across it). `cmd/internal/corpus` reported *any* unreadable path as `ErrAbsent` ("spec repo not present"), so with the repo present and the file renamed, the corpus pass printed a loud SKIP and exited 0 on every run until a cross-implementation run surfaced it. **Same rule, wider: "absent" may mean only that the CHECKOUT is absent. A file missing from a present checkout is a failure.** Enforced: `TestMissingFileInPresentCheckoutFails` and `TestRegisteredCorporaResolveWhenTheSpecRepoIsPresent`, both mutation-checked. Same run, same class: the gate's summary line printed "exit 0" for a pass it had skipped (its exit code defaulted to 0). Now it prints `NOT RUN`.

## A "reading" is a claim that the text leaves a degree of freedom — grep for the clause first

**We once reported "`connect:renew` is not counted against the handshake rate" as an interpretation of a silent clause.** The clause was not silent. It says *"`connect:renew` (S-6) counts against it too. Past it, … for `renew`, 429 `rate_limited`"*. It was unbuilt text presented as a reading, and that spends a spec author's ruling on something already ruled. **Before an item goes into a list of readings, grep the spec for the operation's name in the clause you believe is silent. If the text names it, it is a build item.** Fixed in `connect:renew`; `TestRenew_CountsAgainstHandshakeRate`. (Candidate, first bite.)

## `ls ext/` is the source of truth for what go has built (moved from AGENTS.md, 2026-11-01)

Until 2026-08-11 `AGENTS.md`'s project-structure line listed **eight of the twenty-eight** `ext/` packages, the shape
that produces a confident false negative about what this repo has built. Answer *"is there an `ext/X`?"* by looking, and
re-check the line when adding a package.

## When a ruling is withdrawn, grep for its id: the code that obeyed it is the code that moves back (2026-11-03, candidate)

Arch's F200 ruling (DRAFT 12, A-K42-4) put `put`'s entity admission ahead of the path check, and go built it. D DRAFT 3
withdrew that reading and its packet said the order was *"unchanged at go"*. That was a build-state claim about go,
made by another seat, about code that had moved to follow the very ruling being withdrawn. `handlePut`'s comment cited
A-K42-4 by name, so one search found it.

- **The rule:** when a packet withdraws or corrects a ruling, search go's tree for the ruling's ids (finding number,
  ask id, item number) before accepting "go changes nothing". The comment that cites it marks the site.
- **Why it is easy to miss:** the reversal arrives with a table that already says what each seat must do. Accepting
  the table is the shortcut, and here the table was wrong about go.
- **Not yet a check.** A grep for withdrawn ids is mechanical, but nothing lists withdrawn ids yet. Promote on a
  second occurrence.
- **Second occurrence, another shape (2026-12-02).** Arch `-02-k` said a seat names the draft it built until the
  operator tags. Go rowed it and wrote *"neither needs anything from you"*, but did not move the two things that obeyed
  the earlier word: go's own README/STATUS/CHANGELOG line (0.8.4, which had no tag), and go's open ask G-02a-1
  telling rust and py to declare 0.8.4. Rust complied with the stale ask. Py read `-02-k` and declined, and py
  caught it (go `-02-g` §3–§4). **The rule, widened:** a ruling that supersedes an earlier one also moves go's own
  outstanding asks and go's own declarations. When rowing it, search go's outbox for open asks citing the earlier
  ruling, and go's published lines for the value it changes. **Earned, but not ratified: it still has no enforcement
  point.** The check it needs: hygiene reads the protocol repo's tags and fails when README names a protocol version
  with no tag and no draft.

## The seventh catch: a code comment that says a MUST runs is a build-state claim (2026-11-03)

- **What happened.** Arch's DRAFT 14 asked every seat to check whether its `seed_contacts_cache` seeds by handle
  alone. Reading go's tree for it found that go seeded nothing (a `TODO(side-effects)` in
  `ext/identity/sync_hook.go`), and that §9.4's MUST — validate an arriving recovery K-of-N against the cached
  `quorum-publish`, fail-closed when none is cached — was not built at all. Two comments said otherwise:
  `ext/identity/ops.go` (*"the handle cache for old_handle was already validated in IdentityVerifyCert via §9.4
  fail-closed"*) and `ext/identity/paths.go` (*"Consulted by §9.4 fail-closed validation"*). `IdentityVerifyCert`
  judged a recovery over the quorum's current set and never read the cache.
- **Why nobody saw it.** The comments were plausible and sat next to the code that would have done it. No row drove
  a recovery across peers, so nothing was red. A peer did not catch it this time; a packet that asked every seat to
  "check yours" did, because answering it meant opening the function.
- **The rule (candidate, first bite as a comment).** A comment that names a spec section as already enforced is a
  build-state claim about go's own code. Before relying on one — or answering a "check yours" — find the call that
  does it. `grep` the section number across the package and open each hit that is code, not prose.
- **Built at `e043077`:** `recoveryAnchored` and `seedContactsCache` (`ext/identity/contacts.go`), with the three
  comments corrected. Teeth: `TestCompanionD14_APublishSeedsOnlyItsOwnHandle` (mutation-verified: fail-open on no
  cache, and ignoring `attesting`, each go red).
- **Same session, smaller:** the first fixture for the `attesting` comparison used a different key for the other
  quorum, so its recovery failed K-of-N first and the comparison was never reached — the planted defect survived.
  That is the existing "for every X, drive a non-cheapest X" rule: a refusal must be attributable to the check under
  test. Fixed with a second quorum that shares the key.

## The eighth and ninth catches: a sibling's intent read as its build, and go's reading quoted as go's build (2026-11-30)

- **Eighth: a stated intent is not a build.** Rust's `-30-c` §3 said which readings for Z6's empty values rust
  *would* pick until arch ruled. go's `-30-i` told arch *"three seats now on one interim reading"*, and arch's `-30-n`
  repeated it as *"No seat changes"*. Rust's `tree:get` decodes no params at all (`handle_get`, rust `10aeb67`), so
  Z-k failed there on its first run. Nobody opened the tree, because the sentence was in the sibling's own packet.
- **Ninth: go's reading is not go's build.** go's `-30-i` gave *"go's reading: refused"* for an unrun-format signer on
  a K-of-N root whose threshold is met. Arch ruled it *"go's reading, and py's build"*. go's M4 tested the format
  inside the count, which returns at the threshold, so go refused the signer listed first and admitted it listed
  last. Py had the same loop. Arm (h) failed at go on its first run (fixed `f89624f0`) and still fails at py.
- **The rule (candidate; this is the "verify build state" class above, in two new shapes).** A packet that tells arch
  what a seat *does*, go included, says so only from a row or a test that has driven it at that seat's tip. Otherwise
  it says *"reads"* or *"says it will"*. **Enforcement:** the rows themselves. Both were caught the first time the row
  ran, at go first and then at the sibling. No gate checks the prose.
- **Same session:** a commit during a gate run voided the SHA-256 pass. The gate's tree-change check caught it
  (*"This run is not a measurement"*), so the enforcement already exists. Commit before or after a gate, never during.

## A finding measured in process is measured on the pre-session path unless the test says otherwise (2026-12-08, candidate)

**The bite.** Go's `-08-c` §6 item 1 told arch that a request A originates over a session B opened is refused at B for
authority, and asked arch to rule what NET-OPEN-ONLY-4(b) expects. The evidence was
`TestOpenConnectionOnly_TheTargetsSessionCarriesIt`, which started both peers with `startPeer(t)`. **`startPeer` does
not set `WithSession`, so it runs the library's pre-session path** (`builder.go`, `WithSession`: *"no CLI reaches
[it] … owed deletion"*). On that path the dialer sends no §4.4 `authenticate.grant`, so A held nothing of B's and B
answered `403` (`grantee != author`). On the session path every go peer runs, the grant is held (`HeldGrant`, S-4) and
B answers 200. Rust and py both measured 200; their reports were what made go look. **Corrected `35ce80ff`, withdrawn
in `-08-f` §1.**

**The rule (candidate):** before a `core/peer` test's outcome goes into a packet as go's behaviour, check that the
test runs `WithSession(true)` on every peer. If it does not, re-run it on sessions first. A refusal, a missing grant or
a different code on the pre-session path is a fact about dead code.

**The surface is large:** 40 of the 53 `core/peer/*_test.go` files never mention `WithSession`. **The enforcement
point that would retire this entry** is deleting the pre-session path, or making `startPeer` default to sessions, so
an in-process test cannot measure a path no peer runs. That is owed, not done.

## "Nothing uses this" is a claim about every tree that builds against this one (2026-12-10, candidate)

`5df1e099` removed `peer.ErrNoOpenConnection` and the dial-only mark on the reasoning *"nothing in go set the
mark outside the harness."* True of this tree, false of `../entity-workbench-go`, which resolves to this working
directory through `replace` directives and had set the mark in production since 12-08. The same week a code rename
(`no_root_mapping` → `root_mapping_not_found`) compiled cleanly there and silently broke a run-level stop that
compared the code string (workbench `-10-b` §2). Pre-1.0 clean breaks are right; the defect is the **justification
scoped to what was searched**. Before removing or renaming an exported symbol, or a wire code a client compares,
on a "nothing uses this": `grep -rn '<symbol-or-code>' ../entity-workbench-go` and say in the commit which trees
were checked. A renamed code gets a packet even when nothing fails to compile — the compile error is the kind
failure.

**And the opposite direction, for the same symbol:** a refusal raised in `core/peer` crosses the dispatch boundary
as a response. The sentinel is visible only in-package; every caller above it classifies by status and code
(workbench `-10-f` §5: `errors.Is` was false for every remote refusal). A packet that names a sentinel names the
boundary it holds at.

## A packet that offers arch options sets the question; ask what each extension owns first (2026-12-13, candidate)

Go's `-13-i` put the folder question to arch as *a root-config field, or a synchronizer between two prefixes*, then
built the field (`9c6f31e3`) against arch's **uncommitted** working tree. Arch's audit of that day
(`AUDIT-2026-12-13-b-the-folder-mount-arc-…` A3.3) names this shape: *"go's packet offered field or synchronizer,
and arch chose between them instead of asking what each extension owns."* The operator settled it in two sentences
from core §6.8, which was on disk the whole time: a handler's grant is fixed in its manifest, so a root anywhere but
its own tree needs the whole tree. The field was reverted the same day (`7c71fe23`).

**The rule.** Before a packet offers arch a choice of mechanisms, state for each what extension owns the paths it
writes and which grant authorizes each write (the same question as "for every write it causes, which token
authorizes it?" in `AGENTS.md`). If one option needs a handler grant its manifest cannot name, say so in the packet;
that usually decides it. Build against arch's committed text; a working-tree draft can be reversed within the hour.
No gate: this is a writing rule.

## A design review reads the family's map before it names a hole (2026-12-15, candidate — second bite)

Go's review (a) of the forge and build chain attacked five drafts (REPOS, FILE-BUNDLE, PACKAGE, WORKLOAD, RUNNER)
and their builds, and sent arch nine asks. It did not read `MAP-BUILDING-THE-SYSTEM-WITH-THE-SYSTEM`'s *The holes* and
*The sources — read these before re-deriving anything*, nor the landed spec the drafts cite for moving bytes
(`EXTENSION-SUBSTITUTE`). Result, the same day (review (b), packet `-15-e`): **four asks withdrawn, two collapsed into
one hole arch had named in September** (the peer-to-peer substitute convention, locator Item 2b), and one claim was
false. *"Your tree holds no format statement (searched `specs/` and `docs/proposals/`)"*: BRIDGE-NIX Am. 3 A3-2
states `nix-derivation`. The search had used the review's own word (*request format*), not the corpus's.

**First bite, other shape:** go's 11-14 relay of py item 4 skipped `COHORT-OPEN-ITEMS.md`, which had already sequenced
it (TRACKER-arch, *Corrections go owes arch*).

**The rule.** *Attack the design* (`AGENTS.md`, two modes) still starts with a first-mode read of the family:
1. find the family's `docs/maps/MAP-*` (grep `docs/maps/` for the drafts' names) and read its *holes*, *sources* and
   *sequence*;
2. for each candidate hole, grep the landed specs **and** the map's sources for the **noun** (fetch, input, recipe,
   attribution), not for the review's phrase;
3. a hole the map already lists is reported as *"known, with these new drivers"*, never as new.

No gate: this is a reading rule. What would make it one is a review template whose header row is *"family map read:
`<MAP>` @ `<sha>`"*.
