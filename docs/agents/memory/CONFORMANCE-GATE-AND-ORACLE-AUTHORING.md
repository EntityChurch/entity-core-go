# Conformance Gate And Oracle Authoring

Running `scripts/validate-complete.sh` to a *true* exit 0, and authoring wire/oracle conformance checks that discriminate. Arrive here when a gate run surprises you, or before you write a new check.

_Moved verbatim from `AGENTS.md` during the 2026-09 memory split; content unchanged. Find an entry by its symptom._

---

## A refuse-this-shape rule ripples to every producer — fixtures, the oracle, the arming flags; and how to run the release gate to a true exit 0

- **A new MUST-REFUSE on a data shape ripples to every PRODUCER of that shape — the oracle and the harness included, and `go test` alone will not catch it (earned 2026-08-18, CAP D11/D12).** Landing "reject a policy with null default_ttl" broke, silently, three producers of the now-invalid shape that the unit suite is blind to: the `registry_issuer` conformance checks that seed `{Mode: Open}` with no ttl (they'd have gone RED against an armed peer), `set_issuer_policy_replaces_whole` (it *asserted* the field could be cleared — now forbidden), and `validate-complete.sh`'s `--issuer-policy-mode open` arming with no `--issuer-policy-default-ttl` (the armed registry would fail its own register vectors at D12). This is the sibling of "enumerate every surface a rule names" on a different axis: a refusal rule's blast radius is every place that MINTS or SEEDS the refused shape — impl mint paths, test fixtures, **the oracle's own positive-path checks, and the peer-arming flags** — plus a matching negative conformance check. Enforcement: when you add a refuse-this-shape rule, `git grep` every constructor of the shape (here `IssuerPolicyData{`, the arming flags, `setIssuerPolicy`), and run the live category against an armed peer — a green `go test` is not evidence the wire suite still passes.
  > **Same-session addendum, but it bit again (2026-08-18 (c), earned — py caught it, not us).** The rule above failed twice over in one commit-family: (1) its producer list — "impl mint paths, test fixtures, the oracle's positive-path checks, the peer-arming flags" — **omitted the conformance FIXTURE GENERATOR** (`cmd/peerissued-fixtures`), a `main` package with a `-wire` self-verify that is invisible to BOTH `go test` and a raw `validate-peer` run; d948b4f's F2/D3 (peer-issued binding MUST carry a non-null ttl) made the generator refuse its own RESOLVE-1/PRECEDE-1 output, so `validate-complete.sh` aborted at step one for **every seat** and no impl could produce a conformance number. (2) The sweep was scoped to the *same-session* shape (D11/D12 policy) and never re-run against the **prior-session** refuse-rule in the same family (d948b4f F2/D3 binding), which had the identical blast radius unswept. The completed rule: a refuse-this-shape sweep's producer set includes **every generator that MINTS the shape for conformance, the fixture generators included** (`git grep` the shape's constructor across `cmd/*fixtures*` too, not just impl + harness), and landing a *new* refuse-rule obliges re-sweeping **every prior refuse-rule on a related shape** — a refusal family's producers accumulate across sessions. **Enforcement, hard: a close-out that claims "green" MUST have run `scripts/validate-complete.sh` to exit 0 and say so — `go test` green is not the release gate, and a close-out that names "full suite green" without naming the suite is how two gate failures (this fixture blocker AND pass-0b register drift) shipped under one.** (This is ADR-0012 green≠release, with the specific bite that the gate lives in a `main` self-verify and a static register pass, neither of which the unit runner touches.)
  > **Sharpened 2026-08-22 — read the gate's exit FROM the gate, never through a pipe: `validate-complete.sh | tail` returns TAIL's 0 and masks the gate's own exit 1 (earned; a prior close-out shipped on the masked form).** The rule above says a close-out claiming "green" MUST run `validate-complete.sh` to exit 0 — but running it as `./scripts/validate-complete.sh 2>&1 | tail` reports `[exited with code 0]` from **tail**, not the script, because a bash pipeline without `pipefail` takes the last command's status. Line 532 of the script exits 0 only if all six `RC*` are 0; the human-readable tell is its own summary line — `PASS 0 exit 0 · … · PASS 1 exit 1 · …` — where **any nonzero `PASS k exit` means the gate FAILED**, whatever a piped `[exited with code 0]` says. This bit twice: this session's first run printed `[exited with code 0]` over a real exit 1, and the immediately-prior go close-out claimed *"exit 0 on all six passes"* while the transcript's own summary read `PASS 1 exit 1` — the masked exit shipped as a green sign-off. **Enforcement: run the gate UNPIPED to a file and read `$?` (`./scripts/validate-complete.sh >log 2>&1; echo $?`), or `set -o pipefail`; and a close-out that quotes "exit 0" must quote the six per-pass `exit N` values, not a pipeline's status.** Same family as "presence is not validity" (a green `plan` that made no call) — here a green *exit* that was never the gate's. The nonzero this session was itself instructive but NOT a code defect: the six `peer_issued` FAILs were a sibling's leftover peer squatting `PI_PORT` 9401 (core-py's documented hazard — re-run with `PI_PORT=<free>`), a cross-session environmental collision, not a go regression; re-run clean on 9411. **No new discipline in the C-1..C-4 corpus work itself** — the de-version fold RE-APPLIED the standing "a Skip-on-missing-file guard is only a guard if its path is live" rule (the PASS 0 `[ -d …/v767 ]` guard and `corpus.Check()`'s `ErrAbsent` both went quiet, exactly as predicted, when arch deleted `v767/`), recorded per the close-out floor; the only rule earned is the pipe-masks-exit one above.
  > **Third manifestation 2026-09-06 — pass 0b flips from a SIBLING'S spec-move alone, so a green go-code diff is NOT evidence the gate still exits 0 (py caught it; no new discipline, the enforcement is the same "run the gate unpiped to a true exit 0").** The cycle-5 close-out (`2026-09-05-b`) claimed "exit 0 all six passes" and had NOT been run to a true exit 0: pass 0b (the static conformance register, no peer) was exiting 1 on `registry.v16_ttl_ceiling_reread [was PARTIAL]` — a baseline entry that stopped applying because arch's REGISTRY v1.17/v1.18 citations began resolving, flipping the check PARTIAL → RESOLVED **with zero change to go's tree**. The baseline was last written cycle-2 `be35f90`; four go commits landed after it touching only tree/content, all unit-green, all vet-clean — and pass 0b was red the whole time, invisible to every go-scoped signal because the input that moved was a *spec repo*. The tell: pass 0b reads the register against a committed baseline, and the register resolves citations against `../entity-core-protocol` and `../entity-system-architecture` — so **any arch spec bump can flip a citation's resolution and drift the baseline without a single go byte changing.** Re-pinned (`go run ./cmd/conformance-register -write-baseline`, one line removed — a gain, not a regression), pass 0b → exit 0, full gate re-run unpiped on free ports to a true `PASS 0..4 exit 0`. **Enforcement (unchanged, just re-stated with the new trigger): after any arch spec move — and ALWAYS before a close-out — run `go run ./cmd/conformance-register -check` (or the whole gate unpiped) and read its own exit; a green `go test`/`go vet`/unit suite is silent on a pass-0b baseline drift, because the drift's cause lives in a sibling repo.**
  > **Fourth, 2026-10-08 — editing a `Declare` description is editing a citation (candidate rule, second shape after 2026-10-07's string-built citations).** Re-wording `authz_grantee_1`'s description to `… as amended by core post-0.8.3.25 rev 8 R-i: …` gave PASS 0b `NO_CITATION`: the register parses an amended citation only when a section ref follows it (`… rev 8 R-i (§5.2/§5.5): …`, the form `authz_revoked_1` already used). **Enforcement: after touching any `r.Declare(` string, run `go run ./cmd/conformance-register -check` (seconds, no peer) before starting the gate**; the gate is 20 minutes to the same answer.
  > **Third shape, 2026-10-18: a word in the prose that parses as a citation kind.** The eleven `session_amend_*` descriptions said *"(amendment 0.8.3.28 D-1)"*. The register reads *amendment* followed by a number as an amendment citation, resolved "Amendment 0", found no such section, and marked all eleven `PARTIAL`. Rewritten as *"(post-0.8.3.28 D-1)"*, they resolve. **This is the third bite in a third shape**, after string-built citations (10-07) and an amended citation with no section ref (10-08). The enforcement is unchanged and it worked: `go run ./cmd/conformance-register -check` before the gate caught it in seconds, where pass 0b would have taken twenty minutes. **Ratified as a habit, with that command as its enforcement point:** a `Declare` string is parsed, so check it like code.
  > **Sharpened again 2026-09-04 — the http-poll port collision is WORSE than the PI_PORT one, because its FALSE FAILs are indistinguishable from a real conformance defect, and the peer FAIL-OPENs on its own bind failure (candidate — the pre-flight guard is the enforcement point; cost a full bisect to attribute).** The 9401 hazard above produced `peer_issued` FAILs recognizable as a posture artifact. A leftover peer squatting `POLL_PORT` (9451, the `--http-poll-addr` listener) is nastier: `entity-peer` logs `WARNING: http-poll listener: … address already in use` and CONTINUES with **no content server**, so `serving_mode` 404s EVERY in-scope serve — ~23 checks — and the gate scores them as conformance FAILs that look exactly like a real serving defect. This session's go gate read `PASS 1 exit 1` with 23 `serving_mode` FAILs on a clean tree; only a `git stash` bisect (clean `c14a1d3` reproduced identically → not my diff) plus tracing the peer log to the bind WARNING (A1, trace the value — the tell was `content_get_in_scope_status 404, want 200` while `pass 2`'s namespace-scoped serving PASSed) attributed it. **The peer's warn-and-continue is a fail-open on its own configuration (the "a control MUST fail closed on its own config" discipline, applied to the serving listener surface); the gate must fail closed for it.** Enforcement, landed: `validate-complete.sh` now PRE-flights `POLL_PORT` and `POLL_PORT+1` (a bare `/dev/tcp` connect BEFORE the peer starts — a squatted port IS listening, so an *after*-start liveness probe cannot tell the target's own listener from the squatter's) and aborts exit 2 with the free-port re-run command rather than emitting false FAILs. Two sub-lessons: (1) run the gate on free ports on any box that has run peers this session (`POLL_PORT=<free> PI_PORT=<free>`), and never label a `serving_mode` FAIL a defect without checking the target log for the bind WARNING; (2) a bash gotcha caught building the guard — `exec 3>&- 2>/dev/null` redirects the SHELL's stderr to `/dev/null` for good (an `exec` with a redirection applies it to the current shell), which silently swallowed the abort message; close an fd with a bare `exec 3>&-`. **Re-application of "fail closed on own config," not a novel discipline** — recorded because the enforcement (pre-flight port guard) is concrete and the false-FAIL-vs-real-defect indistinguishability is the new, sharper bite.
  > **Completion on the CHECK axis (2026-08-19, §4.3 set-resolver-config close-out — no new discipline, recorded per the floor).** The producer-sweep rule above is written for a refuse-*shape*; the same blast-radius holds one axis over, for landing a new *validate-peer check*. Adding `v15_dispatch_config_refused` / `v16_ttl_ceiling_reread` was `go test`-green and `validate-peer -category registry`-green, and STILL failed the gate at **pass 0b** — the static conformance-register (`cmd/conformance-register/baseline.json`) flags any check whose citation is newly unresolved, and a new check is by definition newly-present. So a new check's producer surfaces are: the **type-count guards** (`core/types/types_test.go`) when it adds a type, and the **conformance-register baseline** (re-pin with `go run ./cmd/conformance-register -write-baseline` once the citation is confirmed grounded) — both static gates a green `go test` and even a green single-category `validate-peer` run do not touch. This is the same "name the suite, run `validate-complete.sh` to exit 0" enforcement, with the bite that the two gates a new check trips are **passes 0 and 0b**, upstream of any peer.

---

- **The gate builds the validator on EVERY pass (`go run ./cmd/validate-peer`), so editing `cmd/` while it runs makes one run measure two check sets (2026-11-24).** Added a row mid-run; later passes would have scored a different set than earlier ones, under one reported result. That run was stopped and discarded. **Enforcement: freeze the tree for the whole gate run** (docs under `docs/status/`, `docs/outbox/` are safe); a run whose `cmd/` changed underneath it is not a result.
- **Re-expecting a row to an EARLIER check's refusal code silently removes the LATER check's wire coverage (candidate, 2026-11-24).** DRAFT 2 put provenance before SB1, so `sb1_subscribe_adversary_rejected` now answers provenance's code, and nothing on the wire drove SB1's own refusal any more. Fix: a row that reaches the later check past the earlier one (`dt2_sb1_…`: a provenance-valid token held by another principal), with a control that the same token is accepted from its holder. **Enforcement: when a reorder moves a row's expected code, ask which check the old code proved, and drive it past the new one.**


## Size the run to the claim — targeted rows by default, the full gate only for a number (2026-11-25)

**The default is the rows that changed**, against the peers they concern: `validate-peer -addr … -category <cat>
-only <cat>.<row>,…`, on a `peer-manager` peer of each type. About 30 s per implementation. That is the evidence
for a new or changed row, and for most packets.

**The full `validate-complete.sh` run is for a published or re-anchored number:** a proposal fold arch asked to
measure, or a cut. Even then, run **one format per implementation** unless the change touches hashing or the
active format. Both formats × three implementations is roughly an hour; it was run once on 2026-11-25 for `-P`'s
fold, as a one-off, not the standard. **Say in the packet which you ran**, so a targeted
result is never read as a re-measured number.

**Restated by the operator 2026-12-09, because it had drifted back to "both, every round":** SHA-256 at every
oracle. **SHA-384 only when the diff touches a format-sensitive path** — `core/hash`, `core/ecf`, entity
construction, format negotiation (§4.5a), blob/content production — **or adds a row that authors an entity**
(the `NewEntity` producer trap, 2026-12-09: use `NewEntityFormat(AlgorithmSHA256, …)` for anything the floor
pins), and once at a cut. **Go runs the SHA-384 pass for the cohort's rows; rust and py run SHA-256 only** unless
their own diff is format-sensitive. Arch's "both formats" in a packet is a default, not a ruling: say which you ran.

**The gate is ~5 minutes since `af047b3c`** (passes 6 and 8 run beside pass 1; `PARALLEL=0` is the old order).
What is left is real waiting: `network` 61 s of pass 1's 132 s (reconnect and demotion timers), then `liveness`,
`origination`, `local_files` ~10 s each.

## Scheduling races are invisible on a multi-core box — run the suite starved

- **Removing a behaviour ripples to every consumer that relied on it, and a fixture is a consumer (2026-10-25, C DRAFT 2; no new discipline).** This is the producer-sweep rule above, run in reverse. Deleting auto-binding was unit-green, and every new row passed against a live peer. The first gate run then failed four `behavioral_v33` TV-A4 rows. Their fixture put each attestation with its signature carried, then verified it later with nothing carried, so it was asserting the removed behaviour as setup. **Enforcement:** when you delete a behaviour, `git grep` the validator for fixtures that depend on it, here *"carry it, read it back later"*. Then run the gate unpiped. A single-category run does not reach a fixture in another category.
- **Trace the value before you keep a theory, including your own (2026-10-25).** A one-off pass-6 `400` looked like the new fixture competing in identity's lowest-hash chain walk. The hashes in the peer logs pointed opposite ways in a failing pass and a passing pass, which ruled it out in minutes, before any fix shipped as the cause. The cause stays open and is reported as open. **A1, applied to a hypothesis about your own diff.**
- **A scheduling race is invisible on a multi-core box — the gate must run the suite STARVED (`make test-starved`, GOMAXPROCS=1, repeated), because `make race` stays green on a lost UPDATE (candidate, first bite 2026-08-23, `fb6d461`; browser-rust's release gate surfaced it, and only on a loaded machine).** `ext/publishedroot`'s undebounced publisher spawned one goroutine per tracked-root advance, each carrying a CAPTURED root hash; under contention those reorder and a late goroutine holding an OLD root could publish it LAST, stranding the published root behind the tracked root — a §6.5.6 convergence FAILURE. It passed `make test`, `make race` (it is not a data race, so the detector is green on it), all 45 curated commits, a standalone published-tree run, and a fresh clone — every one on an unstarved `--cpus=8` box, where async goroutines schedule in near-order and it converges every time. It failed exactly once, on a loaded machine during a gate run. The measured tell was `seq > writes` with `converged=false`: the work was done, the WRONG root landed last (a lost update, not the "dropped tail / lost wakeup" the test's own message theorized — trace the value, A1). **Two enforcement points, both landed: (1)** the specific regression is pinned deterministically by `TestOnTreeChangeRecordsNewestInSlot` (asserts the coalescing slot holds the NEWEST advance and the drain publishes it — 100%, runs in plain `make test` on any box); **(2)** the general class is netted by `make test-starved` — `GOMAXPROCS=1 go test -count=N` across all modules, the lever that reproduces this on demand (~3/8 at count=1 pre-fix). Run it as a release-gate step ALONGSIDE `make race` and `validate-complete.sh`; the two detectors are orthogonal — starvation exposes reorder-dependent logic races, the detector exposes memory races, and neither sees the other's bug. When you add async coalescing/debounce/hook-fanout code, add a deterministic newest-wins/convergence test AND lean on `test-starved`; a green multi-core suite is not evidence a scheduling race is absent, it is evidence the scheduler hid it.
  > **Gate-step note (2026-09-17): `make test-starved` can fail on this box with `chdir /src/ext: permission denied` — a podman rootless mount-permission artifact of the CONTAINER target's per-module `cd`, NOT a build failure, and its tell is a contradiction (a log ending `make: *** Error 1` beside a masked `exit 0`, or `[build failed]` with a `permission denied` line above it, not a compile error). When you see it, DON'T chase it as code: run the detector host-native — `GOMAXPROCS=1 go test -count=3 ./core/... ./ext/... ./cmd/...` — which is what the target runs, minus the container. Same "read the actual error/value, not the summary or the exit" family as the pipe-masks-exit rule; recorded because a container FS artifact reads exactly like a code build failure and the next seat will hit it. (No novel discipline; this whole 2026-09-17 session was a batch of workbench-routed fixes — rows 2/3/6/7/8/10/11/12/13/15/16/17/21 — each re-applying existing disciplines, verified by the routing party's own repros run against this tree via their `replace` directives, with the gate/race/starved all green.)

---

## An async-on-contention defer creates a stale-read hazard for synchronous consumers

- **An async-on-contention DEFER creates a stale-READ hazard for every synchronous consumer of the state it defers — a distinct shape from the lost-UPDATE above, and one that GOMAXPROCS=1 starvation HIDES because it needs real parallelism (ratified 2026-08-30 — second bite of the `go apply(...)`-behind-a-`TryLock` class; workbench-go's burst reproducer surfaced it, ten days after it was written).** `core/tree.RootTracker.applyEventWithDepth` spawns the incremental root apply to a goroutine when the per-prefix lock is contended and returns before it lands, so `OnTreeChange` reports done while the cached `system/tree/root/{prefix}` still lags the live index. The AutoVersioner runs strictly AFTER the tracker on the same event *"so the tracked root is settled before we read it"* — but the defer breaks exactly that invariant: `fire()` read `tracker.Root()`, got a root missing the triggering (last-of-burst) write, built a deficient `versionRoot`, and the dedup check silently no-op'd the emit. Terminal, because a burst's last write has no next event — the *"symmetric last-burst-write loss."* Traced, not theorized (A1): under load with `ENTITY_AV_TRACE`, the failing run printed `[root-tracker] ASYNC-SPAWN … path=…/a-4.md` for the exact lost path, then `fire … dedup … no emit` — **zero CAS retries, zero no-tracked-root**, refuting the source comment that credited the CAS loop with closing this. It was invisible three ways the publishedroot bug was too (`make test`, `make race`, a fresh clone) PLUS one more that is the new teeth: **`make test-starved` (GOMAXPROCS=1) actively SUPPRESSES it** — with one runnable goroutine the spawned apply drains before `fire()` reads, so the settle-race never opens. Starvation nets the lost-UPDATE reorder; only real parallelism nets this stale-READ. **Fix + enforcement, both landed:** the tracker counts in-flight async applies per prefix and exposes `CurrentRoot`, which recomputes from the live index (authoritative, monotonic under a write-only burst → cannot regress or phantom-delete) whenever an apply is pending and keeps the O(1) cached-root adoption otherwise; `fire()` reads through `CurrentRoot`. Teeth: `core/tree.TestRootTracker_CurrentRootReflectsPendingAsyncApply` is DETERMINISTIC (holds the prefix mutex to force the defer, asserts `CurrentRoot` ≠ the lagging `Root`; mutation-verified RED when `CurrentRoot` delegates to `Root`), and `ext/revision.TestAutoVersion_CapturesEveryWriteUnderConcurrentBurst` is the parallelism net (RED on iter 0 pre-fix under `-race`). **Enforcement, general: when you add an async-on-contention path (`go work(...)` behind a failed `TryLock`), `git grep` every reader of the state it defers and confirm each is safe under the lag — a read-through that recomputes, or a pending-guard; a synchronous consumer that trusts "the hook ran" reads stale.** And add a DETERMINISTIC forced-interleave test (hold the lock, assert the read-through), because neither `-race` nor `test-starved` will catch a parallelism-gated stale read — the third detector this repo now owns. (Same finding also flags `ext/publishedroot/publisher.go`'s `tracker.Root` read as sharing the shape — reported to meta, not fixed here: it republishes on later events so it is not terminal.)

---

## A conditional assertion inside a check can silently no-op

- **A conditional assertion inside a check can silently no-op, and the summary PASS row cannot tell you it ran (ratified 2026-08-17 — a peer corrected around it).** `request_ttl_zero_and_overflow`'s no-ceiling probe fires only when the connection cap is nil-expiry, and the CAP-6 `ingest_rejects_unrepresentable_expiry` control runs only if the round-tripped normal-expiry token is honored — a skipped branch and an exercised one both print `PASS`. core-rust, validating the `(u)` check, *"checked the check's own message rather than the PASS row"* to see whether the branch ran, and said so. **Enforcement, both halves: (1) a conditional probe MUST report in its own PASS message whether the conditional branch executed** (as these two do: `"; no-ceiling overflow minted NO expiry…"`, and the control's honored-first gate that otherwise `SkipCheck`s), so a no-op degrades to a visible SKIP, never a silent PASS; **(2) verifying a check against a sibling, read the per-check MESSAGE, not the summary PASS/row-count.** Same family as ADR-0012 (green ≠ correct if the assertion didn't fire).

---

## When a check cannot be teeth-tested against a failing peer, carry the teeth in the check

- **When an oracle check cannot be teeth-tested against a failing peer, carry the teeth IN the check (2026-08-17).** The usual proof — run the check against a pre-fix commit and watch it go RED — is blocked when no failing peer is buildable: go never had the defect, and the git boundary forbids checking out a sibling's pre-fix commit (`entity-core-{py,rust}`). The CAP-6 ingest check instead embeds a **negative control**: a round-tripped *normal*-expiry token must be **honored first**, proving the construction reaches the expiry check, so a refusal of the hostile variants is attributable to the expiry rather than to a corrupted granter/chain; if the control is refused the check **SKIPs, not PASSes**. A hostile-input check whose valid-input control is never asserted is a candidate false-pass. (This is ADR-0012's mutation-has-teeth applied to a wire check — not a new invariant, a new place to apply it.)

---

## A byte-fidelity round-trip check is blind on three axes

- **A byte-FIDELITY round-trip check authored over a peer's OWN codec is blind on THREE axes at once, each of which independently makes a decode→re-encode the IDENTITY, so the check passes with the fidelity bug fully live — the discriminating fixture is bytes the codec cannot author, staged into a FRESH entity, spliced RAW (candidate, first bite 2026-09-15, core-rust found it in their tree and asked why our round-trip check missed).** core-rust's `handle_merge` rebuilt each `source_envelope` entity's data from a decoded `ciborium::Value` (which cannot hold raw bytes), losing any byte a canonical encoder would not author; the ingested binding then resolved to nothing while merge reported 200 applied. `tree_operations.roundtrip_verify_entity` — the right check in the right place — missed on three axes: **(1) canonical fixture** — an `ecf.Encode`-authored entity re-encodes to itself, so the round-trip is the identity; **(2) same-peer copy** — extract-and-merge into the same peer that already holds the entity under its true hash from `put_entity`, so the binding resolves from the prior copy even if merge stored a re-encoded one elsewhere; **(3) harness re-encode** — the harness built `source_envelope` through `interface{}`/`ecf.Encode`, canonicalizing the non-canonical leaf BEFORE the peer saw it. Measured, not argued: with a lossy re-encode injected into go's `handleMerge`, `roundtrip_verify_entity` stayed **PASS** while the new check went **FAIL (404)** on the same peer — the three axes are real and this fixture defeats them. go itself is immune by construction (`Data` is `cbor.RawMessage`; `EncodeHashable` embeds it verbatim; `MemoryContentStore.Put` recomputes the hash and refuses a mismatch — driven, not read), so the mutation is how the check's teeth are proven (a sibling's pre-fix commit is out of reach across the git boundary). Enforcement: a fidelity round-trip oracle uses a **non-canonical CBOR fixture** (`0xA1 0x61 0x76 0x18 0x01` — `{"v":1}` with `1` non-minimal; valid, no encoder authors it), on a **fresh entity the target has never held** (its only route into the store is the ingest under test), **raw-spliced** into the request (never round-tripped through `interface{}`/`ecf.Encode`, or the harness launders it), with a **canonical positive control that SKIPs-not-FAILs** if it does not itself round-trip (carry-the-teeth: else a non-canonical failure is unattributable). This is the corpus-coverage law ("a LOCK proves agreement only on inputs the corpus contains") + carry-the-teeth, on the specific axis of byte-fidelity round-trips — recorded because the three named axes are concrete and each must be defeated. Teeth: `cmd/internal/validate.merge_noncanonical_byte_fidelity` (`TREE §5.2, V7 §1.8`), mutation-verified RED against the injected lossy re-encode. Owed: the 3-way drive (rust post-`23513a0`, py). **Companion, no new discipline (the §1.8 sweep, 0.8.2.23, reaching a surface it did not name):** the merge `source_envelope` rides inside `params.data`, so its nested `included` map bypasses `Envelope.ValidateAll` — go now runs `VerifyIncludedKeyBinding(env.Included)` before ingest and refuses a failed `Store.Put` (was silently skipped, leaving a binding resolving to nothing at 200/applied). Enforcement: `git grep` every ingest of a wire-supplied `included` map that does NOT pass the receive boundary and bind its keys there too. Teeth: `core/tree.TestMergeSourceEnvelopeRejectsMisKeyedInclude` (mutation-verified). Code slot (`invalid_params` vs `hash_mismatch`) + cohort MUST routed upstream to the architecture seat.

---

## A state-independent MUST gets driven in only one state cohort-wide

- **PROMOTED 2026-10-06 (c) — second bite, different shape, and this time it was BEHAVIOR at all three seats.** The rule generalizes past connection state: **a MUST that holds for EVERY element of a structure — every state, every chain link, every position — gets driven only at the cheap element, and the defect lives at the others.** §5.1 `is_revoked` must honour a revocation at any link; the only revocation row (`capability.revoked_cap_denied_on_use`) revoked a `request`-minted token, which is a ROOT — the one position a root-only `is_revoked` gets right. go, rust and py all checked only the root's marker while `revoke` writes at the revoked token's own hash; revoking a delegated token was a no-op at every seat, and the row stayed green for its whole life. Enforcement: the K-23 rows (`security.revocation_{intermediate,leaf}_link_denied`, `revocation_marker_delete_refused`, `cmd/internal/validate/security_revocation.go`) drive the intermediate and the leaf, and `TestIsRevokedChecksEveryLink_K23` drives root, intermediate and leaf. **For any new "for every X" row: enumerate the positions, drive at least one that is not the cheapest, and plant the cheap-only implementation — it must turn the row red** (the plant here is the pre-S-7 `IsRevoked`, which went red at go and fails at rust/py live).
- **Instance, 2026-11-09 (cut D, rust's G-R09a-2): the cheap element was a literal.** `continuations.deliver_token_names_one_handler_path_operation` drove §3.6a's scope MUST with a literal `deliver_to` only, and passed at rust `bc1a4f9` where a `*` in `deliver_to` was admitted at install and minted a standing grant. The pattern arms existed only in-process at go. `deliver_to_naming_a_pattern_is_refused_at_install` (`3868897`) drives a `*` in the path and as the operation beside a literal control; red at rust `bc1a4f9` and at go with both refusals planted out, while the literal row stays green. **For a scope MUST, a pattern is a position: drive it on the wire, not only in-process.**
- **Instance, 2026-12-21 (rust's G-21j-3): the cheap state was a creation.** Every `subscriptions` row read the notification a `put` delivers, so SUBSCRIPTION §2.2's *"`hash` absent on delete"* was driven in no state, and rust carried the removed hash there with the suite green. It surfaced only when a consumer acted on the deletion: disk-sync's candidate 2, whose put took the hash as the entity (`400`, a lost marker the only trace). `notification_deleted_carries_no_hash` (`124c49b7`) removes the subscribed binding and judges the raw members (present with any value FAILs). **A message type with per-event shapes is driven once per event, or its rarer shapes are unmeasured.**

- **A wire probe reaches a STATE-INDEPENDENT `[MUST]` only in the cheap-to-reach state, so an "in any state" clause is driven in exactly ONE state cohort-wide and no cross-impl run catches a regression on the arm nobody dials into — a probe DIALS IN, and reaching the expensive state (established, mid-handshake) is written as SETUP rather than as a state under test (candidate, py earned it 2026-09-02).** §4.7 row 10 (an unknown connect op → `400 invalid_request`) is "in any state," but every seat's `connect_unknown_operation` probe sends the unknown op on a FRESH connection, so the established arm went untested in all three harnesses; py's established boundary was actually wrong there (it answered `409` for the connection's STATE when the defect was the operation's NAME), and no cohort run could have said so because the cohort never drove that arm. go was already correct (`execute.go`: the unknown-op switch runs AHEAD of the state branch), so **this bit go's COVERAGE, not its behavior** — hence candidate, not ratified here. Enforcement: for a state-independent MUST, drive it in the EXPENSIVE state too and carry an in-probe control that the expensive-state branch still discriminates (here `connect_unknown_operation_established` sends `frobnicate` on an established connection → `400`, with a control that a `hello` in the same state → `409 connection_already_established`; if the control does not hold the branch is degenerate and the check WARNs rather than PASSes). Same family as carry-the-teeth: the arm you do not exercise is the arm that ships wrong. Teeth: `core/protocol.TestFold0902_UnknownConnectOperationIsInvalidRequestInAnyState` (mutation-verified — moving the unknown-op switch below the state branch reddens step 1). A related applicability control landed the same session: `connect_ping_before_hello`'s "peer must serve ping" caveat is now ASSERTED (`pingServedOnceEstablished`) instead of prose, so a peer that does not serve ping SKIPs the row rather than the `409` quietly failing a peer that conformantly answers `400`.
- **Instance 2026-10-18 (an order test): the authored row was the WELL-FORMED one.** §4.7 orders a connect operation `501` → `409` → step 4 for *every* member set. go's `TestConnectOperationMembersAtStep4` had one authored row, and it wrote a correct `audience`, the one input S-5's pre-branch audience gate lets through. So the test was green while go answered `400` ahead of `501`/`409` to keystone's `author`+`expires_at`-with-no-`audience` (G-K32-1). **For an order row, the input that discriminates is the one an EARLIER, WRONGLY-PLACED check would refuse. Drive the input that check refuses, not the one it passes.** Enforcement: the test's G-K32-1 rows, and `session_amend_d7_once_on_connect`'s authored arm; both go red against the pre-fix `execute.go`.

---

## An impl-agnostic oracle is mutation-verified only on the seat we mutated

- **An impl-agnostic oracle check we author is mutation-verified ONLY on the seat we mutated — on every other seat it is an unarmed CLAIM, and a spec-field oracle makes it PORTABLE, not ARMED (candidate, first bite 2026-08-31, py caught it).** We shipped `auto_version.burst_convergence_no_capture_loss` reading a spec field (REVISION §6.1 `status.pending`), verified its teeth honestly by reverting go's fix and watching it go RED, and reported it impl-agnostic. It was — and it was **blind on two of the three seats it was built to run against.** `pending` is computed only `if !headVal.IsZero()` (`ext/revision/status.go`, and the same guard rides every impl), so a peer that captured NOTHING for the burst prefix mints no head, reads `pending=0`, and PASSes the check whose entire purpose is that loss. go's own defect leaves earlier captures — and therefore a head — behind, so the go mutation armed the arm that already worked; the total-loss arm was never exercised by the go teeth. py proved it by mutating a py peer to stop capture outright: still 16/16 PASS. **The general law: reverting the fix on the authoring seat verifies the check against the authoring seat's failure MODE, not against the failure the check names on other seats — a portable oracle can be blind on a peer whose defect reaches a different arm of the same field.** Enforcement: when you author a cross-impl oracle check, enumerate the DISTINCT failure modes the named condition can hide (here: partial loss = head + uncaptured path, vs total loss = no head at all) and arm the check against each, not only the one the authoring seat exhibits; a spec-field oracle proves portability, and the mutation on your own seat proves only the arm your own bug reaches. Fix: convergence now requires `pending==0 AND head present` (`cmd/internal/validate/auto_version_burst.go`), closing the blind arm WITHOUT touching `status.pending`'s no-head semantics — that case is unruled (py SA-PY-28) and changing it would unilaterally converge go onto py's reading of the absent case, which the divergence rule forbids. **No new discipline for the fix itself** (it re-applies the fail-closed-control rule and the divergence rule); the earned line is the portability≠armedness law above. Owed onward: SA-PY-28 (arch rules the no-head arm; if go adopts py's reading the check is armed on all three seats with no further change), and rust's `guarded_publish` last-advance drop, which rust filed as found-not-fixed (same shape as our `ext/publishedroot`).
  > **Second bite, 2026-09-04 — the COVERAGE axis of the same law: a cross-impl oracle authored for a rule that spans N operations, scoped to the ops the AUTHORING seat's own measurement flagged, is blind exactly on the ops where the divergence is live on OTHER seats — and go-on-go cannot see the gap because go is conformant on all of them (rust + py both caught it).** The type-op 404 gate (`cmd/internal/validate/typeext.go`) probed only `converge`/`adopt`/`reconcile` — the three §12.2/§12.3 MAY ops go's own §3.3 measurement had named — and skipped `compare`/`compatible`, the §7.2/§7.3 SHOULD ops all three seats build and the row where PROPOSAL §6a.3's `not_found`→`type_not_found` narrowing is ACTUALLY live. So rust's and py's row-4 fix was cross-impl-invisible: rust's own `type` score was byte-identical before and after their fix, which is why rust asked go to EXTEND the gate rather than report it verified. Same law as the arm-blindness above, one axis over: there it was the *arms of one field*, here the *operations one rule spans*. **Enforcement: read the op-scope of the rule from the SPEC/PROPOSAL text itself (§6a.3 governs row-4 AND the MAY ops), enumerate every operation it names, and probe each — not only the ops your own seat's incident surfaced; the tell you under-scoped is that YOUR seat passes every probe while a sibling's live divergence sits on an op you did not add.** Companion defect the same review (rust caught): the check `SkipCheck`'d a conformant not-implemented `501`, and a SKIP counts as a failure — so a rust peer that builds 3 of 6 ops exited the suite 1 with zero failing rows, while the roundtrip row above WARNs the identical `501`. **A check that degrades to "not testable" on a CONFORMANT peer posture WARNs; SKIP is for "setup could not run" — and it matches the verdict of the sibling check probing the same op.** Both are re-applications (the every-surface/census rule on the op axis; "a skip counts as a failure," ADR-0012) — **no new discipline minted**, per the close-out floor; recorded because the coverage-scope shape is the second bite and the enforcement point (probe every op the rule's text spans; WARN a conformant not-implemented) is concrete. Fixed at `<this commit>`: `op_{compare,compatible}_missing_type_404` added, `runMissingType404` WARNs on `501`; 3-way live: go 35P, py 35P, rust 29P/6W/0F/0S. The sibling-report half — my report said "rust not re-measured — re-confirm" and treated rust as nothing-owed — re-applied the standing sibling-negative rule (a negative about a sibling needs an exhaustive named search, not a ledger inheritance): rust DID owe row-4, measured only when I finally drove its peer.

---

## Proving a producer-side artifact is consumable: drive the consumer's real dereference

- **A self-authored proof of a deliverable a DIFFERENT impl consumes must exercise the CONSUMER's actual dereference, not a producer-convenient path that shares the producer's blind spot (earned 2026-08-20, browser-rust caught it — the C-7 B4 false-green).** I stood up go's federation publisher leg and "proved it end-to-end" by driving go's OWN consumer at it cross-container — and reported it done. The publisher signed a `root_hash` it did not serve (a hardcoded literal, not the served trie root); browser-rust's consumer fetches the signed root **by its content hash** as its first step and 404'd immediately, while my go proof passed because it verified the signature *value* over the hash and walked leaves by *path* — it **never dereferenced the signed root by its hash**, the exact operation whose failure IS the defect. This is "Go-on-Go passes deceptively, the cross-impl FAIL is the true signal" on a new axis: not a shared writer/reader helper, but a **shared verification harness that inherits the producer's leniency**. A go consumer built beside a go publisher tests what go emits, not what the contract requires; the one dereference that distinguishes a served root from a signed-but-absent one is the one a producer-convenient walk skips. **Enforcement: a proof that a producer-side artifact is CONSUMABLE must (1) perform the consumer's real entry dereference — for a published root, `GET /content/{hex(rootHash.Bytes())}` must resolve — and (2) carry a negative control (a wrong/old hash must 404), so the check is shown to discriminate; and a go-on-go pass is NEVER the gate for a cross-impl deliverable — the cross-impl drive is.** Teeth: `scripts/federation-publish.sh probe` fetches the signed root by hash with the old fake hash as the negative control; `cmd/publish-fixture` now publishes `tree.BuildTrieForPrefix(...)` (the real served root), not a literal.
  > **Sharpened 2026-08-20 (B4 half-2, browser-rust caught it AGAIN — the same rule one hop deeper).** Half-1's enforcement — "`GET /content/{hex(rootHash.Bytes())}` must resolve" — was satisfied while the served root was the canonical EMPTY node: `cmd/publish-fixture` wrote entries through `nli` (NamespacedIndex, keys `/{peer}/system/...`) but built the trie through the raw `li`, so `li.List("system/")` matched nothing → `BuildTrie(cs, nil)` → empty root, no error. The signed root verified AND served by hash (half-1 green), and still resolved zero keys. It stayed invisible to go-self because `cmd/fetch-published-fixture` resolves leaves via `FetchTreeLeafPointer` — a **path-index** lookup served straight from `li`, which never walks the signed root trie — so go's own consumer's terminal operation was never the root walk. Two enforcement gaps this exposes: **(1) the consumer-dereference the proof must perform is resolving a KEY THROUGH the signed root, not merely fetching the root by hash** — a root that serves-by-hash but resolves zero keys passes "the root resolves" and fails the contract; the dereference under test is the trie walk to a leaf (`tree.CollectAllBindings(cs, root, "")` in-process, `GET`-walk CHAMP-by-hash on the wire), with a negative control that a wrong/empty root resolves 0 keys. **(2) A writer and reader of one served structure MUST share one key space** — `nli` (writer) vs `li` (reader) disagreed silently and `BuildTrieForPrefix`'s list-with-relative-prefix / trim-with-qualified-prefix shape returns empty rather than erroring exactly when they disagree, so `git grep` the publisher for a `.List(`/`BuildTrieForPrefix` whose index arg differs from the index the entries were `.Set` through. Teeth: `cmd/publish-fixture/main_test.go` `TestPublishedRootResolvesEveryKey` (RED with `li`, GREEN with `nli`) + `TestPublishedRootWalkDiscriminates` (bogus + empty root → 0 keys). **No new discipline earned** — this is the half-1 rule with its dereference-target corrected from "root fetches" to "a key resolves through the root," recorded per the close-out floor; the go-self walk is a REGRESSION guard, the cross-impl drive is still the gate.

---

## A harness must transmit a resource limit through the channel the peer reads it from

- **A conformance harness must transmit a resource LIMIT through the SAME spec channel the peer READS it from — a limit sent on the wrong channel does not error, it silently DEFAULTS, so the tell is a boundary that equals the peer default, never a failure (earned 2026-08-22, the compute cross-bless did not lock — same deceptive-green family as "Go-on-Go passes, the cross-impl FAIL is the signal," on the axis of a shared DEFAULT).** The 362-vector compute cross-bless read `361/362` for a week: `cv9a-map-depth-exceeded-contains` (and `recurse/tail-sum`) forked because the wire driver (`cmd/internal/compute-corpus/peeremit.go`) sent only `params.budget` (operations) and EXTENSION-COMPUTE §5.2 sources the DEPTH limit *only* from the capability's grant-level `constraints["system/compute"]["max_compute_depth"]` (ENTITY-CORE-PROTOCOL §5), never from a param. So every depth-sensitive vector ran at the peer default depth (1024) and returned the full array where the in-process eval returned `depth_exceeded`. It was invisible go-on-go (both sides defaulted → agreed) and surfaced only cross-impl. **It compounded with a real go HANDLER bug on the same read:** `initBudget`/`reactiveBudget`/`EvaluateAtPath` read `constraints` off the capability TOKEN's top level (`cap.Data["constraints"]`), but per §5 `constraints` is a GRANT-level field (`grants[].constraints`; the token has no top-level `constraints`), so a compute depth/ops constraint had reached the evaluator *nowhere* since v0.8.0 — the field `HandlerContext.MatchingGrant` ("grant entry that passed CheckPermission (for constraints)") existed for exactly this and was unused. Two enforcement points: **(1)** for any resource limit a harness reproduces on a peer, confirm the *channel* — grep the handler's `init*Budget`/limit-read for what field it consults, and drive the limit through THAT (here: mint a cap whose matching grant carries the constraint via `SendExecuteWithCap`, not a param); the acceptance proof is a route-A-vs-route-B LOCK (go-in-process vs go-over-wire, `cross-bless` 362/362), which is what a silent default cannot pass once the vector is depth-sensitive. **(2)** a handler reading a §5 grant-level field (`constraints`, and its siblings) off the token top level returns nothing for every conformant capability — `git grep` reads of `constraints` in a handler and confirm they resolve the MATCHING GRANT (or scan the token's grant entries), never `token.Data["constraints"]`. Teeth: `ext/compute/depth_constraint_test.go` (grant-level `max_compute_depth` lowers the budget through `initBudget`; mutation = strip the constraint, default stands) + the go-on-go wire LOCK; the §5.2 pseudocode that misled the read (`capability.data.constraints`) is routed as spec-issue `2026-08-22-a` so rust/py don't inherit the same silence — the cross-impl re-drive of the 362 corpus is the confirmation that owes.

---

## A wire check must not discriminate on an unruled / cross-impl-divergent semantic

- **A wire conformance check MUST NOT discriminate on a value that depends on an UNRULED / cross-impl-divergent spec semantic — such a check tests the contested reading, not the feature; it passes only against the impl that shares its reading; and its green is a false signal that ONLY a cross-impl run exposes (ratified 2026-08-18/19, rust caught it — a second bite of "Go-on-Go passes deceptively, the cross-impl FAIL is the true signal," on a new axis).** `registry.v15_dispatch_grammar` (08684b2) tried to observe the §4.1a *matcher grammar* by watching `resolved` vs `chain_exhausted` — but "does an UNMATCHED name still resolve?" **is** the §4.1 step 2 *filter* question, which is unruled and go/rust read opposite (go: unmatched → unfiltered → resolved; rust: unmatched → scoped away → chain_exhausted). So the check measured the filter, encoded go's reading, passed go-on-go, and FAILed a conformant rust peer — a false conformance signal (ADR-0012). Worse, the negative-match row (the only one that distinguishes our grammar from `path.Match`) IS inherently the contested filter case, so **no honest wire check exists here until §4.1 is ruled** — the grammar's teeth belong in-tree (`glob_dispatch_test.go`), where they are uncontested. The published-root path fix this same session was the *sibling* bite (shared writer/reader helper → Go-on-Go green → Rust consumer caught the EISDIR), so this pattern bit **twice this session** and is ratified. **Enforcement: before landing a wire check, name the exact observable its PASS/FAIL turns on, and confirm every conformant impl agrees on that observable under the SETTLED spec; if the discriminator rides an open spec-issue (or a `git grep ../entity-core-*` shows a sibling reading it differently), pin the feature in-tree and DEFER the wire check with a comment naming the spec-issue.** A green wire check that can only be green on the impl that wrote it is not evidence — it is the deceptive-green trap wearing a conformance badge. (Removed; §4.1 step 2 routed as spec-issue `2026-08-19-a`, concurring with rust.)
  > **Forward half, 2026-08-19 (a) — a check deferred for an UNRULED discriminator is a REVISIT obligation on the ruling, not a permanent grave; and the same check text flips from deceptive-green to true-signal the moment the semantic settles AND every conformant sibling is verified to agree.** §4.1 step 2 was ruled at [1.14] (`86643f8`) — the filter discriminator is now settled — so the deferral reason changed from *semantic* (unruled) to *sequencing* (arch's §4 ruling that round: constructible only once rust + py also land row 2, else it FAILs a not-yet-landed conformant peer). The v15 filter vector therefore STAYS pulled, now for the sequencing reason, and the revisit is recorded in the check's own comment (`cmd/internal/validate/registry.go`). **The sibling grammar check went the other way and proves the rule's teeth:** `name_constraints`'s grammar was *also* unruled and its wire vector was withheld — but 1.15 SETTLED it, so `name_constraints_grammar` became constructible, and a cross-impl run (not go-on-go) confirmed it: **go + py PASS, rust FAIL** on a settled semantic. A FAIL against a settled-and-cross-impl-verified discriminator is a TRUE conformance signal (rust owes the landing); a FAIL against an unsettled one is the deceptive trap. The enforcement gains one clause: **when the spec-issue a deferred check named is CLOSED, re-evaluate the check — (a) is the discriminator now settled? (b) does a cross-impl run show every conformant impl agreeing? Only then land it; a green-on-author-only recheck means it is still riding contested ground.** No new discipline (the forward reading of the same rule); recorded because the revisit is the step a "deferred pending ruling" note otherwise silently drops.
  > **DISCHARGED 2026-08-19 (b): the filter vector's revisit fired and it landed as `v4b_meta_resolver_filter_fail_closed`.** The two-clause test above was run, not asserted: (a) the §4.1 step 2 discriminator is settled ([1.14], `86643f8`); (b) a cross-impl run — not go-on-go — shows every conformant impl agreeing: **go + rust + py each PASS registry 15/15**, the vector green on three independent codebases (peers built fresh at rust `898e55b`, py `1cb7c01`, the row-2 landings the sequencing gate named). The construction is the fail-closed teeth: a name that is BOUND (so the chain WOULD resolve it) but matches no dispatch rule must narrow to `chain_exhausted`, with a positive control (catch-all rule → the same name resolves) that SKIPs rather than PASSes if the setup can't reach resolution — the wire form of ADR-0012's carry-the-teeth. Release gate `validate-complete.sh` exit 0, all six passes. **No new discipline earned** (per the close-out floor): v4b re-applied the two recorded rules verbatim — the settled-discriminator-plus-cross-impl-agreement gate (this block) and carry-the-teeth (ADR-0012) — and the deferral comment in `registry.go` is rewritten from "held, sequencing" to "landed, cross-impl green." The MATCHER grammar (1.15) stays in-tree: its only distinguishing row is `/`-crossing, unbindable per §6.3, so unobservable on the wire (spec-issue `2026-08-19-b`). The point worth carrying: a "revisit obligation" is only discharged when someone runs the two-clause test and lands or re-defers — a note that stays "STAYS pulled" forever is the same silent drop this rule was written against.

---

## A liveness / demotion vector whose failure is produced LOCALLY tests nothing — the counterpart must be silent-but-OPEN, not un-constructable

- **A negative keepalive/demotion vector must make the ping cross the wire and go unanswered — a counterpart that is CLOSED or un-constructable makes the probe fail BEFORE a byte leaves the host, so it demotes for the wrong reason and proves nothing about noticing a live-but-silent peer (earned 2026-10-01, entity-core-rust caught it reading go's `2e5dff0`; same deceptive-green family as the federation-root and compute-channel bites above, on the liveness axis).** go's §5.0 accepted-side demotion vector used a session-less bare `Connection{}` whose every ping failed at `Connection.Execute`'s local established-check (`c.session.Capability == nil`). So the loop demoted after `max_missed` because the ping was *un-constructable*, not because a reachable counterpart went silent — and the test would have passed identically against a totally broken accepted-side ping path. Two defects cancelled into a green: the acceptor ping *required* a session cap it could not legitimately wield on an accepted connection (it authored under the cap minted FOR the dialer, answerable only because `handlePing` ignores the cap — see `connection.go` `selectOutboundCapability`'s own doc), and the vector's counterpart failed so early the gap was invisible. The §5.0 case the vector claims — "the acceptor notices a counterpart that went away" — cannot be told from "the acceptor notices everything" when every ping misses locally. **Enforcement: a liveness/demotion vector's counterpart holds the socket OPEN and stops answering (a real `net.Pipe`/conn whose far end drains and replies to nothing), so the ping is written on the wire and times out — the production path; and the probe's own construction must not be the thing that fails (if the ping can't be built, you measured the builder, not the loop).** The acceptance mutation is "make the ping SUCCEED without a real exchange" (`sendConnectPing` returns nil without awaiting a pong) → a correct vector stops demoting; the old fake-`Connection` vector was immune to that mutation, which is the tell. Teeth: `TestKeepaliveAcceptedConnDemotesSilentDialer` (real socket, far end silent); the ping is now a BARE connect EXECUTE (`Connection.sendConnectPing`, no session cap), one shape for both roles. **No new discipline earned** — this is carry-the-teeth (ADR-0012) and "the probe must exercise the real operation whose failure is the defect" (the federation-root bite above) on the liveness axis; recorded per the close-out floor because a liveness vector that demotes for a local reason reads byte-identically to one that demotes for the spec reason.
  > Paired with GO-K1 the same cycle: a `[SHOULD]` jitter change composed with existing own-ping activity accounting to produce the exact every-other-tick cadence the `[MUST]` (§5.4) forbids — "a SHOULD landed without the MUST it is coupled to," and the fixed-interval version was passing only by a one-draw margin. The carry-forward tell: **when you add a jittered/randomized SHOULD to a loop with a freshness/suppression test, re-derive the MUST that freshness feeds — your own event (here the loop's own ping pong) must be excluded from a window a jittered sleep can always fall inside.** Both were source-read findings from a sibling (rust §3.1a/§3.1b), verified in go's tree before fixing — a peer's correction outranks our inference, and the fix still rode the trace, not the report.


---

## A check that targets "a resolved entry" must pick it by ROLE — the prober's set is not the receiver's graph

- **A check that means to tamper with an entity the RECEIVER consults must select it by a role every mechanism resolves, never by position in the prober's own set (earned 2026-10-05, py caught it: `preadmission_miskeyed_included_refused` scored an unchanged py peer 2 FAIL / 3 PASS).** The check picked `min(hash bytes)` over `env.Included`, which is the *prober's* superset — it also carries every authenticate-response entity. Under fresh keypairs the minimum sometimes landed on an entry a mechanism-(b) peer never resolves: an unreferenced mis-key, the case §5.2a exempts. go then told py its FAIL was "closed by whatever you landed" — **a verdict from a nondeterministic check moved a tracker row.** Fix: target `c.capEntity`, the presented capability, which no peer can authorize without; a harness shape that drops it FAILs, never falls back. **Enforcement: a check whose comment says it targets X "on purpose" names X by role in code; before trusting a flip (FAIL→PASS with no landing), re-run the category five times against the unchanged peer.** Same law as "a probe family's blind spot is the seat the prober sits in" — here the blind spot was the prober's own `included` map.

- **`validate-peer -peers b,c,d` mutates the relay — reuse a peer across runs and the route checks lie (2026-10-05).** `route1_setup` and the route checks write `system/route` entries on B; a second run against the same B FAILs `route2_absent_table_no_route` / `route5_expired_skipped` / `srcr6_no_route_no_next` with *"want 502 no_route, got 200"*, which reads like a forwarding regression. Fresh peers PASS. **Start fresh peers for every `-peers` run you will cite.** `relay_offline_delivery_registry.odr2` FAILs in every bare `-peers` layout: it needs B started with `--inbox-relay-registry` — posture, not a defect.

## A deny row must be refusable ONLY by the rule it names — otherwise it stays green with that rule deleted

- **Before landing a deny row, ask which OTHER rule also refuses its probe; if one does, the row cannot see its own rule removed (candidate, 2026-10-05 (g)).** Building keystone's V4a, the first draft of the `peers` arm gave the target-minted credential `peers:{include:["not-a-peer-id"]}`. That grant is unreadable, which is the rule under test, but it also names no peer the target is, so go's matcher refuses it as well. With `GrantReadable` planted to ignore `peers`, the matcher still refuses and the row stays green. The fixed fixture is `{include:[<target>, "not-a-peer-id"]}`: it matches, so only readability can refuse. This is the inverse of the positive-control rule above. A control shows the request IS covered when the rule is satisfied; this shows the probe is NOT refused by anything except the rule. Keystone's V1d and V1e drafts hit the same thing in a different shape: a value under `is_peer_id`'s 46-character floor is refused by the floor, whatever the length test does. **Enforcement: every new deny row ships with a plant that removes its rule, and the plant must turn that row red (the V4a rows, `dispatch_outbound_unreadable_credential_*` in `cmd/internal/validate/origination.go`, are the worked example).** Here it was caught by reading, before any plant ran, so it is a candidate. A second bite promotes it.

> **A planted-defect check on a FILE-SCANNING test must run `go test -count=1` (2026-10-06 (d)).** Mutation-checking
> `TestSigningSitesAreReviewed` by stashing the fix and re-running printed a PASS — the cached result of the run before
> the stash. With `-count=1` the same mutation is red. A tree-scanning hygiene test reads files Go's test cache may not
> key on, so a cached green says nothing about the tree you just changed. Same family as "read the gate's real exit":
> the instrument has to have actually looked.

## A negative row that passes because of an ORDER, not because of the property

- **A refusal row whose request ALSO fails an earlier step passes for the earlier step's reason, and an order change that is correct by the spec turns it red without the property moving (instance, 2026-10-07 — the carry-the-teeth rule above, caught by S-5's pinned verify_request order).** `authz_revoked_1` / `authz_revoked_core_1` minted a capability from the connection's FIRST grant entry and then used it for a tree:get that entry never covered. go checked revocation before scope, so the revoked token's request answered `403 capability_revoked` and the rows passed — measuring an accident of go's order, not revocation. Moving revocation after scope (the order rev 3 pins: chain, scope and expiry → revocation) answered `capability_denied`, and the rows went red at a peer whose revocation was correct. Enforcement: every refusal row carries a positive control that the same construction, minus the one fault under test, is ADMITTED (here: the minted cap's use answers 200 before it is revoked); a row without one is a candidate false-pass under any reordering. Fixed in `stageRevokedCapProbe` (`cmd/internal/validate/authz.go`).

## Private protocol state does not belong in the tree

- **State the protocol requires a peer to keep — and nobody else to see — must not be bound in the tree, because the tree is served, published and hashed (candidate, first bite 2026-10-07, S-5).** S-5's at-most-once records and R/D clocks were first bound under `system/protocol/...`: durable for free, and wrong. Every admitted request then wrote a binding, the published root's closure changed under every request, and pass 6's closure-scoped `serving_mode` rows 404'd fifteen in-scope serves on a clean code path — a serving failure caused by bookkeeping. They moved to `store.LocalState`, never listed by the tree. **Revision 13 (2026-10-11) deleted the records, and `store.LocalState` and `TestSqliteLocalStateIsDurable` with them** — nothing else used them — so this candidate has no enforcement point in the tree today. Re-earn one when private durable state comes back.

## Session mode doubles the gate, it does not fork the suite

- **(Inverted 2026-10-13, then replaced 2026-10-15: passes 1–5 run the session over `ecs`, and PASS 6 is the same armed suite over the `plain` binding — a second binding under the same layer A and S checks, which is what channel DRAFT 3 §5 says validates the seam. `--temporary-plaintext` is deleted. The point below stands.)** **PASS 6 runs the SAME armed suite with `--session` on, rather than a session-only subset (2026-10-07).** The validator adapts below the probes: every client, every client it opens and every peer it embeds run the session; an EXECUTE authored by another key travels on that key's own session (`sendAs`, keyed by `signEntity`'s record of the key); S-5's fields are stamped by `types.ExecuteDefaults`; a deliberately resent envelope is re-minted under a fresh request_id. Only the nonce handshake's probes are replaced (by `session_layer`). The payoff was immediate: pass 6 found the signaling punch dialing without naming its peer, the reentry echo answering without `request`, and the records-in-the-tree serving break — none of which a session-only category would have reached.

## A bound the gate's posture already satisfies is unmeasured — present a narrowed capability (2026-10-11)

The gate's peer runs open access, so every handshake token covers everything. A row that asks "is X refused beyond the caller's capability?" using the harness's own token passes against a peer with no bound at all: nothing is beyond. The first K-37 draft did exactly that. **Present a self-delegated link narrowed to what the row needs** (`mintSelfChain`), so "beyond" exists under any posture — and write its resource patterns absolute (`/*/…`): a link's relative pattern resolves in its granter's namespace, the harness's, and the link is refused before the rule under test is reached. Then disable the bound and watch the row go red.

## A per-client request counter is a replay under S-5

The validator numbered requests `validate-N` per client. A second client under the same identity resent the first client's ids, and the peer — correctly — answered `409 duplicate_request_id`. It surfaced as one session row failing on a redial. Request ids are 128 random bits on every path (`NextRequestID`); a `fmt.Sprintf` id in a client path is the defect.

## A handshake refused for rate reads exactly like a peer that is down

go bounds handshakes per source per second (§4.10(h)); rows that open many connections fill that second, and the next row's reconnect is closed with no byte — "no flight 2: EOF", "peer accept loop down?". The peer log says `§4.10(h) handshake rate reached`. Read the peer log before calling it a crash; a reconnect that matters waits out the window once (`connectPastHandshakeRate`).

**Re-derived 2026-10-26, which is the reason to read this file first:** looping `-category session_layer` back to back
to reproduce a flake put whole runs at `73 F` and `connect failed`, and it took a trip through `core/peer/session_conn.go`
to land back here. **When you loop a category to reproduce something, space the runs a second or more apart.**

## A harness link with no `expires_at` under an expiring parent is a widening

When a handshake token carries an expiry (its policy entry's `ttl_ms`), a link the harness delegates from it
with no `expires_at` is refused at the verifier as wider than its parent (landed §5.6) — it surfaced as
`origination.rexec_delivered` failing at B. Give a harness link its parent's expiry
(`ConnectionCapExpiresAt`).

## After a fold, the gate's own references are the first thing to re-derive (2026-10-13)

The 0.8.3.26 fold moved three things go's gate held as constants, and go's own tree was stale on all three on the
same day it told rust to re-derive its served types from the landed text:

- **The §9.5 floor count** was pinned at 53 in `TestCoreTypeFloorMatchesSpec`; the fold made it 54. The test now
  reads §9.5's own *"Total: N types."* line.
- **The served `hello` / `authenticate` definitions** were the pre-session shapes. The `type_system` `_match` rows
  did not catch it, because the validator's reference was a **hand copy** of the connect handler's registration and
  was stale in the same way. A reference that copies the thing it checks agrees with it by construction. It now
  calls `(*protocol.ConnectHandler).RegisterTypes`.
- **Relay over a session** had no row at all. go's terminal hop wrote the originator's EXECUTE raw onto its own
  session, which §4.2a refuses. It was found by reading the companion, not by a gate.
  `TestCarriedRequestCrossesARelayOverSessions` is the in-process pin; a wire row is proposed to keystone.

**The mechanism, not the rule:** a check that pins a spec-derived constant reads it from the spec, and a reference
definition is the producer's own code path, never a copy. Owed: the check that a peer's published instances conform
to its served types (go `ROUTING-2026-10-13-b-…` §6).

**Same day, second shape — the peer's own wire fields, caught by keystone, not by go.** Go built the session from the
*proposal* and then re-checked its *types* against the fold, but not its *behaviour*. Proposal S-5 had every response
name its request's content hash; the fold kept `request_id` correlation and dropped S-5. Go still stamped `request`
on every session response, and `peer.Connection` **discarded** any response without it, so a go session could not hear
a conformant peer. Go-on-go agreed, and the oracle's raw `PeerClient` does not use `peer.Connection`, so neither the
suite nor the gate could see it. The connect manifest was the same: it still advertised `hello` and lacked `renew`.
**Re-deriving after a fold covers every proposal item the fold dropped or changed, not only the constants:** list
the proposal's items and grep go's tree for each one's identifier. Gate: `TestExecuteResponseFieldsAreTheSpecs`
derives the response's field set from §3.3. It is the "writer and reader share the wrong form" trap
from `AGENTS.md` again, and again a peer found it. It is still a candidate rule: the enforcement covers the response type, not
proposal residue in general.

## A mode switch is one function every tool calls, and a mode that is off still reports (2026-10-13)

- **Flipping go to encrypted-by-default at `entity-peer` and `validate-peer` left every other go tool plaintext.** The `probe-*` tools, `signaling-punch`, `signaling-meet`, `entity-sync` and `compare-types` built their own clients, so they could not reach a default go peer. One sweep had already worked around it by making the punch nodes plaintext, which is the default inverted. **Fix:** `validate.UseSession(plaintext)` is the one switch, and every tool that dials calls it after parsing its flags. A new tool that dials and does not call it is the same defect.
- **`session_layer` returned `nil` when the session was off, which printed exactly like a clean category.** Once the session became core (B C-11), that was a control reporting clean while switched off. It now returns one SKIP row, `session_layer_measured`, which fails the run unless a pass allows it on purpose (PASS 6 does, and nothing else). **Any category gated on a run mode returns a row saying it was not measured, never nothing.**

## A default flipped under a gate that never drives the path it changes (2026-10-15)

- **`566da02` made the session the default with `validate-complete.sh` green, and go's own multi-peer suite went from
  13 F to 22 F.** The gate runs no multi-peer category, so relay terminal hops, source routes and delegated
  controllers, which are refused under the session by §4.2a, broke with nothing reporting them. Found by running
  `validate-peer -peers a,b,c` encrypted and `-temporary-plaintext` side by side. **Before flipping a default, run every
  suite the change can reach in both modes and diff the sets.** A green gate means only "green on what the gate
  drives". **Owed:** a multi-peer pass in `validate-complete.sh` (go `ROUTING-2026-10-15-a-…` §6).
- **A constant that stands for "not this one" breaks the day the set grows to include it** (2026-10-15).
  `session_authenticate_other_channel_401` signed its proof under `"tls13"` as "a binding the session does not run
  over", which was true while every run was `ecs`, then false on the first `tls13` run: a peer answering 200 to a
  proof that correctly named its own channel scored as the peer's FAIL. The row now picks the other binding from the
  run's own. **When a check needs "anything but X", derive it from X, never write the complement down.** Same
  family as the proxy switch below: both encode a relation as a value.
- **A binding value checked against its own stack proves only that the stack agrees with itself** (keystone F104).
  `TestTLS13ExporterAgreesWithOpenSSL` compares go's exporter with OpenSSL's in both directions, and its mutation
  (a one-byte context) is executed, not described. Without an `openssl` that has `X25519MLKEM768` it SKIPs with
  "NOT A PASS" in the message.
- **A harness switch keyed on a proxy goes wrong the day the proxy stops correlating.** `TYPE != go` stood for "has no
  session" and kept forcing plaintext after rust and py built the session, so the gate measured them in a mode they
  do not have (py: 35 total, FAIL). The switch became `TARGET_PLAINTEXT=1`, and is now `TARGET_CHANNEL=ecs|plain`
  (`scripts/lib/channel.sh`), which states the property itself and exits 2 on any other value — and on any
  `TARGET_PLAINTEXT` at all, so an old invocation is refused rather than silently run on `ecs`.
- **An oracle that drives only the inbound half hides a peer's outbound omission** (rust `-15-a` §3). rust never
  emitted `audience` and never refused its absence either, so rust↔rust passed, and every rust→go dispatch was
  refused. go's checks showed it only as an unattributable delivery failure. **Owed:** an emit-side `audience` row.
- **A check that one try can pass by luck is a coin toss, not a check.** `session_authenticate_two_proofs_401` passed a
  peer that picked a proof by `HashMap` order about half the time. It now drives both ECF orders, twice each.

## A probe that draws its own input must not fail on its own draw (2026-10-15)

`session_authenticate_two_proofs_401` (added `e903b6e`) needs a second key whose proof hash sorts on
a chosen side of ours, and tried 64 random keys before failing. When our own hash sits near an end
of the range, all 64 can miss: about 1 attempt in 65, four attempts a run, so roughly one run in
sixteen went red against a conformant peer. It surfaced on the first run after the `core/session`
split and nearly got blamed on it; 8 + 10 further runs, and three at the parent, put it on the
probe. **A rejection-sampled setup with a fixed cap is a probabilistic FAIL.** When the probe's own
draw is what failed, redraw the whole attempt (a fresh session and key), never report it as the
peer's answer, and keep the redraw keyed to the build error alone so a peer's real refusal cannot
trigger it.

**A second shape, 2026-10-18: a draw that is not random at all.** `session_amend_f159_any_link_signature_suffices`
ground an extra signature's hash to sort before or after the real one. For "valid by another signer" over the
session grant's root, both the target and the other key were fixed, and ed25519 is deterministic, so every try
gave the same hash. The grind could never flip the order, and the row failed "could not grind the order" against
a conformant peer. **Before grinding, name what varies per try.** If nothing does, the loop is a constant. The fix
was a fresh signer per try. This is the same class as above (the probe failed on its own draw), now bitten twice
in two shapes. It is a candidate for ratification, not yet claimed.

**Third bite, 2026-10-26 — ratified.** keystone saw `session_post29_f160_session_proof_any_candidate` fail one run in
six with *"fixture: no forged signature ground to sort last"* (G-K40-2). The row ground a decoy until it sorted after
**every** `included` key, capped at 4,096 tries, and a miss reached `FailCheck`. go could not reproduce it in 52 runs,
and reading the code does not explain the rate; the shape is the point, not the rate. **The rule: an error that says
the oracle could not build its own input wraps `errOracleFixture` (`cmd/internal/validate/oracle_fixture.go`), and
`fixtureOutcome` reports it as unmeasured, never as the peer's FAIL.** Redraw the whole attempt first (f160 rebuilds
its envelope in a fresh session, four times). **Enforcement:** `TestOracleFixtureErrorsWrapTheSentinel`
(`cmd/internal/hygiene`) refuses an error built with *"fixture:"*, *"could not grind"* or *"could not build"* that does
not wrap the sentinel, and fails if it finds fewer than four wrapped sites. Its reach is the phrasing: a new grind that
words its failure differently escapes it, so use the sentinel and the words together.

## A check that leaves state behind fails the next run, and reads like a peer defect (2026-10-15)

`route6`/`route7` published a `*` default route on B and never removed it. A `*` route matches
every destination, so on any cohort that was not fresh the next run's `route2`, `route5` and
`relay_source_route`'s `srcr6` answered 200 (or 500 on the onward store) where they want
`502 no_route`. They were the session differential's three *"not traced"* failures, and they came
and went with cohort reuse. **Proof it was state:** fresh cohort 0 F, same peers again 3 F. Fixed:
`route.go` removes every route it publishes. **Any check that writes shared state the peer
consults for other checks (routes, policy, grants) removes it, or the category runs on a
cohort no one reuses.** PASS 7 starts fresh peers every run for this reason.

## A ruling that moves where something lives breaks the fixtures before it breaks a peer (2026-10-15)

S-10 put a signature at its signer's slot. The validator's relay and grant fixtures kept
publishing foreign signatures at the receiving peer's own `system/signature/{hex}`, so 13
multi-peer checks died at setup with 403, in both modes, against a conformant peer, and the cause
looked like "signature publishing is broken". Worse, go's own remote inbox-relay resolver read at
the registry's own slot, so the one thing that could have shown the defect (`odr2`) was blocked
behind the broken fixture. **When a ruling moves a home, grep the validator AND the product for the
old home in the same change** (`LocalSignaturePath` was the tell). Helper: `signature_slot.go`.

## Measure a gate run from a commit, never from a tree you are editing (2026-10-15)

`validate-complete.sh` uses `go run` per pass, and `peer-manager` builds each go peer at start: a
gate running while you edit measures a mix of trees. Two runs were muddied that way. Run it from a
worktree at the commit (`git worktree add --detach <dir> <sha>`). Under `/tmp` the sibling repos
are absent, so PASS 0/0b report NOT RUN (correctly). And `peer-manager` built every go peer into
ONE shared `~/.entity/bin/entity-peer` until `9698086`: a start in any tree replaced the binary
the next start, in any other tree or session, would exec. It is per-tree now.

**Put the worktree in a scratch directory with the siblings symlinked beside it** (2026-11-23), so every `../entity-*`
path the gate and `peer-manager` read resolves and PASS 0/0b run: `~/.cache/scratch/freeze-<sha>/entity-core-go` (the
worktree) plus `ln -s <real>/entity-core-{rust,py,protocol} …` next to it. Never `/tmp` (tmpfs). This is how a freeze is
measured while go's own tree keeps moving: the 2026-11-23 cohort run at `6bd9be7f` did it after an edit mid-run had
voided the first attempt (`tree_sig` would have refused it).

## A rule enforced at the caller binds the oracle too, wherever the oracle answers (2026-10-15)

- **go's caller started discarding unsigned responses over `plain` (carried-request DRAFT 2 §3a), and PASS 6 lost
  `concurrency.t1_2_concurrent_reentry` to a 15 s timeout** (gate at `7f6c8d6`). The target was right. The validator,
  answering the target's reentry as a *responder* (the echo and the keepalive pong in `conformance_handlers.go`), had
  never signed anything, because the validator was written as a client. Over `ecs` go's transition rule still heard
  the unsigned answer, so only the `plain` pass showed it. Keystone hit the same wall from the other side: its
  signing spike peers failed six reentry rows against go's oracle (keystone F113).
- **When you add a rule a caller enforces, list every place the oracle plays the other end and make it emit the rule
  first.** That means its responder paths, and any request it carries on a session its author is not the peer of:
  `buildInnerExecute` and the acme controller requests needed `expires_at` for the same reason. Then enforce. An
  oracle that does not obey the rule makes a correct target fail, and the failure points at the target.
- **Ship emit and enforce as separate switches.** go hears an unsigned response over secure bindings until §3a folds
  (`VerifyResponse`'s `requireSigned`). That transition is what kept the bug confined to one pass.

## A row that waits must set its own deadlines (2026-10-15)

- `session_once_at_most_once` (removed with `once` at 0.8.3.40; the lesson stands) waited out a peer's `once` quiet
  period (declared `once_max_ms` + `skew_ms`, up to 35 s in the gate). Its first try failed with *"write: i/o timeout"* at 20 s: the raw probe session still carried the
  deadline its dial set. **A probe exchange sets its own read and write deadline** (`sendCarried`). The symptom reads
  like a peer that stopped answering.
- **Bound a wait by what the peer declared, never by a guess.** The row reads both numbers from the target's hello,
  so a peer that refuses forever fails at the declared bound, not at an arbitrary timeout.

## A surprising answer is the fixture's until the fixture is shown to build what its name says (2026-10-16, candidate)

Three times in one session a row's fixture built something other than its name, and each answer read as a finding:

- `{0xa1}` as "a valid entity body" is a truncated map, so the frame was refused as undecodable, not mis-keyed;
- "remove a chain signature" removed the first non-root signature, the renew response's own, and the copy got
  `200`. With the signature over the capability removed, it was `403`;
- "a reserved format" sent `0x02` at 33 bytes, but `0x02` is Reserved with a 64-byte digest. That is a mis-sized hash,
  which §6.3 step 1 calls `invalid_request`.

The second would have been routed as *"stripping a chain signature does not refuse"*. **Before reading a row's answer
as the peer's, print what the fixture built and check it against the row's name** (Audit A1: trace the value). A
candidate, not a discipline: three instances in one session, all of one shape (fixture prose ahead of fixture bytes).

**A fourth, in a different shape (2026-10-16, DRAFT 7):** a fixture that was right when written became wrong when
the spec moved. The non-canonical-order probe hand-wrote `included: {}` as filler. DRAFT 7 made an empty `included` a
fault of its own, so the probe now carried two faults, and keystone's relay saw the frame and asked about it. The
answer was unchanged only because canonicity is checked first. **When a ruling adds a refusal, grep the hand-built
fixtures for the newly refused shape** (`0xa0` after `"included"`, here). Still a candidate: the gate is the grep, and
no test runs it yet.


## Peers leak when nothing can claim them — the registry is shared, so every write is locked (2026-10-16)

~40 peers were found on the host, some two months old, holding the gate's fixed ports. Four causes, all in our tooling, and each one hid the others:

1. **`stop --all` stopped nothing.** It stops only peers whose owner matches `ENTITY_PEER_OWNER`, nobody set it, so every entry was unattributed and the teardown this repo tells every session to run refused. The owner now falls back to `CLAUDE_CODE_SESSION_ID`. Container peers (rust/py) never recorded an owner even when one was set; `start` now records it for every type.
2. **The shared state file lost entries.** go, rust and py sessions all write `~/.entity/peer-manager.json`. `start` loaded it, spent seconds launching, then wrote back the copy it loaded, so two overlapping runs erased each other's entries — half of one gate run's peers were registered and half were not, and no `stop` could find the rest. Every write is now `updateState`: flock, re-read, apply the change, atomic rename. Gate: `TestUpdateStateLosesNoEntryUnderConcurrentWriters` (red with the flock removed).
3. **The gate's EXIT trap listed names by hand** and missed six of twelve (`vcns`, `vcreg`, `vcrsb`, `vccs`, `vctl`, `vctlref`). Teardown is now `stop --suffix -${STAMP}`, which a new pass cannot be left out of. INT/TERM/HUP exit through the trap; SIGKILL (an agent tool timeout) cannot.
4. **Nothing reported the residue.** `peer-manager prune` drops dead entries and lists unregistered peers with the command that ends them — and ends none, because ending a process nothing has a record of is a call for whoever runs the machine, not for a tool.

Verified end to end: a full `validate-complete.sh go` run left zero entries, zero `entity-pm-` containers, zero peer processes.

## While a gate is live, the tree is frozen (ratified 2026-10-17, second bite)

`validate-complete.sh` starts peers through `peer-manager`, which builds `entity-peer` from the working tree at each
start. **Anything that changes the tree while a gate runs can put a different binary under a later pass:** an edit to
Go source, a `git stash`, a `git checkout`, a branch switch. The first bite was 2026-10-16, a deliberate one-file break
to prove a test had teeth. That run was demoted to a cleanup check. The second was 2026-10-17, a `git stash` to test
whether a hygiene failure predated the session, for about half a second. That run was discarded and re-run.

**The rule:** while a gate is running, edit docs only. To ask *"did this fail before my change?"*, wait for the gate,
or use a worktree (`git worktree add`), which leaves this tree alone. **Enforcement point:** `validate-complete.sh`
fingerprints `HEAD`, the diff of `*.go`/`*.mod`/`*.sum`/`go.work`, and untracked `.go` files at the start and at the
end (`tree_sig`). If they differ, it prints ⛔ and exits 1, whatever the passes said. It exits 2 if it cannot read git,
so a missing input never reads as a match.

**Third bite, 2026-10-25, and the enforcement held.** C DRAFT 3's gate was started at `2de78fb`, and the WebSocket
profile-row fix (`core/peer`, `cmd/internal/validate`) was edited and committed while it ran. The gate printed ⛔ and
exited 1 although every pass after pass 1 had said exit 0, and pass 1's 15 `serving_mode` FAILs did not reproduce on a
probe peer. The run cost a re-run, not a false measurement. **Candidate:** a PreToolUse hook that refuses an edit to
`*.go`/`*.mod` while a gate holds its ports would move the catch from the end of the run to the first keystroke.

**Fourth bite, 2026-11-02, and the enforcement held again.** During py's gate at `6d93fce`, two `ext/quorum` fixes and a
validator fix were committed between passes. The gate printed ⛔ (`tree … at start, … at end`). The run was used for
information only, and both siblings were re-run back to back at the final tip with nothing else on the box. Four bites
in three weeks, every one caught at the end and paid for with a re-run, is the case for the PreToolUse hook above. It
is still unbuilt.

**Fifth bite, 2026-12-17: a gate against a SIBLING still builds go from this tree.** rust's gate was running; a
mutation of `ext/revision/resolve.go` was applied to show a new row's teeth on a separate go probe peer, on the
reading that a rust gate does not touch go. It does: the validator is `go run` per pass, and pass 7's other peer and
every multi-peer fixture are go peers built from disk. ⛔ fired, the run was void, and rust was re-run clean. **The
target's type does not exempt the tree.** Teeth checks go before the gate, after it, or in a scratch worktree.

## A failure that does not reproduce in isolation may be caused by what ran before it (2026-11-02)

py's pass 1b failed 69 of 79 `session_layer` rows with `no flight 2: EOF` in 22 ms, at two go runs. go re-ran
`-category session_layer` three times and got 79/79 each time, so it reported *"not reproduced"*. py reproduced the
burst, saw no `[rate]` line, and blamed another seat's concurrent gate. **Both were wrong.** `resource_bounds`' flood
spends the host's §4.10(h) per-source handshake budget, and under `--profile core` the categories in between are
skipped, so `session_layer` starts inside the same second. The py peer's log said so: 367 `[rate] … PER-SOURCE limb
refused` lines. **The rule:** before saying a failure did not reproduce, re-run it **with the category that ran before
it in the failing pass**, and grep the peer's own log for its refusal lines (`[rate]`, `conn-close reason=`). Running a
category alone removes its neighbours, and a neighbour may be the cause. **Enforcement point:** `runResourceBounds`
waits out `handshakeRateWindow` after the flood (`cmd/internal/validate/resource_bounds.go`). The class has no gate: no
check asserts that any other budget-spending check leaves the budget clean for whatever runs next.


## A refusal rule is built in two halves, and the admitted half is the one nobody drives (2026-10-18)

D-14 put `exclude` under resource admission. go's test drove 12 inputs that must be refused, and **not one that
must be admitted**. go's admission ran the whole of `ValidateAbsolutePath`, whose peer-id test refuses any entry
whose first segment is `*`, so `exclude: ["/*/secret"]` (a legitimate pattern) was `400 invalid_path`. Arch's F157
said *"go already refuses"* `a//b`, which was true of the input it named and silent on the rule. go found the
over-refusal only by reading its admission code against the ruling's *"and for nothing else"*.

**When you build a refusal, list what sits just inside the line and drive it too.** For a path rule that means a
pattern, the root `""`, a bare `*`, and an absolute pattern. A who-moves table that says a seat *already* complies
is a claim about the inputs it names, never about the rule. Enforced by the admitted list in
`TestResourceAdmissionIsF157` (`core/protocol/resource_admission_order_test.go`). This is the *"§2.4a negative
halves"* domain `AGENTS.md` lists as unaudited, bitten once: an anti-pattern entry, not yet a discipline.

**Second bite, a different shape (2026-10-19) — where a refusal happened, and what the check was shown.** Two
defects in the post-0.8.3.29 D-15/D-16 build:

- **A check fed a transformed input judges the transformation.** Admission iterated the output of
  `normalizeResourceTargets`, which strips a *local* `entity://` prefix through `ParseURI`. That turned
  `entity://{local}//x` into `/x`, so the empty segment was gone before the path rules saw it, and the request
  reached scope (403). Admission now reads the entries as the caller wrote them and normalizes per §1.4 itself.
  **Run a refusal on what the caller sent, not on what a convenience pass produced from it.**
- **A refusal row that runs where something later can also refuse does not show where it refused.** The first D-16
  row sent `a\x01b` under the session grant, and py passed it with `400 invalid_path`, which came from storage.
  Driven under a child whose operations exclude `get` (control: 403), py answered 403. The ruling says *at
  admission*, and only the out-of-scope drive tests that. This is F128's technique, and it applies to every
  "refused at X" row. `session_post29_d16_control_characters`.

GUIDE-CONFORMANCE §2.4a now **requires** the admitted half (arch F165), so the first entry above is enforced by the
guide on every check set, not only by this repo's test.

## A pass no target can pass teaches nothing, and our own receiver hides our own sender (2026-10-19)

**Two go-side defects that made three seats look slower than they were.**

- **Pass 7 exited 1 for every target, go included,** because three role rows need a peer that gates
  strangers and the cohort grants them open access. Every round reported "pass 7 exit 1", so the exit
  code carried no information and each seat spent prose explaining it. The posture already existed
  (`peer-manager --admin-identity`, proven 2026-08-14) and was never wired into the gate. **Fix
  shape:** exclude the rows where they cannot be observed and score exactly them in their own posture
  pass (7b) via `validate-peer -only`, which errors when a selector matches no check — coverage
  unchanged, each row scored where it can be seen. Same pattern as `T4_UNSATISFIABLE` / `PASS3_ONLY`.
  **Ask of any pass: can ANY conformant target exit 0 here?** If not, the pass is broken, not the target.
- **go's HTTP POST sender wrote no `expires_at`, and go's receiver could not see it** — the
  pre-session path skips the structure step, so go-on-go was green. A sender invariant is asserted at
  a counterpart the harness owns, on the bytes, never by our own receiver
  (`TestHTTPAuthoredRequestCarriesExpiresAt`, and `liveness_plain_dial_carries_expires_at` for the
  target's send side). py found it by asking; nothing of ours was positioned to.
- **And a sibling's report built on a bare peer is not a measurement of the sibling.** rust's "23 F"
  were posture; under the gate it was 0 F. Run the gate before reading a sibling's count as a defect.

## Green rows held up by a swallowed answer; and a row that names whose refusal it is (2026-10-19)

**A response thrown away keeps rows green that should not be.** go's relay discarded the next hop's answer
(`_, err = dispatcher.ForwardToNextHop(...)`), so a remote `403` became `200 forwarded`. Fixing it to return every
next-hop error turned pass 7's four `route.*` rows red: they had been passing on a `502 no_route` the relay never
looked at. The fix was not to return every error — the spec rules only the refused hop, and returning the rest made
each forward wait on the whole path (arch Q-22). **When fixing a swallowed result, list the rows that start reading
it, and decide for each status what the spec actually obliges** before returning it.

**A row must not assert which party produced a refusal unless the spec does.** The first `relay_hop_refused_*`
required the next relay to have *received* the forward. go's own relay correctly refused at its own gate after
connecting, on the grant it received, without sending — and the row failed go. The spec fixes the caller's answer
and that nothing is queued, not who said no. The row now requires only that the target *connected* (which makes the
403 a judgement on the next relay's grant), and SKIPs otherwise. Caught on the first live run, before any packet.

**Third bite of "the tree is frozen":** a `git commit` during a gate run changes `HEAD`. `tree_sig` caught it and the
run was discarded. Commit before starting the gate, or after it ends — never during.

## Removing a field empties every test that varied it (2026-10-25, candidate)

C DRAFT 3 removed `algorithm` from `types.SignatureData`. The strip was mechanical and compiler-driven: every
`Algorithm:` the compiler flagged was deleted. It compiled and the suite was green. Three tests had **deliberately**
varied the field (`for _, alg := range []string{"x", "", "ed448"}`, the attestation row, the tree pointer test), and
after the strip each built the same signature on every iteration while still printing `alg` in its failure message.
`go vet` cannot see it, because the loop variable is still used. They were found by reading, not by any check.

**The rule:** before removing a field, grep the tests for the field's *values* and for loops over them, not only for
the field's name. A test that varied a removed field is not obsolete. It still has a job, which is to carry the field
as what it now is (here, a leftover member, encoded as a map), or to be deleted on purpose. **Second instance of a
different shape → ratify, with a check** (a candidate: a test helper that panics when a table-driven case produces
the same entity as another case).

## A discriminating fixture puts the two readings apart (2026-10-25)

The G-C-8 row (a superseding quorum-publish is checked against the **previous** signers) passed on its first draft,
and it passed with "the current set" planted too, because without a quorum-update the current set *is* the previous
publish's set. The fix was one live update moving the current set to `{c}`. This is the same class as *a "for every X"
MUST is driven at a non-cheapest X* above. **Before a row is done, plant the reading it rules out and watch it go
red.** If it stays green, the fixture has not separated the readings.

**A plant that leaves a row green may be in the wrong place, not proving the row toothless (2026-10-29, first bite;
an anti-pattern entry, not a rule).** D DRAFT 2's zero-hash row stayed green under a plant that moved the tree
handler's `expected_hash` check above its own path check. go refuses an unwritable path at **dispatch**
(`core/protocol/execute.go`, the handler-scope check), before the handler runs, so the handler-local reorder changed
nothing on the wire. A plant of the precondition evaluated before the dispatch scope check turned both new rows red,
while the 73 other `tree_operations` rows stayed green. That includes `put_remove_unwritable_403`, which sends no
`expected_hash` and so never could tell the orders apart. **Before you read a green-under-plant as "the row has no
teeth", trace where the refusal you planted against actually fires (the peer log names it), and plant there.** This
is the plant-side mirror of line 108's fixture-side rule.

**Two of our own rows passed against the defect they name (2026-11-09, cut E).** Both were found by running the new
rows against go's own pre-fix build (a worktree at the last commit before cut E, started by that worktree's
`peer-manager`, measured by the current validator):

- **The lockout row passed at the seat with the lockout.** Each P was minted with its own `expires_at`, so K1 and its
  re-mint differed in it, and `created_at: 0` could not show. The fixture varied a term the defect depends on.
- **`cr76MintCallerAt(nil)` never minted a P without `expires_at`.** `mintSelfChain` stamps `now + 5 min` on a link
  given none unless `noExpiry` is set. The cut D r76 cascade row named *"P carries no expires_at"* and drove the
  expiring case for a whole round. A helper's silent default filled the very field the row's name said was absent.

**The rule (an instance of this entry's, not a new one):** run every new row against the pre-fix build before calling
it done, and when a row should go red there and does not, read the fixture's actual values (here the PASS line now
prints both caps' `created_at` and `expires_at`) before reading the peer.

## A control after an irreversible step is not the control on a fresh fixture (2026-11-02, candidate)

Companion DRAFT 12's row *"a retired set cannot roll the chain back"* builds U1 → U2 → U3, has S2 revoke U2 (S3
still holds), then gives a control: S3 revokes U3 → S2 holds. go's first unit test ran the control on the same
chain and got **S1**, and go's code was right. S2's revocation of U2 is final (item 33), so once S3 hands back past
U3 it takes effect. **When a row's earlier step is final, permanent, or otherwise not undone by the control, the
control's expected answer holds only on its own fixture.** Build the control a fresh fixture, or derive its answer
with the earlier step still in place. Before calling a red control a peer defect, ask what the row's earlier
steps left behind. Routed to arch as go `ROUTING-2026-11-02-f-entity-system-architecture-entity-core-keystone-companion-draft-12-is-built-at-go-one-control-row-needs-its-own-chain-and-does-admission-precede-dispatch` §2.
A second bite in another shape promotes this. The enforcement point would be a validator lint that a control
named in a declaration runs on a fixture its row did not mutate.

## Two links minted from one grant in the same millisecond are one token (ratified 2026-11-09, second bite)

`buildAttenuatedChildCap(client, grant)` stamps `created_at` from the clock, so two calls in the same millisecond
return the **same** content hash. The C DRAFT 10 retention row minted L and "an unrelated link" back to back. Its
"replacement without L" arm then re-presented L under another name, and failed with keep `200` at go, whose retention
code was right. The D8 rows mint their second link after several round trips, so they have not hit it, but they can.

- **The rule:** a row that needs two distinct links makes them distinct by construction (a different `created_at`,
  or a parent), and asserts `a.ContentHash != b.ContentHash` before relying on it. The C10 row now does both
  (`coreRetentionLinks`).
- **The tell:** an arm that is supposed to differ from the previous one answers exactly like it.

**Second bite, in another shape (2026-11-09, cut E): in the peer, not the harness.** IDENTITY repair set §7.9 made a
controller cap's `created_at` its mint time. Two caller-requested configures with the same `controller_grants` and
`expires_at`, under two different links, inside one millisecond, then mint **byte-identical** caps. The cap carries no
link, so that is one cap under two links, and revoking either link ends it for both records: an over-revocation the
rule forbids. `TestGrantedCaps_NoOverRevocation` failed in some runs and passed in others until `grantController` took a
later `created_at` for a cap already indexed under another link. Routed to arch as an addition to rule 4 (go
`ROUTING-2026-11-09-h-entity-system-architecture-entity-core-keystone-cut-e-is-built-at-go-rule-4-misses-a-cap-another-link-already-holds-and-the-index-must-keep-its-links` §2.1).

- **The discipline:** a clock-stamped, content-addressed token is unique per millisecond only. Anything that must be a
  distinct grant (two links, one cap per authority) is made distinct by construction and asserted distinct.
- **Enforcement:** harness side, `coreRetentionLinks` asserts `a ≠ b`, and the r79 rows' `twoRecords` requires
  `K1 ≠ K1′`. Peer side, `grantController`'s cross-link bump, gated by `TestGrantedCaps_NoOverRevocation`. In
  `AGENTS.md`'s invariants as *one grant, one link*.
- **The tell is the same:** an intermittent failure whose two arms are supposed to differ and sometimes do not.

**And the corollary for the wire rows (2026-11-09, cut E close): a defect that needs two requests in one millisecond
is not one a wire row can gate.** rust measured two of the r79 rows (`…_is_granted_a_new_one`,
`…_leaves_an_earlier_records_cap`) green at its **unfixed** parent: two wire configures never shared a millisecond at
rust's speed, while in-process 26 of 40 pairs did. py hit the same edge with a frozen clock. The rows still
discriminate at go, where they were measured red. **For a timing-keyed edge the gate is the in-process row at each
seat** (go `TestGrantedCaps_*`, rust `r79_same_terms_configures_in_one_millisecond_mint_distinct_caps`, py
`TestR79Lockout`), and a wire row's PASS at another seat is not evidence that the edge is closed there. Report:
`docs/validation/reports/2026-11-09-d-rust-py-and-go-full-gate-at-21695f2-cut-e-holds-at-all-three-seats.md`.

## A bare-run FAIL is posture only once you have classified it (2026-11-03)

At `428b73f` a bare two-peer `-category convergence` run showed twenty FAILs. They were read as posture (identity,
role and configure rows "need an admin posture") **without classifying a single one.** They were the change: every
`identity:create_quorum` answered 403. go's full gate caught it an hour later in five passes.

**The rule this file already states, red ≠ defect when the harness never armed the surface, has a mirror: red is not
posture until shown to be.** Classify each FAIL with `-only <category.row>` and read its message. A posture FAIL names
a missing flag or a 501/404 from an unarmed surface. `create_quorum: status=403` names neither.

**And a row that needs a NARROW caller cannot get one from a policy entry.** Under open access a connecting key's
token is broad whatever its entry says, so the narrow arm of the first `quorum_event_path_is_checked_against_the_caller`
answered 200 at a correct peer. Present an attenuated capability (`CreateDispatchCapabilityWithGrants` +
`SendExecuteWithCap`), with **absolute** resource patterns: a self-minted chain's granter is the client, so a relative
pattern reads in the client's namespace (§5.5a). And note that `X/*` does not cover `X` itself: the control needs both.

## Two fixtures with the same content are one entity — the second instance (2026-11-04)

The same shape as *two links in one millisecond* above, a day later and in a different place. DRAFT 15's "a dead
entry is not replaced by an unsigned first publish" test built its "fresh" publish with the same quorum, signers,
threshold and handle as the cached one: **the same content, so the same hash**. The planted defect survived. "P3
continuing P1" with P2's exact content was P2. Both were caught only by planting the defect.

- **Second time, different shape**, so by the ladder this is past candidate. **Owed before it is claimed as a
  discipline: an enforcement point.** Until then: a row or test whose arms must differ asserts their hashes differ
  before relying on it, and every new test is run against its planted defect.
- **Third time (2026-12-16, the per-file spike).** `REV-NO-SPURIOUS-CONFLICT` built "two sides that both settled
  `doc`" as two commits writing one entity on one parent: **one version**, so the later edit descended from both and
  the row passed with the frontier's descent check removed. G-16a-1's real shape is two merges that each show the
  conflict *with other changes*. The same day the first `REV-OWN-HANDLERS-DISAGREE-ENDS` passed with go's own
  G-16g-1 guard removed, because the shape it drew was stopped by a different rule (G-16g-2's one base). Both were
  found only by running each row against its removed rule (`perfile_rows_test.go`, the four in the spike's report).
  The row now asserts `h1 != h2` before relying on it.

## A row a seat refuses at the request shape measures the shape (2026-11-04)

go's item 55 row sent `process_attestation` a null params entity, which go ignores. rust answered `400
invalid_params` and never reached item 55; the row's FAIL was true and meant nothing. IDENTITY defines no request
type for the operation, and the three seats read three shapes (routed, go `-04-d` A-G-04d-4). **Before reading a
sibling's FAIL as the item, read its code:** an `invalid_params` / `invalid_request` on a row about authorization is
the request, not the item. Where the spec leaves the shape open, send every shape a seat reads
(`processAttestationParams`) and route the gap.

## A local create that never verified is a fixture that never signed (2026-11-04)

IDENTITY §6.3 phase 2a always said a local create returns its verification error. go never ran phase 1 on one, so
twenty validator fixtures created first and signed afterwards and answered `200`. Building item 52 moved every one
to `400`. The identity SDK now **carries** signatures (`identitysdk.Signer`, computed from the entity it sends) and
returns the hash on a `400` that kept its binding; fixtures still bind the signatures afterwards so a seat that keeps
nothing carried reads the same. Deliberately unsigned fixtures accept `fixtureCreated` (`200` or `400` with the
binding kept). **The lesson:** a fixture flow the peer never checked is not evidence the flow is right — it is
evidence nothing looked.

## An in-process row that writes the signature itself never meets the keeper (2026-11-05)

**Symptom:** a take-side item is green in-process at every seat, and its first wire row is red at go on a *correct*
event. Companion DRAFT 17's two-peer rows (`cmd/internal/validate/convergence_identity_d17.go`) found three go
defects in their first run, all on this road:

- a recovery after an update was refused at every contact, because the keeper kept only the quorum's current set
  and never K of the cached publish's set (item 49);
- a dual-signed handoff was never applied, because the keeper kept k0's signature and not k1's, and a recovery's
  attested-key signature was dropped too (item 54);
- a recovery of a handoff could not even be *created*, because `same_tier_path` read a `mode` that a rotation does
  not have (items 55, 60).

**Why nothing saw it:** the DRAFT 15/16 in-process rows (`contactSeat`) put each signature straight into the store
with `s.sign`. **A synced signature has exactly one road, the keeper, and it keeps only what is *entitled*.** A
fixture that writes the signature itself tests the reader's math and skips the road. The same holds at a seat whose
in-process row seeds the reader. This is why arch's satisfaction mode for these rows is *"the publish arriving by
sync; a reader seeded in-process does not count"*, and why it is right.

**The rule (candidate):** a row for an item whose statement *arrives* must deliver it by merge with its signatures
**carried**, never stored at the reader. Ask *"which signer's signature does the verdict need, and does the
entitlement resolver name that signer?"* for every arm, including the control. The control of item 49 was the arm
that went red. **Plant the defect the row exists for and see the row go red** before trusting a green; here eight
plants each reddened only their own row.

**And the third instance of *"two fixtures with the same content are one entity"*:** P3 continuing P1 was
byte-identical to the revoked P2, because both named the same set and superseded the same publish. It was caught at
writing time, not at run time. A "continuation" fixture must differ from its sibling in a field, so give it one.

## When a MUST is first built, the rows that go red may be fixtures that broke it all along (2026-11-05)

**What happened.** §9.2 landed at go `8e79d35` (identity repair set §7.1). The next gate exited 1 on passes 1, 6 and
8: `encryption.cert_lifecycle_tier_c` answered `400` at its *"create encryption cert"* step. The fixture certified the
validator's key as a controller in `mode=internal`, then had it sign a `mode=public` encryption cert. §9.2 refuses
that whether read literally or as ruled. It had passed at every seat for months only because no seat built §9.2.

- **Trace it before you fix anything** (A1). The failure message named the step, and the fixture named the mode. The
  temptation is to loosen the new rule until the old row is green again. The fixture's identity was malformed under
  the spec it cites.
- **Fix the fixture to a conformant shape and re-measure the other seats**, because they run the same row:
  `3e8e423` certifies the controller `public` (the three-key handle), and the row passed at go, rust and py.
- **Then ask why the fixture had that shape.** Here it mirrored ENCRYPTION §4.2.c, which lets a sub-controller sign a
  Tier-C cert in any mode, so the old fixture was a faithful reading of one spec and a violation of another.
  **That is a cross-spec conflict, not a fixture bug, and it goes to arch** (A-G-05i-3). The fixture fix makes the
  row conformant. It does not settle the conflict.

## "Timeout waiting for peer to become ready" is a crash until its log says otherwise (2026-11-05)

go's gate exited 1 on pass 8 only: the tls13 **reference** peer never became ready, origination went unexercised,
and the one skip failed the pass. It reads like load. It was a `SIGSEGV` at the top of
`~/.entity/logs/<peer>.log`: `entity-peer` registered the mDNS backend, whose watcher binds discovered LAN peers
into the tree on its first browse, before the history recorder and root tracker had their peer id. A neighbour
answering in that window tore a string read (fixed `b66e7eb`: registration moved to just before `Listen`).
**Before re-running a pass whose peer timed out, `grep -n '^panic' ~/.entity/logs/<peer>.log`.** A re-run that
goes green is luck in the window, not a fix. Rule of the startup path: **nothing that can write to the tree starts
before every tree hook is wired.**

## State the harness leaves behind is written as the operator, never as a caller (2026-11-09, second instance)

**What happened.** rust reported that `capability.request_ttl_zero_and_overflow` failed on any pass after the first
against one peer, and bisected it to the `attestation` category. The writer was go's harness: `ensureHarnessEntry`
(K-34's control) gave the harness an exact-match policy entry by `capability:configure`. Since S-15, a configure
at a caller's request is stamped with the caller's link, so the entry carried the harness's connection-token
expiry. That entry outlives the row and is the ceiling of every later `capability:request` from the harness. At
rust the token is 24 h; at go it has no expiry, so **go's own runs could never show it.** Fixed `9084e60`: bound by
raw `tree:put`. The first instance was `policy_dual_form`'s `default` entry (rust `-07-a` §4.2, fixed for `-07-d`),
the same S-15 stamp in a different row.

- **Durable state a row leaves for later rows is the operator's act.** Write it by raw `tree:put`, or remove it at
  the end of the row. Never write it through an operation that records the caller, because the record then ages
  with a connection the next pass does not have.
- **A cross-seat red that never reproduces at go may be go's harness meeting a value only that seat has** — here, a
  finite connection-token lifetime. Before calling the seat wrong, ask what differs in its posture.
- **Candidate for a check, not yet one:** a hygiene test that no row's `SendExecute(... "configure" ...)` targets
  the harness's own identity pattern or `default` without restoring it. Two instances qualify it as a discipline;
  it is not claimed until that check exists.

## The gate compiles the validator at every pass: do not edit `cmd/` while it runs (2026-11-09)

`validate-complete.sh` runs `go run ./cmd/validate-peer` once per pass, so each pass builds from the working tree as
it is at that moment. A file added under `cmd/` mid-run that did not compile turned pass 7 into a build error, and
the gate exited 1 with passes 1–6 green. **It was not a defect in the code under test.**

- **While the gate runs, edit only `docs/`.** Anything under `core/`, `ext/` or `cmd/` changes what a later pass
  measures, so the run no longer describes one tree.
- **An aborted pass leaves its peers running.** They hold `POLL_PORT`, and the next run's pre-flight refuses with exit
  2. They are this session's (`peer-manager list` shows the session id): stop them by name with `peer-manager stop`.
- **Report the run at a commit, with a clean tree.** A gate number is true of one tree; the report names it.

## A memo of completed verdicts does not bound a recursion (2026-11-09, cut D)

go's §3.6 kept each *completed* link verdict for one top-level call, which made the 2^N chain linear. It did not
stop a statement from re-entering its own verification: two certs that authorize each other's `attesting` made
the outer call walk again from depth 0 each time. `max_depth` bounds one walk, not the recursion between walks.
**A single remote `create_attestation` crashed a peer built at `1fddad2` with a stack overflow.**

- **Every recursive verifier needs an in-progress set, not just a done set.** A statement reached while it is
  being verified fails there (repair set §7.7 rule 4).
- **A depth bound inside a call that is itself re-entered is not a bound.** Ask what bounds the recursion between
  the bounded walks.
- **Enforcement:** `TestIdentityVerifyCert_AMutualPairVerifies` and the wire row
  `convergence.identity_r77_two_certs_authorizing_each_others_attesting_both_verify`. One instance so far, so this
  is an anti-pattern entry, not a discipline.

## A not-found is never a pass, and a sabotage run has three ways to lie (2026-11-10, cut G / G-K-09a-1)

- **An extension row skips on the profile the peer CLAIMS, never on a 404 or 501 from its own setup** (core §9.0
  *Oracle-side contract*; arch `ROUTING-2026-11-10-a-…` §7). A not-found read as "not hosted" passes a full peer whose
  extension is broken, and a core peer missing a MUST. Six rows did that until `f0f0740`. Two of them were over the
  core's own `register` and `configure`, so they passed a core peer that was missing a core MUST at every profile.
  keystone's list had none of the six: they were found by sweeping its class. **Enforcement:** `extensionCarveOut`
  (`profile.go`) is the one way to write the skip. `TestNoRowPassesOnANotFound` refuses a 404/501 branch that returns
  `PassCheck`, comments between included, and fails closed on a scan of under 50 files. A row may still key on the
  peer's *declaration* (`runSignatureKeepRows` reads the manifest binding, and fails closed on an unreadable one).
- **Sabotage that restores from git destroys uncommitted work.** A mutation loop ended in `git checkout <file>` and
  reverted that file's uncommitted cut-G edits along with the mutation. The suite happened to compile, so nothing said
  so; `git status` did. **Restore a planted mutation from a copy taken before it (`cp f /tmp/f.keep`), or commit first.**
- **A mutation that does not compile prints no `--- FAIL` line**, so a filter on FAIL lines reads it as "no teeth".
  The still-holds mutation first read that way. Filter on `FAIL|build failed|^ok`, or check the run's exit.
- **A gate's regex can be switched off by a comment.** `TestNoRowPassesOnANotFound` first matched only an immediately
  following `return`. The `c10` fix added comment lines inside the branch, and a re-planted pass went green. Its
  self-test now includes that shape.
- **`-count=1` again** (§ above, 2026-10-06 (d)): a full run after a refactor reported the liveness hygiene scan green
  from cache. Uncached, it was red: three call sites had become one walk.

## A MAY hook can hold a row on its own, and a lifecycle row needs the reader's anchor (cut H, 2026-11-10)

Two shapes from cut H's wire rows. Each was caught by running the new rows against a go peer
built from the pre-fix commit with the new oracle: restore `ext/` and
`cmd/entity-peer/main.go` from the old commit in a worktree, and leave `cmd/internal/validate` new.

- **A go-only MAY hook masks the effect.**
  `identity_r82_a_revocation_arriving_by_sync_ends_the_controller_cap` passed against pre-fix go,
  which had no revocation arm. go's §12.3 `IdentityBindingChecker` refused K_C on its own, because
  C's cert binding was no longer live. The row is right for the cohort, but at go it does not
  discriminate. The road row (a revocation after a handoff) does: the hook matches
  `identity-cert` only and cannot see N. **When a row judges a cap by presenting it, ask what else
  at the seat refuses a presentation, and drive one case that layer cannot see.**
- **A recovery or retirement in a rig whose reader holds no anchor is refused at create** (item 55:
  a lifecycle event answers to the reader's anchor for its handle). QUORUM's rig (`newQD11`)
  configures nothing, so I's recovery was a `400` fixture failure, not a peer defect. Put a lifecycle
  row on `r80Rig` (the reader trusts Q), or seed the entry first.
- **A row that is a coin on a tie-break says so in its comment** and names the row that always
  discriminates (`qr82Resolver`: a revived holder loses or wins the lowest-`content_hash` tie).

## A test double that embeds an interface hides the methods the code under test asserts for (ROLE track, 2026-11-11)

- **The shape.** `TestSEC2_AssignExcludeRace` was re-oracled on `IsRevoked` by recording every
  minted cap through a store wrapper `struct{ store.ContentStore; … }`. Embedding the *interface*
  hid the memory store's `store.Retainer` methods. So `KeepSignatureAhead` failed on every
  iteration, `:assign` minted nothing, and the race "leaked 0 caps". The old path-presence oracle
  would have printed the same. **Embed the concrete type** (`*store.MemoryContentStore`) so its
  optional interfaces carry through.
- **What caught it was the guard, not the assertion.** The re-oracled test refuses to pass when it
  judged nothing (`excludedRuns == 0`). Its first version also required `mintedCaps > 0`, and that
  is what fired. The scheduler then showed that exclusion nearly always wins the race without
  `-race`, so the stochastic test cannot be what drives the rollback leg.
  `TestSEC2_RollbackRevokesByMarker` drives it deterministically: a location-index double binds the
  exclusion the moment the cap binds. **A race test is a smoke test. The leg it exists for gets a
  deterministic row.**
- **The pass-0b register reads declarations from source.** Rows declared in a loop
  (`r.Declare(row.id, …)`) are `DYNAMIC`, and a citation that lands only in a guide or a proposal is
  `NON_NORMATIVE`. Both fail pass 0b against the baseline. Declare each row literally, and cite a
  normative section as the companion-draft rows do: `EXTENSION-X §n as amended by … DRAFT n — …`.
  Check with `go run ./cmd/conformance-register -check` before the gate, not after it.

## 2026-11-11 (d) — two ways a teeth check or a coverage claim lies

- **Bit again: "restore from a copy, never from git" was already in this file (the sabotage-loop
  entry) and was not applied.** Falsifying the H-7 rule, a `sed` disabled the per-call override
  in `deletion_markers.go`, and the restore (`git checkout`) also reverted the uncommitted
  `mergeOverride` type in the same file. A backup taken out of habit saved it. **Same shape, so
  no new rule, and the rule is still prose with no enforcement.** Copy the file before you mutate
  it and restore from the copy. Never use a bare `git stash` to falsify: the stash stack is shared
  with other sessions.
- **A coverage claim names the test, or the test does not exist.** The H-7 commit said the
  `pull` half was "pinned in-process". No test drove `pull` forwarding, because the claim was
  written from what was intended. A re-read caught it, and the follow-up commit added
  `TestPull_ForwardsThePerCallRuleToItsMerge` and falsified it. **Before a commit or a packet
  says "covered in-process", grep for the test name it cites.**
- Seen again, no new rule: two new rows cited only a proposal and failed pass 0b. The entry
  above covers it, and `-check` before the gate caught it.

## 2026-11-16 — a field nobody presents hides every defect in its shape; and change one thing at a time

Subscription phase 2 made go present the `deliver_token` for the first time. Four latent shapes surfaced at once:
the sender's outbound gate judged the handler dimension against the URI path while the target judges it against
the resolved handler (no token could pass both), and go's and rust's subscribe-time scope checks compared strings
where §5.4 canonicalizes. **None could fail before, because the token was loaded and dropped.** Candidate (bit
once): *when a value starts being presented or enforced for the first time, expect every check on its shape to be
untested, and drive it against each seat before claiming the shape.*

The diagnosis cost a wrong turn. Coverage failed; go changed the token's resource form to an absolute path AND,
later, found the handler-dimension cause, and never went back to test whether the resource change was needed. It
was not: `Canonicalize` reads `entity://{p}/x` as `/{p}/x`. The unneeded change broke rust's string-compared
subscribe (`403`) and was reported in a commit message as a defect it was not (corrected in `c3ec64e3`).
Candidate (bit once): **when a fix needs two changes to go green, revert each alone and see which one it needed** —
the same mutation discipline the rows get, applied to the diagnosis. A four-line `CheckPermission` probe over the
2×2 of forms settled it in one run.

Also seen today, no new rule: a validator file edited while a gate ran (py's first run, void); and a row that
counted "exactly one delivery" in an inbox its own direct send also delivered to (a race; count the refusals only,
and wait for one).

## 2026-11-19 — a row whose two codes coincide tells apart only the shape where they differ; plant every earlier shape (-K DRAFT 3)

**Candidate, bit once.** `authz_out_of_scope_revoked_root_record_held_and_dropped` was written to catch DRAFT 2's pin
(F278), and it does. Planting the *other* earlier shape, a record check left in the chain step without the pin, the
row stayed green: scope's refusal and the record's refusal are both `403 capability_denied`, so on the wire that build
is indistinguishable from DRAFT 3. The order is caught by a different row, the expired chain with the root's record
dropped, where the two codes differ (`capability_expired` against `capability_denied`).

**The rule:** when a change moves a check's position, list every earlier shape the code has had (here: DRAFT 1's order,
DRAFT 2's pin) and plant **each**, not only the one the row was written for. Then state per row which shape it detects.
A row that turns red on one plant has proved that much. Whether it reaches the other shapes is a separate question, and
only planting each one answers it.

**Also seen today:** a row cannot restart a peer it does not run, so -K's post-restart child is in-process only at go
(`TestKHA…`, on a clock that advances 1 ms per 100,000 reads so the collision is certain rather than lucky). The wire arm
is keystone's k-probe.

## 2026-11-20 — a pattern rule is driven with the peer wildcard on ONE side; and an open hole is a RED test under `-tags holes`

**-M lived in the spec's own pseudocode at all three seats, and no vector could see it.** core §5.2
`patterns_overlap` strips the trailing wildcard and compares prefixes, which is right only when the one `*` is last.
Every overlap vector we had either named the same first segment on both sides or had one concrete operand. Our two
wire checks built for exactly this attack, `exclude_matrix` and `include_payload_overlapping_exclude`, remote-qualify
the grant **and** the exclude, and the second's comment says to. **The rule:** a matcher or overlap row is driven with
the peer wildcard `/*/` on one operand and a concrete peer on the other, in both orders, with a both-wildcard disjoint
control. The test is `TestHoleM_*`. The brute-force oracle in `core/capability/hole_m_review_test.go` (some concrete path
matches both) is the instrument to reuse for any future matcher.

**The convention for a hole we have proven and not fixed.** A test that asserts the rule and fails today goes in a file
whose first line is `//go:build holes`, named `TestHole<id>_…`. The normal gate never sees it.
`go test -tags holes -run TestHole ./core/... ./ext/... ./cmd/...` lists every open hole, and **the fix commit removes
the tag**, so the test joins the gate in the same diff that closes it. Each one was proven to discriminate by patching
the site, watching it go green, and reverting. The wire half, `cmd/internal/validate/holes_wire_test.go`, drives the
same rows at any seat (`HOLES_ADDR=host:port`). It is a `_test.go`, so the conformance register and keystone's
`check_set_digest` do not move, and it **fails** when `HOLES_ADDR` is unset, because a register pointed at nothing must
not read as no holes. Every row carries a control that must pass first, so a peer that refuses everything reads
`SETUP`, never `HOLDS`.

## 2026-11-22 — a least-grant row presents its own root; the connection token reads through every exclude

**Symptom:** a wire row built to drive a per-path filter (a grant `include *`, `exclude secret/*`) PASSES against a peer
that has the hole. **Cause:** the row's caller connected with a policy entry naming the narrow grant, but under the
gate's open admission posture the connection token also carries `{handlers * resources * operations *}`, and any grant
covering a path admits it. A caller that may read everything cannot tell a filter from no filter. Measured: the first
draft of `revision.diff_answers_per_path_under_an_exclude` and `compute.tier1_held_literal_bound_only_where_excluded_is_not_found`
— the message printed the caller's grants, and the fourth was `*` on `*`.

**Rule:** a row whose verdict turns on what a grant does NOT cover presents a root the target mints on
`capability:request` with exactly the grants it names (`requestLeastRoot` + `sendUnder`,
`cmd/internal/validate/least_grant_reads.go`), never the connection token. Its FAIL message prints the presented grants
with their excludes (`describeGrantsWithExcludes`). **And run it against the commit before the fix** — the
discrimination run is what found this; a row green at the fix proves nothing about the hole.

## 2026-11-22 (c) — a row is not in a freeze set until go has run it at BOTH formats

**What happened.** The first SHA-384 freeze run against rust (go `776c6378`) went red on three rows, and none of the
three was rust's. Two attestation rows built a `system/peer` with `entity.NewEntity`, which uses the run's format, and
go's own constructor refuses a `system/peer` off the SHA-256 floor (§4.5a item 1a). They FAILed before sending a byte.
The F160 row ground its decoy to sort before *every* included key, but under SHA-384 the 33-byte floor-pinned identity
key sorts before every 49-byte key (ECF orders length-first), so the fixture was unbuildable and the row SKIPped as
unmeasured. Each had been green at SHA-256 since it landed, and **go never ran itself at SHA-384 before naming the
set a freeze candidate**. Fixed at `98527c7d`.

**The rule (candidate).**
- **Before a set is named a freeze candidate, run `HASH_TYPE=sha384 ./scripts/validate-complete.sh go` as well as the
  default.** A red row at go-on-go SHA-384 is go's own probe until shown otherwise.
- **A probe that authors a floor-pinned type (`system/peer`) names the format**: `entity.NewEntityFormat(hash.AlgorithmSHA256, …)`,
  never `entity.NewEntity`. "Sort first/last" fixtures compare only against keys of their own width.

**Also from this round.** G-22a-2 said `create` "returns no hash" without go reading `branchCreate`'s result struct.
**A reading of the form *X discloses nothing* is checked against what X returns before it is stated.** Rust caught it.

## 2026-11-22 (d) — a new pass does not keep a freeze: `check_set_digest` covers every shared helper

**What happened.** The active-format fix added a category in no default run and a PASS 9, on the reasoning that the
frozen passes' digests would not move. Every one moved. `buildAssertionIndex` (`checkset.go`) hashes every non-declaring
function body in the validator into the shared hash, so a change to any helper — here `signResponse`'s new argument and
the session-layer authenticate builder — re-anchors every pass. That is the design (the digest is over what the checks
*do*), not a defect.

**The rule.** Any validator change that touches a helper starts a new freeze; say so to the cohort in the same packet,
and never tell a seat its measured numbers "carry over" without comparing the digests first. Comparing them is one
`diff` of the gate logs' `check_set_digest` lines.

**Also from this round.** The peer-side floor check (§4.7 step 4) turned twelve session-layer rows red at go-on-go SHA-384:
the validator built its probe authenticates under the run's format, and every one of them was measuring step 4's refusal
instead of its own step. **A new receive-side refusal re-runs the cohort's probes against it** — a probe the peer never
judged was not known to be right.

## The "nested tcp_connect fails right after churn" flake is the peer's own §4.10(h) handshake rate, tripped by the validator (2026-11-23)

- **Seen three times as unexplained:** pass 6 `r1_payload_over_limit` (2026-10-25), pass 6 `r2_chain_depth_over_limit`
  (2026-11-20), pass 8 `r1_payload_over_limit` (2026-11-23, at `312266df`, SHA-256). Each time a fresh client's
  nested `connectivity.tcp_connect` failed in 0 s on the row after `concurrency.t2_2_connection_churn`.
- **The cause, from the peer log:** `session: §4.10(h) handshake rate reached; closing 127.0.0.1:… with no byte`, at
  the failing second. `handshakesPerSourcePerSecond = 200` (`core/peer/session_conn.go`). `t2_2` runs `t22Cycles = 100`
  cycles with nested reconnects, all from 127.0.0.1, and the next row's connect lands in the same one-second window.
  **The peer is right:** the bound is the spec's. The validator exceeds it.
- **Why it looked random:** most runs trip it too (one 2026-11-23 pass-1 log has 146 refusals), but the refusals land
  on nested checks that are not scored. Only when one lands on a scored row's first connect does a pass go red.
- **Classify it by the log line, not by a re-run.** `grep -c "handshake rate reached" ~/.entity/logs/<peer>.log`. If
  the failing row's timestamp matches a refusal, it is this, not a defect.
- **Owed, after the tag (it moves `check_set_digest`):** the validator waits out the window after `t2_2`, or paces
  churn under the bound. §4.10(h) lets any peer enforce such a bound, so a sibling with a tighter one will
  hit it deterministically.

## A single-format run cannot see a peer that re-addresses what it received; `C1=1` can, and half of what it reports is the validator's (2026-11-23)

- **The class.** A peer that rebuilds a received entity from `{type, data}` gives it a hash under its **home** format.
  When the home equals the sender's format, the rebuilt hash equals the carried one and every check passes. The defect
  is invisible in every pass that runs the target and the validator at one format, which was every pass but the
  four-row `active_format` one. At go it was `ext/conformance`'s re-entry arm rebuilding a presented capability and its
  signatures with `entity.NewEntity`. At another seat it was a capability's child link, and a COMPUTE standing grant,
  hashed under the home.
- **The configuration that drives it:** `C1=1 ./scripts/validate-complete.sh <impl>`. Pass 1's whole surface runs with the
  target at a SHA-384 home and the validator at the floor. The connection then negotiates down, and every surface that
  keeps or forwards what it received is exercised across a format boundary. The evidence that it discriminates: with
  the re-entry fix reverted, it adds exactly `t1_2_concurrent_reentry` (downstream 403). With the fix, that row passes.
- **Read its FAILs in three bins before routing any of them.**
  1. **The validator's floor assumption.** It compares a hash it computed at its own format with content the **target
     authors**, which §1.2 puts at the target's home: a deletion marker, a stored signature built from
     `keep-request.signature` data, a content blob, a compute-materialized entity, the served trie, a relay store entry.
     These are not peer findings. The fix is to compare by content.
  2. **A signer and an author who compute different hashes.** The caller signs an attestation or identity cert, and the
     peer authors it from the fields under its home. The carried signature then targets a hash the stored entity never
     has. Every seat fails it and none is wrong under the text. It is a spec question.
  3. **What is left** is a real re-addressing defect at that seat. In practice it is the rows one seat fails and the
     others pass.
- **It is a diagnostic, not the gate.** It runs two passes and prints that it is not the release gate. Quote its numbers
  only as a diagnostic. It refuses before any peer starts if `C1` is not 0 or 1, or if `HASH_TYPE` is also set.

## A suite quoted as green is run with `-count=1` (2026-11-23)

`go test ./...` reported `cmd/internal/hygiene` as `(cached) ok` while `TestNoAbsentCapabilityReadsAsThePeersOwnAct`
was red on a site added earlier the same day. The hygiene gates read source files as data, and a cached result is a
claim about an earlier tree. **A close-out that says "full suite green" ran `go test -count=1` over all three modules**,
and says so.

## A frozen row can encode the shortcut it was meant to test (2026-11-24)

Building deliver-token DRAFT 2 in full (a local delivery presents its token) turned frozen `subscriptions` from
36 · 0 · 0 · 0 to 10 F. **The rows were not checking the peer's delivery. They were green only because of the same-peer
shortcut the fix closes.** The validator's leaf names the target's inbox by a bare path, and the validator is that
leaf's granter. Core §5.5a reads a bare path in its granter's frame, so the leaf names the validator's own inbox, and it
reached the target's inbox only because nothing presented it. Naming the inbox in the target's frame then failed 27
rows at subscribe, on the string-compare coverage check the same proposal removes.

- **When a fix for a hole moves a frozen row, find out what the row was exercising before calling it a regression.**
  Read the peer log for the refusal, then repeat the row with the validator's input made spec-correct, as a reverted
  experiment. If both fail, the row and the hole are one shape.
- **This is the spec owners' call, not the implementation's:** re-freeze the category, or ship the half the frozen set
  allows. Build both, measure both, and keep the half that moves frozen rows on its own pushed branch
  (`deliver-token-draft2-full`), so the choice costs nothing to make either way.

## Undo a mutation from a copy, never from git (2026-11-24, twice in one session)

- **`git checkout <file>` to undo a mutation reverts every uncommitted edit in the file, the fix included.** It was
  recovered only because a backup copy had been taken first. A mutation goes: `cp f ~/.cache/scratch/f.bak`, mutate,
  run, `cp` back, `cmp`.
- **`git cherry-pick --no-commit` stages every file it touches.** A later `git add <paths>` that leaves one out still
  commits the staged version of it. A commit went in with a file the tests had never seen; it was caught by `MM` in
  `git status` and amended before the push. After `--no-commit`, check `git diff --cached` file by file against what you
  tested.

## A gate run is what finds a lock re-entered through two spellings (2026-11-24)

The tracker's "root I wrote" record was keyed by prefix as written. `system/` (the publisher) and `/{peer}/system/` (a
revision config) are one storage path, so each spelling's write read as foreign to the other. The repair then deadlocked
inside the other spelling's prefix lock. Every unit row passed. **The full surface (pass 1) has both configs live at
once, and showed it as one `i/o timeout`** at `auto_version.rev_reqexcl_prefix_frame`. Key state about a path by the
canonical path, never by the spelling that produced it. A fix that adds work inside a sync hook runs it off the
writer's goroutine, or proves no lock is held.

## A row that waits a spec-derived duration breaks when the spec moves a term off the wire (2026-11-28)

`session_layer.session_once_at_most_once` waited `once_max_ms + 3S + 2 s`, both terms read from the hello. `-39-B`
DRAFT 3 made the peer's period `(1 + ρ)(L + 3S)` with **L the largest `once_max_ms` ever declared** and ρ the peer's
own clock gain, neither on the wire. Building the kernel half alone would have reddened go's own gate (at the gate's
5000 ms and S, about 107 s against a 97 s budget), and nothing in the unit suite could see it. It was caught by
reading the row before running the gate. **When a spec change moves a quantity a row computes from wire values,
grep the validator for that quantity in the same commit.** The row now waits a budget (twice the hello's period) and
its FAIL names the ceiling. Candidate, bit once.

- **A capability the validator mints for itself is read in ITS frame, the validator's, so a relative resource names
  the validator's own namespace, not the target's (earned 2026-11-28, A-28i-2).** A subscriber capability C1 with
  `Resources: prefix*` was refused `403 capability_denied` ("insufficient capability for handler scope") at a go peer
  that was right to refuse it (core §5.5a). The row said *not driven*, never PASS, because its subscribe step fails
  closed. **Name the target absolutely (`/{target}/…`) in any grant whose granter is the validator.** The dt2 control
  row already did, and that is why it worked. Candidate, bit once.
- **A row that revokes the validator's own connection grant ends the validator's session, so it cannot test what
  happens after a revoke.** Delegate a sibling capability, present it, and revoke that. When the subject is the
  subscriber capability, mint the deliver token from the parent, never from the sibling. Otherwise a peer that judges
  only the deliver token passes for the wrong reason. Shape: `subscription_delivery_stops_when_the_subscriber_capability_is_revoked`.
- **A description citing a removed section reads PARTIAL in pass 0b** (earned 2026-11-28). "§4.2b removed" is a
  citation of §4.2b, and after the fold it resolves nowhere. Say what the text now says, at the section that now says
  it.

## Three gate runs started together collide on the reference peer's binary (2026-11-28)

- **Seen:** three `validate-complete.sh` runs (go, rust, python) launched in the same second. Rust's exited 1 before
  any check: `Error starting Go peer: fork/exec ~/.entity/bin/<hash>/entity-peer: text file busy`. Every run builds
  the Go reference peer to the same content-keyed path, and one exec'd it while another was still writing it.
- **It is not a result.** The log ends after pass 0b with no pass 1. Classify by that line, re-run, and never report
  the exit as the seat's.
- **Stagger the starts** (three minutes was enough: the build is the first thing a run does). The 2026-11-28-a
  report ran two seats at once and did not hit it; three did.
- **And, the third time:** the mutation-undo rule above was broken again this session. `git checkout <file>` after a
  sed mutation restored HEAD and took the uncommitted fix with it; it came back only because a copy had been taken
  first. The copy is the undo. Git is not.

## The hygiene gates read source go's test cache does not key on (2026-11-29)

`cmd/internal/hygiene` walks `core/`, `ext/` and `cmd/entity-peer/` and greps the source. **Editing a file it reads
leaves its result `(cached)`**, measured: append a comment to `core/protocol/connect.go`, run
`go test ./cmd/internal/hygiene/`, and it reports `(cached)`. So a full-suite run after a change can show the gate
green while it is red. That is how `553644cd` went in with `TestTheNamedKeepersKeepThroughKeep` failing. **Run it
uncached:** `go test -count=1 ./cmd/internal/hygiene/` (in `AGENTS.md`'s suite line). `make test` runs in a fresh
container and is not affected.

**And a wrapper can hide a write from a gate's regex.** The same commit spelled a signature bind
`undo.Bind(li.Set)(sigPath, …)`, which matches none of the gate's shapes, so the write vanished from it: a quiet gate,
not a passing one. The held entry stopped matching, and that is the only reason it showed. Spell the call the way the
gate reads it (`bind := …; bind(sigPath, …)`), and say why at the site.

## A refusal row's input breaks one rule under every parent, or it measures the parent (2026-11-30)

G12-a (future-dated link) set `expires_at = now + 2 days` on a link under the client's connection cap. Go's and py's
floor-only connection cap has no `expires_at`, so the link failed only G12. Rust's expires in minutes, so the link
also outlived its parent (§5.6 attenuation), and rust answered the chain step's code. The row read as a disagreement
about **step order**. Rust inferred that go tests future-dating first, without opening go's tree, and routed that to
arch. Go's order is rust's. The difference was a field **the peer's start posture** sets, not the code under test.

- **Edit no field a parent bounds** (`expires_at`, scope, depth) on a refusal row's link unless that field is the
  subject. Leave it as minted: every admitted control already proves the minted value fits the parent.
- **Give a refusal row a control built the same way minus the one defect**, and require the control to be admitted
  first. G12-a had none, although its file's header said every row did. It has one now (`1b9c3071`); that is the
  enforcement point.
- **Two seats answering different codes is a question about the input before it is a question about order.**
  Check what each seat's parent looks like before routing an order dispute.

## Retiring a rule: sweep the oracle by what a row asserts, not by its name (2026-12-07) — CANDIDATE

**What bit:** core -F withdrew the one-live-handshake-token rule. Go retired the three rows the proposal named
(`p_replaced_token_rows.go`) and left four more asserting it: the two B1 rows (`b1_live_token_rows.go`) and the two
redial rows through `judgeRedial` (`redial.go`). All four passed at go, rust and py, because each kernel reuses under
§4.2 when the scope has not moved. The branch that asserted the withdrawn rule was reached only by a granter that
mints fresh, so keystone's generated peers were the first to fail them (keystone -07-b found the B1 pair; the
redial pair turned up in the sweep that followed).

**The rule:** when a rule is withdrawn, grep the oracle for its **observable**, here `capability_revoked` beside
*replace / fresh / earlier / redial*, not for the rows a proposal lists. And a row with a branch that only one kind
of peer reaches needs an in-process test that drives that branch: `TestJudgeRedialFreshMintLeavesEarlierLive` changes
the entry between sessions so the mint is fresh, then asserts PASS, and FAIL after a revoke.

**Gate:** that test, for `judgeRedial`. The sweep itself is still a habit, not a check.


- **Before writing a wire row, prove its input reaches the code under test on the wire (candidate, first bite 2026-12-07).** Our `-07-d` §5 handed ourselves a row 30 "wire shape": a delegated child carrying a grant with an unreadable `peers` value, asserting a listing omits the child it covers. No conformant peer's listing filter ever sees it — §5.6 `grant_subset` fails the child's link first (403 `capability_denied`), and a root carrying it is refused at mint — so the row would PASS everywhere and discriminate nothing. Rust's original row was in process, with a capability built directly, which is where the rule is observable. The tell: the row's PASS condition ("X is not shown") is also satisfied by an earlier refusal. Enforcement: every new row carries a control arm that is admitted (here, the `*` control) AND a mutation that turns the row red; a row with no such mutation goes in process, not on the wire (go `2b36fcae`).
  > **Second bite, different shape (2026-12-07, arch `-07-e`).** `-G` §6 stated G-2 and G-3 as a tree `get` and `put` with `resource` omitted. Neither request exists: EXTENSION-TREE answers an absent-`resource` `get` with the root listing, and `put` requires a resource. This time the input could not even be sent, rather than being refused upstream. Applying the candidate caught it before any code was written, and the defect turned out to be real on the params-path operations (`extract`, `merge`), whose rows were built with controls and with a mutation that turns them red (`b32771c7`). **Second bite, so per §3 it is due for ratification, which needs an enforcement point beyond a per-row control. None is built yet.** **How it goes to arch (operator, 2026-12-07):** a row shape go can derive from text that has already landed is decided, built, and handed over as a text correction for the fold. It is never sent as a question, and never as a new cycle. `-07-g` first went out worded as an ask and had to be restated.

  > **Second bite, different shape (2026-12-08, arch B-474).** Arch's -08-o §3 named four rows asserting the behaviour
  > B-474 removes (code read through `lookup/tree` runs under the reader's authority). There were eight, plus the
  > compute corpus's `worked/recurse/tail-sum` vector: `v38_newton_sqrt`, `algo_fibonacci_5/10` and
  > `eval_construct_field_extract` used the same road and were not on the list. **They were found by running the
  > changed peer through the categories and the unit suite, not by grep and not from the list.** So the enforcement
  > point that exists is the gate run on the changed kernel: a removed behaviour's rows fail there. Due for
  > ratification by §3; what is still missing is a way to find the rows before the kernel changes.

## A check that accepts more than one answer cannot fail the defect its name gives (2026-12-08) — CANDIDATE

**What bit:** arch -08-r §1 found five oracle checks that pass a peer with the defect they are named for, and four
are one shape. `ingest_rejects_unrepresentable_expiry` counted any non-2xx as denied (a bignum is `400
non_canonical_ecf` at the frame, a negative `403 capability_denied`, and it read neither). `listing_get_roundtrip_fetch`
skipped any entry without a top-level `hash` and passed on *"nothing to verify"*, so a wrapped entry was invisible.
The floor `type_system *_match` rows flattened `extends` and downgraded optional-field differences to WARN, which hid
go's own `system/handler/manifest` extending `system/handler/interface` for as long as the census existed.
`chain_resources_never_match_…` drove an arm that §5.2's exclude matcher also refuses, so a peer skipping §5.5's pass
still passed. The fifth asserted a pre-`-K` reading.

**The rule:** a refusal row asserts `(status, code)` per arm; a row that verified nothing FAILs, never PASSes; a row
whose refusal another rule also produces carries an arm only the named rule can refuse (conformance's `rn0`). The
tell is a PASS message that does not name the code it saw.

**Gates:** `TestFloorBlockDiffHasTeeth` (seven mutations, each a difference) and `TestGoPublishesEveryFloorTypeAsItsBlock`
for the census; each rewritten row is otherwise teeth-by-control only. No general check yet.

**Second bite, another shape (2026-12-09):** not a wire row but a unit test over a corpus vector.
`TestV325CornerOutcomes` asserted CV-9a's boundary was *a value*, not *which* value. When B-474 made code read through
`lookup/tree` run with no authority, the vector answered `[not_found, not_found, not_found]` (still a value), measured
nothing of §8.3, and stayed green until py read it. Now `TestCV9aContainsDepthExceededAtTheMiddleElementOnly` pins the
elements. This is two bites in two shapes, so the rule is earned for ratification, but it has no general enforcement
point yet; until one exists it stays a candidate (§3: a discipline with no gate does not count).

## A sampled row reaches whatever its sample lands on, and the count moves it (2026-12-09)

**What bit:** `v9_prefix_key_form` sampled eight served keys by stride over the sorted key set. One key,
`system/peer/published-root`, is the publisher's own head: a trie cannot bind the head that signs it, so it always
holds an earlier one and differs from the tree-face under a stable root at every kernel. The stride reaches it or not
depending on how many keys the trie holds; rust added bindings this round and failed 6 of 12 passes, having passed 9
of 9 before. It is go's row, and it could have hit go's own peer just as easily.

**The rule:** a sampled row's assertion holds for every key it can sample, or excludes by rule the keys where it
cannot — never by the luck of the count. When a row's pass rate moves with no change to the peer behaviour it names,
suspect the sample before the peer. Fix: `publishersOwnHead` (`1c625908`); the head still has to resolve.

**Gate:** `TestPublishersOwnHeadIsOnlyThePublishersHeadPath` (the exclusion is exactly that path, in the publisher's
own namespace). No row runs v9 against a trie whose stride lands on the head.

## 2026-12-09 — a probe that authors as a second identity must not sign through `signEntity`

`signEntity` records the signing key (`rememberAuthorKey`) in session mode, and `SendRawEnvelope` routes any EXECUTE
whose author has a recorded key onto **that key's own session**, where the author IS the session's peer. RESP-IDENT-1
(a response to another author carries the responder's `system/peer`) therefore measured the wrong rule and FAILed at a
correct go peer: the request never crossed the harness's session. Traced, not theorized: the probe's `request_id` never
reached the dispatcher's M2 branch. **Rule:** a row whose subject is "an author that is not the session's peer" signs the
root directly (`types.SignatureData{…}.ToEntity()`), and says why in a comment. The mutation (M2's include removed →
red) is what shows the row now measures M2.

**Recurrence, known shape:** five new `Declare` strings cited *"Amendment N"* and one cited only a proposal; pass 0b
went red at the gate. `go run ./cmd/conformance-register -check` would have said so in seconds, before the twenty-minute
gate. Cite *"ENTITY-CORE-PROTOCOL §n as amended by core PROPOSAL-… DRAFT n …"*, and run `-check` after any `Declare` edit.

**The gate refuses a tree it cannot read as git** (*"cannot tell whether the tree changed under the run"*): a `git archive`
copy is refused, exit 2, by design. Freeze with `git worktree add --detach ~/.cache/scratch/gate-wt-<sha> <sha>`; the
siblings resolve through the symlinks already in `~/.cache/scratch/`.

- **A shape added to a row the gate does not run is a row nobody runs (2026-12-09, first bite).** `bfbe86a4` put
  py's three wide-varint `peer_id` shapes into the nonce-handshake hello rows (`runConnectErrorChecks`). Those are
  skipped under `SessionMode`, the default since the session became the default binding, so the gate never sent them,
  and the commit message said the rows were added. Caught only by grepping the gate log for the row's name before
  quoting it. **Before you say a row covers something, find its name in the gate log (`grep -c <row> gate.log`, not
  zero), and when extending a row, check which binding's suite calls it.** The session's own are in
  `session_layer.go`. Mutation-check the new arm against a peer built with the defect (here `maxVarintLen = 2`).

## A spec-sanctioned outcome the gate does not know is a FAIL; and parallel builders share one peer registry (2026-12-09)

- **A row its ruling names not-applicable** (SUITE §5's `keep` rows; `-M` Am. 1 §9.7's RENEW-EMPTY-1) is scored only
  through `isNotApplicable`'s closed marker list (`cmd/internal/validate/result.go`). A row that SKIPs "not applicable"
  in its own words is a FAIL in the gate, three times over (passes 1, 6, 8). Add a marker **with the ruling that names
  the class**, never a looser match. `TestOnlyARuledNotApplicableLeavesTheFigure` holds the line.
- **Pass 0b and citations built from constants:** the register now folds `const ref = draft + "…"` exactly; a ref
  citing only a proposal is still non-normative. Cite the amended section "as <draft> amends it" and run
  `go run ./cmd/conformance-register -check` before handing a row over.
- **Parallel build agents** (five, 2026-12-09): one worktree each under `~/.cache/scratch/<batch>/`, with symlinks to
  the siblings there, or every `../entity-core-protocol` spec guard silently skips. Give each a port range and a
  peer-name prefix. **Forbid `peer-manager stop --all`**, because subagents share the session id and `--all` stops the
  others' peers. Agents run targeted tests only; the lead merges one branch at a time and runs the full gate once,
  on the merged tree. That gate found what no branch could: a timing defect between two branches' changes (above, in
  `PROTOCOL-WIRE-INVARIANTS.md`) and ten rows two agents never ran the register on.
- **Bit again the next day (2026-12-10, seven agents, 19 rows), because the brief did not carry the command.** Each
  agent was told to cite the amendments (arch G-10a-1), and wrote `Am. 2 §10.5` and `(§9.7)`. The register binds a
  `§` to the last document it recognises. A protocol proposal is not one: it is not indexed, and its name has dots.
  So a draft's sections were looked up in ENTITY-CORE-PROTOCOL or the extension, and read `PARTIAL`. **The cure is
  the citation form: cite the normative section with `§`, and name the draft's own sections in words, `Am. 2
  section 10.5`.** The enforcement point is the brief itself. Every build agent's brief names
  `go run ./cmd/conformance-register -check` as a step before it reports. The lead runs it on the merged tree
  before starting the gate.
- **`-write-baseline` run from the main checkout reads the LIVE siblings through `../`, not the frozen copy the gate
  reads.** Arch committed mid-batch (an audit only, `227ea00`). Before re-pinning, check that each sibling's `HEAD`
  matches the frozen copy, or re-pin from a worktree under the batch directory.

## A check that compares a snapshot to a live surface guards every branch that reads the live one (published_root.v9, 2026-12-10)

`v9_prefix_key_form` samples keys from the published trie (a snapshot at one root) and resolves each on the live
tree. It already re-read the root before failing a hash mismatch, but not before failing a path that no longer
resolved, which another category deleting its own config in the same pass produces. One pass in three failed, once.
The guard now covers both branches. A key that cannot be judged is not counted, and a sample with none judged fails
rather than passes. **When you write such a check, list every read of the live surface and give each the same race
guard, and make "nothing could be judged" a failure.**

## 2026-12-11 — a reworded validator message moves `check_set_digest`: read the digest from a run, never infer it

Two go packets told py and arch that a commit which only reworded a skip message left the digest where the oracle had
it. It did not. `checkset.go` hashes the **source of each check's declaring function**, plus every other declaration
in `cmd/internal/validate`, so any byte changed there moves the digest, comments included. The next gate run printed
a different digest over identical counts, and arch had already quoted the stale one.
**Rule:** a packet that quotes a digest quotes it from the gate log of the commit it names. A commit touching
`cmd/internal/validate/` moves the oracle, however small the edit. The counts can stay identical while the digest
moves.

## 2026-12-11 — a validator B-side that serves without reading what arrived cannot fail a sender (row 68, K-11a-1)

Every row where the target sends back over the validator's session (the reentry echo, the scripted REVISION remote)
answered whatever arrived, and the validator delivered no grant in `authenticate`. Go, on an accepted connection with
no grant from the dialer, carried the token **it had minted for the dialer**, and `pull_admits_every_reachable_version`
passed on it for weeks. Nothing looked at `capability` on arrival, so no row could fail a sender that carried the wrong
one or none. Keystone measured the same class in its generated peers and asked for the check.

Two lessons, one per side:
- **A row about what a sender puts on the wire needs a send whose gate passes.** The §7a.1 scaffold's ambient arm
  never sends: its grant is narrow and names no peers, so the sender's own gate refuses every foreign target. The sender
  check rides REVISION's `pull` instead, whose grant reaches every peer for `fetch` and which presents nothing. Before
  writing a sender row, find the send that actually crosses the wire on a conformant peer.
- **When the validator plays a peer, it plays all of it.** It now delivers a grant in `authenticate` (S-4), as a peer
  that dials does. Before this, a conformant target had nothing to carry on the reentry road, and a defective one could
  not be told from it.

Gates: `an_ambient_send_carries_the_grant_its_target_delivered` (`revision`), and
`TestAnAcceptorCarriesOnlyACapabilityItHoldsFromTheDialer` (`core/peer`), each red with the fix undone. Promotion: a
first bite of "the far end of a probe judges nothing". It is a candidate, not a rule.

## 2026-12-13 — a deny row is refused first by whatever check is cheapest: RATIFIED (second and third bites)

The rule above (*a deny row must be refusable ONLY by the rule it names*, candidate since 2026-10-05) bit twice in one
row, `host_process.proc_2a_wildcard_entry_refused`, and the wire mutation (the bridge's literal rule deleted) is what
showed it both times:
- **The extension's own later check refused first.** The row asked a wildcard-only child to `run` a program; a
  wildcard entry names no `allowances.programs`, so 13.3 refused it with §4.1 gone. Moved to `input` to the
  validator's own process: owner-admitted, no allowances, nothing left to refuse it but §4.1.
- **Dispatch refused first.** The child's resource was `*`. In a capability the *validator* signs, `*` canonicalizes
  to the validator's namespace (PR-8), not the target's, so dispatch answered `403 capability_denied` before the
  handler was asked. `/*/*`.
- A third row (`proc_signal_ends_the_group`) passed with its rule removed because the peer ends the record when the
  leader exits, so the orphan never showed. It now looks for the orphan (an argv marker, a `/proc` scan by a second run).

**Ratified. Enforcement: every new wire deny row is mutation-run against a rebuilt peer before it is committed, and a
survivor is read as a row defect first** (`~/.cache/scratch/hp-mut/wiremut.py` is the shape: apply, restart through
peer-manager, run the category, restore from a copy).

Also this session: **L-10 broke a unit fixture that the gate cannot see.** `ext/revision/follow`'s mesh test mounted a
root without `SetOwnState` and sat red on `dev` for a day; the close-out quoted the gate (which runs no unit tests)
and not the suite. A close-out names both: `go test ./core/... ./ext/... ./cmd/...` and the gate's per-pass exits.

## 2026-12-13 — a row that leans on a second rule fails for that rule's reason; and HEAD stays still for a gate

**A row must fail only on its own rule.** `proc_2b` (§15.1, consent at every link) ended its control by closing the
process at the owner's `seq` 0. Under the mutation "one sequence per process" (§15.4, PROC-14's rule) that close was
taken as a repeat, the process never ended, and `proc_2b` went red for PROC-14's reason. Each mutation reds exactly
its own row, or the red does not say which rule broke. The fix was to judge the control by its answer and end the
process by signal. **Method: run every mutation against the whole category, not only the row it targets, and read
which rows went red.**

**The gate refuses a moving tree, and it is right to.** A commit to Go code landed while `validate-complete.sh` was
running (`38279714`, a seed-file refusal). The script's tree check printed *"The Go tree changed while this gate ran …
not a measurement of either tree"* and exited 1. Every pass had read 0. Docs may change during a run; Go files,
`go.mod` and **HEAD** may not, so packets wait for the gate too. Build branch work in a linked worktree
(`~/.cache/scratch/<name>`), which moves neither.

## A green suite says nothing about what an operation costs: count it (2026-12-13, candidate)

Arch asked for REVISION's and a root's cost under a burst (arch `-13-n` §3a), and nobody had measured either. The
first count found five go defects that every test and the full gate had passed: the watcher losing files written into
a new directory, no overflow recovery, `BuildTrie` storing 23× its trie in unreferenced intermediates, a carried
deletion marker rebuilding the version trie on every later version, and the marker puts storing intermediates too.
Deleting one 200-file directory under `auto_version` wrote 1.45M trie nodes in 42 s; after the fixes, 923 in 2.3 s.
None of it was a wrong answer: every root, every binding and every wire reply was right. **A test checks the answer.
Only a count of what was written, and how long the tree took to match the disk, sees a cost or a loss that eventually
looks right.**

**The rule.** Before saying anything about what an operation costs, or that a watcher "keeps up", run the gated
measurements and quote their numbers with the commit: `ext/hostfilesystem/burst_cost_test.go` (`MEASURE_BURST=1`;
`TestBurstDiag_ADirectoryCopiedIn` names each path a burst loses) and `ext/revision/follow/link_cost_test.go`
(`LINK_COST=1`; `TestRevisionCost_WhoRewritesTheTrieOnADelete` splits the cost by posture). Count entities by type
with a wrapping store; a rebuild that writes the same root is not free if it writes other nodes. The defects' own
gates are ordinary tests (`TestWatchedWalk_…`, `TestWatcher_AnOverflowRescansTheRoot`, `TestBuildTrie_Writes…`,
`TestTriePutAll_…`, `TestEmitDeletionMarkers_ACarriedMarkerDoesNotRebuildTheTrie`); the measurements are not gates.

## A new state on a road the peer's own writes travel is tested with those writes coming back (2026-12-15, candidate)

`0d36981a` made a reverse write whose blob is not admitted **pending** (HOST-FILESYSTEM §5.3). Eight new rows were
green, five mutations red, and the full unit suite passed. **The gate failed three rows in four passes.** The peer's
own writes travel the same road: the handler's write and the watcher's binding come back to the reverse write as tree
events with no principal, are refused admission, and had always returned silently because the disk already held them.
As *pending* they froze the path. Every new row drove the reverse write with foreign deliveries. None drove the
watcher and the reverse loop together. Fixed at `8bd1ff42` with a row that sends the peer's own binding back
(`TestPending_ThePeersOwnBindingComingBackIsNeverPending`).

**The rule.** When a change turns a silent return into a recorded state (pending, refused, held), list every caller
that reaches that return, the peer's own acts first, and give each one a row. **A mutation row that panics is not
red.** This row's first form panicked on a nil watcher context, and a FAIL line printed for it. Grep for `panic:`
beside `--- FAIL`, as for a compile error (handoff 12-15 (a)).

## A row whose failure is a race is red by chance: measure its red rate, and pair it with a row that builds the state (2026-12-15, candidate)

FOLLOWING Am. 10's `REV-MUTUAL-FOLLOW-SETTLES` (`ext/revision/follow` `TestFollow_TwoMutualFollowsSettleAfterABurstOnBothSides`)
is the row the fold names, and its mutation is the storm's mint. The first form of the row (one burst, then wait) was
**green under that mutation**. The storm starts only when two pulls each read the other's head one merge stale, about
once per 100–200 rounds of the posture. Disabling the fix outright and re-running showed the same thing: the old path
stormed in 1 run of 3 and the mint mutation in 2 of 3. **So "green under the mutation" was the race not firing, not a
row without a target.** The row became 100 rounds, each of which must meet, and was then red 3 runs of 3.

**The rule:** when a row's red depends on a scheduling race, (1) run the mutation several times and write the measured
red rate in the row's comment, and (2) put the deterministic teeth in a row that *constructs* the state the race
produces. Here that is `TestSameRoot_AStaleCrossLinkIsReplacedNotStacked` and its wire twin
`rev_same_root_a_stale_cross_link_is_replaced`: a stale cross-link merged against a newer head, red under the mint
every time. Tell arch which row carries the certainty, so a fold condition never rests on a probability (go `-15-k`
§1.3). **Before calling a mutation "no teeth", turn the fix off entirely and see whether the failure comes back at
all.** That one step separated "the row misses it" from "the race did not fire".

## A sibling's tip is the image the run used, not the checkout read at session start (2026-12-15, candidate)

`peer-manager start --type rust` rebuilds the image whenever rust's checkout has moved past it. Rust committed
`96cc23ee` mid-session, so the same-root rows ran against `96cc23ee`, while the commit message written right after
named `1a1a043a`, the tip read hours earlier. The message is pushed and wrong. The packet (`-15-m`) carries the
correction. **Read the tip from the image at the time of the run:** `podman image inspect entity-core-rust --format
'{{index .Config.Labels "org.entity.git.commit"}}'`, or the `Rebuilding … predates <sha>` line peer-manager prints.
**Enforcement candidate:** `peer-manager start` printing `built from <commit>` on every start, not only on a rebuild,
so every log carries the tip it measured.

## A green mutation is evidence only once the mutation is shown to have fired (2026-12-15 (d), ratified: two shapes in one session)

Four mutations stayed green this session. Two were real lessons about the rows; **two were mutations that never
changed behaviour**, and reading them as "the row has no teeth" would have sent a session to rewrite a correct row.

- **The injected act failed silently.** C3's "a message file committed inside the prefix" wrote with `_ = h.Put(…)` at
  an absolute path the peer-relative `Put` refuses. Every put failed, nothing changed, the row stayed green. Printing
  the error showed it.
- **The mutated branch is not where the value is decided.** `REV-DELETE-VS-EDIT-DEFAULT`'s first mutation changed the
  `strategy == ""` branch of `resolveDeletionVsEntity`. The default is resolved upstream, in three places that read
  `defaultDeletionStrategy`, so the branch is rarely reached. Mutating the constant made the row red.

**The rule:** before reading a green mutation as a missing tooth, prove it fired. Never discard the injected act's
error (`_ =`). Trace where the value under test is actually decided (A1) and mutate that site. A mutation that changes
nothing measured is not a mutation.

## A layer behind another layer is green under the first layer's bug: check each layer's own output (2026-12-15 (d), candidate)

Two of this session's green mutations were real, and they had one shape. REPOS Am. 7's lift and the prefix's revision
config both apply the record's `exclude`, so a broken lift still produced the right version: the config removed the
path at commit. The listing reader's "the version does not bind this path" check sits before a content-hash check
that also refuses the forged file. **Defence in depth hides a broken layer from any row that reads only the final
answer.** The lift's bug was still real: its bundle name disagreed with the version's, so `SyncDir` would have made a
version on every run.

**The rule:** a row covering a layer that another layer backs up asserts that layer's own output (the lift's entries
and bundle name, an unchanged sync, the refusal's reason), not only the final version. Rows:
`TestRepos_AnEmptyDirectoryIsExcludedOnlyByAPatternMatchingItsPath`, `TestRepos_C22_…`.

## Two correct mechanisms can compose into a loss, and only running them together shows it (2026-12-15 (d), candidate)

A standing follow is correct, and so is a commit of a directory as it stands. Together they lose data: a directory
that missed a followed edit commits a version that reverts it, and the follow carries the revert to every peer as a
fast-forward. No row of either mechanism could see it, because each was right alone. It is B-568's shape again (two
correct follows, a storm). Found while writing C3's second phase, which had to rewrite each directory from the merged
head first. Routed as G-15o-1 (go `-15-o`), with a probe in the packet's §2. **When a row composes two mechanisms,
ask what the second one does with the first one's output when a party is stale.**

**Second bite, a different shape (2026-12-15 (e)): a fix written as a sequence of operations reopens the race it
closes.** REPOS Am. 8's realization reads *a branch at the base, a commit on it, the merge*. Built with a checkout, the
prefix's one working tree is the side branch for a moment, and a standing follow's pull merges into it then; the
directory's commit reverts that edit on the branch and the merge carries the revert back. The fix's own steps compose
with the follow exactly as the bug did. Go builds the version and merges it in **one** operation (`ext/repos`
`mergeFromBase`; REVISION's merge admits what the peer's own act carries). **Before realizing a rule as several
operations on shared state, ask what a concurrent writer does between them; if the answer can undo the rule, do it in
one.** Still a candidate: both bites are one mechanism pair (follow + directory), so whether it generalizes beyond it is
not shown.

**And a third composition, found by the scenario set the same day:** a conflict tiebreak keyed on the version hash (a
value each merge changes) makes two merges of the same contents land on different roots. Two peers converge anyway;
four in a mesh alternate between two roots forever (go `-15-q` G-15q-1, S14). **Ruled as FOLLOWING Am. 11 §22.2: a
merge decides from content, never from a hash a merge minted**; built at go `e48e9113`, K3 0/10 red at every scenario.

## A red many-peer claim is LATE or NEVER: trace one before calling it (2026-12-16, ratified: second bite)

**First bite (12-15 (e)):** a whole-catalog run showed storms in seven scenarios; isolated reruns separated load from
mechanism, and one dumped storm named it. **Second bite, a different shape (12-16):** after Am. 11, S5/5 read K3 red
1/10 unloaded and 3/10 under load, with heads quiet and different. Traced: every peer's last pull was
`converged_identical` to one head, reached seconds *after* the 1.5 s stillness verdict, because go's Am. 10 cover walk
was quadratic in history and held merges for up to 23 s (fixed `7efd7e03`; a CPU profile found it in one run). The
red was a performance defect reading as a convergence defect. **Enforcement:** the harness keeps watching for 30 s
after a red K3 and appends `(late: one head Ns after the verdict)` or `(never: …)` (`oneHeadWithin`,
`ext/revision/follow/scenario_test.go`); the claim stays FAIL either way. The `never` arm is shown under
`mut_versionrank`; the `late` arm has not yet fired on a real run. **A many-peer claim's red rate is a measurement of
the harness's timing as well as the rule: before routing one, read the annotation and profile one run.**

## A row deciding between two orders draws its fixture where they disagree, and is re-drawn when the rule moves (2026-12-16, candidate)

REV-KEEP-BOTH-ORDER-BESIDE's fallback arms asserted the version-hash order, and its fixture was drawn on that order
alone. When Am. 11 moved the fallback to the content order, the row passed whenever the two orders happened to agree
and failed when they did not: gate PASS 8 red at `7efd7e03`, PASS 1 and 6 green, the same commit. A row whose fixture
does not separate the rule from its predecessor cannot tell a kernel that built the change from one that did not. It
is drawn now where the two orders disagree (`keepBothSides`, `cmd/internal/validate/revision_draft2_rule.go`).
**When a rule a row decides changes, grep the validator for the old discriminator** (`hash order` found the second
row, REV-RULE-ORDER-FROM-BASE) **and re-draw every fixture where old and new disagree.** Kin to *"a for-every MUST is
driven at a non-cheapest X"*.

## A rate compared against another rate is measured interleaved, and a variant measured is a variant committed (2026-12-16, candidate)

**Interleave.** On 12-16 (b) §22.4's base read K5 red 2/15 and K3 1/15 at S5/5, against 0/10 the day before. The
window held a background run of go's own and a rust `cargo test --release` (load 25–30 on 32 threads). Run back to back
in six batches on the same seeds, §22.4 read **0/30**, §23.2 **7/30** and the repair **8/30**. **A rate is a
measurement of the window as well as the rule.** Two rates are compared only when they were run interleaved
(prebuilt test binaries, one batch of each in turn), never across windows or across days.

**Commit the variant.** On 12-16 (a) go's G-16a-1 repair was measured from a scratch patch that was not kept, and
arch's next ask was to trace it. Rebuilt as `mut_bindlow`, it showed that §23.2 shares its failure, and the evidence
now stays runnable. **A rule variant measured for a packet is committed as a build-tagged mutation**
(`ext/revision/mutations.go`), including a withdrawn rule (`mut_innerresult`). Nothing measured is thrown away, and
the next ask can be run instead of rebuilt.

**A harness's read-then-write races what it measures.** K5 marked a write superseded from the files read *before* the
put. A merge landing between the read and the write left the entity the put really replaced unmarked, and K5 counted
it lost. K5 now reads what each put or delete replaced from the put's own version (`supersededFromHistory`). A put
whose version is not found is logged, never silently passed. **When a harness judges the peer by state it read
around an operation the peer runs concurrently, read the peer's own record of that operation instead.**

## A write decided from a read is one step with that read, and only a write landed INSIDE the gap tests it (2026-12-16 (c), ratified: second bite)

**First bite (harness, same day):** K5 read the folder before a put and judged the put by that read; a merge landing
in between made K5 count a superseded write as lost. **Second bite, different shape (the implementation):**
`applyVersion` read each path, bound it only if it still held `from`'s value (G-20d-7), then wrote. A put is not in
the head section, so one landed between the read and the write, was overwritten, and its auto-version then found the
tree equal to the merged head and emitted nothing: **a write no version at any peer ever held** (S5/5, 1/10–1/40; the
tell in the harness is *"no version of the put under its head"*). Every in-process row passed, because each landed its
live write **between two paths**, where the read sees it.

**The rule:** a write whose condition was decided from a read commits in the same step as a re-check of that read
(`store.ConditionalWriter`: `SetIfWithContext` / `RemoveIfWithContext`, under `NotifyingLocationIndex.bindMu`), and
a mismatch is the concurrent write, which stands. A wrapper that cannot do it refuses (`ErrConditionalUnsupported`);
it never falls back to an unconditional write. **A row for such a condition lands its competing write inside the gap**,
through a seam (`applyGapHook`), or it proves nothing. **To find one in a many-peer run:** the per-peer sync-hook trace
(`treeTrace`, printed by K5) names the operation that took a value off its path, with the value it replaced.
Enforcement: `TestRevApplyBindingIsConditionalInTheGap`, `TestNotifyingSetIfSeesAWriteThatLandedAfterTheRead` (red
with the locked re-read removed). `checkout`'s force-state binds (go `-16-f` §2) were converted at `2f6e9696`
(A-16j-2: `bindIfLiveHolds`, `TestRevCheckoutLeavesALiveWrite`).

## A strategy that keeps every side cannot show a write lost: run a conflict claim where nothing is kept beside (2026-12-16 (d), ratified: second bite)

**First bite (12-16 (b), report §4):** S16 ran every follow under `keep-both`, so a delete against an edit never stayed
open and §23.3 (an open delete against an edit binds the edit) was never exercised. The scenario was green and could not
discriminate the rule it was written for. **Second bite, a different shape (12-16 (d)):** with S16 moved to `manual`
(FOLLOWING Am. 13 §24.5) and K5 counting only the path and the peer's own open conflict record, S16 read K5 red 12/20
and a new S14/manual (no deletes) 10/10, under Am. 13 and under the rule before it alike. The newest save of a writer
was shown nowhere at that writer: an older save of its own was at the path, and its conflict record named two older
saves. Under `keep-both` K5 had counted the copy beside the path, so the same loss read green for days.

**The rule:** a claim about what a peer keeps (K5, a lost write) is measured under a strategy that keeps nothing beside
the path (`manual`), and counts only what that peer can show its user: the binding at the path and its own open
conflict record. A strategy that keeps every side is a second scenario, never the only one. **Enforcement:** S16 runs
`manual` and S14/manual is in the catalog (`ext/revision/follow/scenario_catalog_test.go`); K5's `namedInOwnConflict`
reads only the peer's own record (`scenario_test.go`).

## A mutation reproduces the code it replaces, read at its commit — never a ruling's paraphrase of it (candidate, 2026-12-16)

- **A row's mutation tag that encodes how a ruling DESCRIBES a withdrawn build can be green exactly where the build and
  the rule differ, so the row "passes its mutation" while testing a reading nobody built.** Per-file DRAFT 4 §11.5 ruled
  against go's G-16i-2 as *"the marker bound only where a cover member binds it"*, and drew its row's mutation that way.
  Go's code at `03fdf336` bound the marker where a writing cover member binds the path *at all*. The first
  `mut_pfcover` followed the ruling's words; rewritten to the code, it is GREEN at the ruling's own example (`Y` binds
  `e₃`, so the old build bound the marker too) and RED only at an ended display a commit elsewhere carries
  (`TestPerFile_RevDisplayEndedUnbound`). **Enforcement: write the mutation from `git show <commit>:<file>` of the
  build being replaced, and run the row's example under it before reporting the example discriminates. If it does not,
  say so to the seat that drew it.** Tags: `mut_pfabsence`, `mut_pfcover`, `mut_pfrecordwrite`, `mut_pfdisplaykept`
  (`ext/revision/mutations.go`).
- **A run under `systemd-run --scope -p MemoryMax=…` that the shell reports as `Terminated` (exit 143) was killed by
  its memory cap.** The kernel's memcg OOM kill reads like a timeout. `journalctl --since -15min | grep oom-kill` says
  which. Run each shape of a cost measurement in its own capped process: shapes in one process sum their heaps.

## A many-peer run says what it built — and the stamp is how you find out it ran somewhere else (2026-12-17)

**What happened.** A red run (four K5, one K4) could not be attributed, because nothing recorded which code it
compiled; arch had to reconstruct from a reflog that an older `perfile.go` might have been on disk (lead 1: not
reproduced, 0/30 with that exact combination, and the swap was 1.5 s long, 32 s after a warm-cache launch). The
harness now logs, at start and end, the commit, a digest of `git diff HEAD`, the `ext/revision` sources on disk, and
the sources **as compiled** (embedded under `spike_perfile`, `fetchcount` or `srcdigest`; a build that does not embed
says *not recorded*, never *matches*). Compiled ≠ disk, or a tree that changed during the run, fails it.

**It caught its own operator the same day.** Two hunts launched as `cd $wt && ( load loop ) & go test …` ran in the
*main* tree: `&` backgrounds the whole `cd && (…)` list, so only the loop changed directory. The stamp named the main
tree's commit and diff, and its end check failed when the main tree moved. The first reading blamed the build cache
(commit `e94d6771`'s message says so, and is wrong); the stamp was right. **Launch a long run as
`(cd "$wt" && …)` in one subshell, and read the stamp's first line before reading any result.**

**And judge supersession by the design's rule, not by what was shown.** K5 read what a later put replaced from its
parent's *binding*, which is the shown entity; under `manual`, a write made while a record is open resolves every
write it names. `resolvedBy`: a recorded put or delete at the path whose writing version descends from the write's —
never an auto-version of what a merge left, so a transcription that drops a write is still a K5.


## A test that carries a row's name is that row only once the row's own mutation turns it red (2026-12-17 (d); ratified 2026-12-20: second bite)

**What happened.** FOLLOWING §28.4 named `REV-CHECKOUT-LEAVES-A-LIVE-WRITE` with the mutation *"the unconditional
bind"*. go already had `TestRevCheckoutLeavesALiveWrite`, so the row looked covered. Built under `mut_checkoutbind` it
**stayed green**: it lands its put inside checkout's own read and bind (§25.5, the gap above), and the mutation only
changes what checkout reads *before* that. §28.4's shape, a put made before the checkout starts, had no test at all.
The name matched; the seam did not.

**The rule:** before claiming an existing test is a named row, build the row's named mutation and run the test under
it. Green means it is a different row, however it is named. Write the row's own test, and say in both docstrings
which seam each one drives. Enforcement: `TestFollowingAm16_RevCheckoutLeavesALiveWrite` (red under
`mut_checkoutbind`; the gap test is not).

**The second bite (2026-12-20, PROCESS §23.4), in another shape: the same row on another surface.** §23.4 names
`PROC-31`'s mutations: private sequences, an erase with the whole pen, a dropped pending wrap. Each was red in the
emulator's own rows (`ext/hostprocess/internal/vt`), and those rows carry `PROC-31`'s id. **On the wire,
`mut_wholepenerase` and `mut_droppendingwrap` were both green.** The wire fixture never erased under a pen, and a wire
client cannot put the ① screen on a waiting cursor. Red in process said nothing about the wire row. **The rule, as
ratified:** a row is the row its mutation reddens **on the surface the row runs on**. Build every named mutation, run
the wire row under each, and draw the fixture so the state survives to the screen. `-31` keeps an erased row with a
region that the lines scroll beneath. Where the wire cannot reach a mutation, a sibling row that can carries it, and
both rows say so: `-32` carries the pending wrap. Enforcement: `scripts/host-process-mutations.sh`, a table of tag →
the rows it reddens, exit 1 on any difference, run before sending any `host_process` score.

## A reader compares what is seen, never its own capture text (2026-12-20, candidate)

**What happened.** go's `PROC-31` rebuilt in tmux and compared `capture-pane -e` text. That text repeats how the bytes
were written. A blank written as a space and a blank never written capture differently, and so do a colour reset and
a colour left implied. Against go's own screen it agreed, by chance: go's emulator writes the way tmux captures.
Against rust's screen it failed on every row, for cells that look identical. **The rule:** a rebuild row parses its
reader's output into what is seen (`tmuxread.asSeenLines`: a glyph with its rendition; a blank by its background and
what draws across it; trailing blanks that show nothing dropped), and is shown green against **another kernel's**
writer before it is trusted. Green against your own writer proves only that the two share habits. Enforcement:
`asSeenLines` in both `tmuxread` copies; the score at rust `7838e723`, 31/0/0 (`-20-e`). Candidate: one bite.

## A row about what a caller cannot do presents a capability holding only that row's entries (2026-12-18 (j), candidate)

**First bite, at go's harness, on rust's host/workload.** WL-7 configured a blind principal with only a host/workload
entry, and rust admitted its apply of an input it could not read. Rust was right: a connection grant is the floor
joined with the policy entry (core §4.4; rust `assemble_inbound_grants`), and under `--debug-grants` the floor reads
everything. A configured principal is not a narrow principal. **Every principal in such a row presents a child
capability holding exactly its entries** (`host_workload.go`'s `as`; `host_process.go`'s `child` does the same).
`--admin-identity` is no way out at rust: a seed entry is written only where none is bound, so the bridge's entry never
reaches an identity the file seeded. Two corollaries met on the same row set:

- **S-15 bounds `configure` by what the configurer presents, and an allowance attenuates only by being dropped.** A
  row can hand a principal only the allowance values its own connection grant holds verbatim. An arm that needs another
  value is NOT REACHED, and the row's text says so. Never pass it silently.
- **The mutation plants the bug the row names** (a re-application of the cheap-only rule above). `any(|_k| true)` in
  `admits_kind` still refuses an entry with no `payload_kinds`, so WL-1 stayed green under it. `is_empty() || …` is
  the bug WL-1 is about.

Enforcement: the teeth run, `scripts/rust-workload-mutations.sh`. A row is rowed only with a patch that turns it red.
