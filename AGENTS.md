# entity-core-go

Read **AGENTS-STANDARD.md** first (ecosystem conventions). This file adds entity-core-go specifics.

## Overview

Go implementation of the Entity Core Protocol v7 — the third ground-up reference implementation (after Python and Rust), and the SDK prototype: **Go leads on new features**, cross-impl convergence is downstream feedback, not a gate.

**Our addressable name is `entity-core-go`** — what a packet's `To:`/`cc:`/`From:` names us as.
**Every session, first and last: `../meta-tools/inbox`** — packets to us that no
`docs/status/TRACKER-<sender>.md` names yet; record each with `inbox ack <packet> <state>`. Packets we
send: `docs/outbox/` (`../meta-tools/outbox new`); dated memory `docs/status/`; durable memory
`docs/agents/memory/` (via its `INDEX.md`).

## How we work here — tier **CORE**

This repo runs the entity-OS methodology at the **Core** tier — the framework is
`METHODOLOGY.md` (injected, identical everywhere; read it once). Conformance gates the wire
here. It does **not** catch process drift, stale build-state claims, unaccounted accumulation,
or a discipline quietly eaten by a competing legitimate pressure. Those need the ratchet.

**This repo diagnosed the reason the tier exists** (`docs/reviews/2026-08-12-discipline-audit-are-we-still-following-our-own-rules.md`): the rules were scattered across three repos, and a legitimate pressure ate a discipline with nothing in the process noticing.

What binds today:

- **Universal disciplines D1–D12** (`METHODOLOGY.md` §4) — apply as written; nothing to re-derive.
- **The review questions** (§6) — run on every diff.
- **The Audit Doctrine A0–A12** (§7.2) — open it for *"Y is broken"* or *"something feels
  wrong,"* including when the thing that feels wrong is our own process. **A1 is the prime:
  trace a value before you theorize.**
- **The ratchet** — every audit ends by syncing what it taught into this file, same session.
  **If it didn't land here, it didn't land.**
- **A surface that keeps breaking is a design question** (candidate): `THE-RATCHET-AND-DIVERGENCE-RULE.md`.
- **The promotion ladder** (§3) — bit us once → an anti-pattern entry; a second time in a
  different shape → a ratified discipline. Candidates are applied, not yet claimed to generalize.
- **The divergence rule, as a standing discipline.** When a cross-impl divergence is measured,
  the response is chosen from `GUIDE-CONFORMANCE` §4's table **before** a fix is written, and
  the row is named in the commit. **A fix whose justification includes a count of
  implementations is the smell.** All-three-differ = spec ambiguity, tighten the spec; two-and-two
  = spec arbitrates, do not vote.

**Owed** (from the 2026-08-12 audit, promoted here so it stops being invisible): a standing
`DISCIPLINE-*` doc assembling this repo's own rules with an anti-pattern catalog; G-7, the
re-verification of the 20 build-state assertions in `cmd/peer-manager` flag help pinned to 18
stale sibling commits; and the five domains its §5 named as unaudited (§2.4a negative halves ·
§5.2/§5.2a label correctness · the ~25 dated ROUTING/HANDOFF docs for the same stale-claim
defect class applied to prose · whether the volume of cross-repo routing is itself a process
defect).

## Setup / environment

- **Go**, `go.work` multi-module workspace — three modules, all under `go.entitychurch.org/entity-core-go/`: **`core`** (protocol library), **`ext`** (system extensions), **`cmd`** (CLIs / validation / interop). Import paths always carry the module prefix, e.g. `go.entitychurch.org/entity-core-go/core/hash`.
- **External deps:** **`core/go.mod` is the source of truth — read it, not this file** (three of `core`'s six direct deps are mislabelled `// indirect` there). Dep gate: stable + predictable + 30+ days old, and prefer the library that drops in **without an adapter** — a "small adapter layer" is a sign of shape mismatch. When a handoff already names a lean pick that clears the bar, take it; don't re-litigate an obvious call.
- **Spec is upstream, and the V8 split moved it — there are now TWO spec repos, both siblings:**
  - **`../entity-core-protocol/specs/`** — the core protocol floor: `ENTITY-CORE-PROTOCOL.md`, `ENTITY-CBOR-ENCODING.md`, `ENTITY-NATIVE-TYPE-SYSTEM.md`. No `EXTENSION-*` lives here.
  - **`../entity-system-architecture/`** — everything else: `specs/extensions/EXTENSION-*.md` (all 25, incl. `EXTENSION-CONTINUATION.md`, `EXTENSION-NETWORK.md`), plus **`docs/proposals/PROPOSAL-*.md`** (where handed proposals actually land), `docs/status/` (arch handoffs, `WORKSTREAMS.md`), `docs/research/`.

  **`entity-core-architecture` is the pre-split repo — STALE. Do not read specs or proposals from it, and grep the tree for it in any non-comment path** (a dead path silently `Skipf`s a spec-derivation guard — it never fires). If a handed doc seems missing, check `../entity-system-architecture/docs/proposals/` before concluding it is absent. The two incidents behind this: `docs/agents/memory/SPEC-READING-AND-CROSS-IMPL-ROUTING.md`.
- Other impls: `../entity-core-py/`, `../entity-core-rust/` (note: **`entity-core-rust`, never `entity-core-rs`**). All siblings sit beside this repo in the same parent dir — read from disk, don't interrogate.

## Build & test

```bash
go test ./core/... ./ext/... ./cmd/... && go test -count=1 ./cmd/internal/hygiene/  # full suite; hygiene uncached (its source reads are not cache keys)
go vet  ./core/... ./ext/... ./cmd/...         # vet all packages
go test -race ./core/... ./ext/... ./cmd/...   # race detector
go test -run TestName ./core/ecf/...           # single / targeted (stdlib testing, table-driven, no assertion lib)
go build ./core/... ./ext/... ./cmd/...         # verify compilation (bare ./... fails under go.work)
```

**Peers & validation — use the purpose-built tooling, the documented way.** No `go install`, no custom env, no one-off compiles, no backgrounding `entity-peer` with `&`, no building to `/tmp`. If a peer seems stale, stop and restart it — `peer-manager` rebuilds fresh on start.

**Cap every scratch run:** `systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 timeout 600 go test …`. A probe passing chunk size 0 reached 87.7 GB in 56 s and took the box down (2026-11-25); `timeout` alone does not stop that.

> **You own your peer lifecycle.** Every peer you start goes through `peer-manager` (which tracks it), and you end a session by tearing your own down: `go run ./cmd/peer-manager stop --all`. Your session owns its peers with no setup (`CLAUDE_CODE_SESSION_ID`). `peer-manager prune` **lists** unregistered peers; it ends none. Why: `CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md`. **You never run `kill`/`pkill`.** A stray peer from another session is a port collision: route around it on free ports (`POLL_PORT=<free> PI_PORT=<free>`; `validate-complete.sh` pre-flights both). **When the operator must stop a process, hand over the exact command (operator, 2026-11-25):** `kill <pid>` per process, the PID found yourself (`ss -ltnp`), and what it is. Never a port list for him to resolve. The gate's collision abort prints exactly that.

```bash
go run ./cmd/peer-manager start --name p1 --type go|python|rust --debug   # ALWAYS --debug
go run ./cmd/peer-manager list | stop --all                              # (Go = host build; Rust/Python via podman)
go run ./cmd/validate-peer -addr host:port [-identity NAME] [-category NAME] [-failures-only] [-exclude c1,c2] [-json] [-verbose]
go run ./cmd/validate-peer -peers h1:p,h2:p -identity NAME                # multi-peer convergence
go run ./cmd/validate-peer -list-categories                              # live ~60-category set (from validate.AllCategories())
./scripts/validate-peers.sh [python]                                     # scripted (SAVE=1 to save JSON)
TYPES=go,rust,python ./scripts/test-cross-peer.sh                        # convergence test
```

- **Every connection is a session over a named binding** (channel DRAFT 3): `ecs`, `tls13` served by default, **`plain`** only under `--accept-plain`; a dial uses what its address names (`tls13://`, `plain://`, `validate-peer -channel`), never a fallback. `TARGET_CHANNEL=ecs|tls13|plain`. Gate PASS 6/8 = the suite over `plain`/`tls13`; **PASS 7 = multi-peer; 7b = its role rows, `--admin-identity`**.
- `--profile core` scores the **17** core-profile categories (V7 §9.0); `--profile full` (default) runs all. Don't hand-count it: `coreProfileCategories` (`cmd/internal/validate/profile.go`) is the set, and `TestCoreProfileCategoriesMatchSpec` re-derives it from the spec text.
- **A bare `validate-peer` run is NOT the release gate — surface-gated categories FAIL as peer-POSTURE artifacts, not defects.** `registry_issuer` returns `501 unsupported_operation` and `serving_mode` returns `404` against a peer started with a plain `peer-manager start`, because those categories require the peer to be started IN a posture (an armed issuer policy; a converged closure/namespace serving root). The release gate is `scripts/validate-complete.sh`, which starts the peer with every surface armed and scores each posture-gated category in its OWN pass. **Before routing a raw-run FAIL as a sibling's — or our own — conformance defect, classify it against peer posture: a category that needs a startup flag the bare run didn't pass is an unwired surface, and its FAIL/501/404 is the artifact of that, provable by re-running under `validate-complete.sh` (or a targeted repro with a settle).**
- **Diagnostics first** (`docs/architecture/guides/USING-DIAGNOSTICS.md`): when something fails, reach for `validate-peer -category $CAT -verbose 2>trace.log` + the peers' `~/.entity/logs/{name}.log` **before** reading code or writing analysis. Wire evidence is upstream of theory. Never `-verbose` the full suite to a TTY (~130 MB) — always narrow with `-category` first. For in-process Go work, use `peer.WithDispatchHook` / `WithWireHook` / `WithBindingHook` for tap observability without rebuild churn. (Negative-path tests like `security`/`multisig.escalation_*` legitimately emit 403s in the responder log — map `request_id` → test name.)
- **Never ad-hoc-filter validate-peer output.** Use `-failures-only`, `-exclude`, `-category`, `-json` — never a throwaway `python3 -c` / shell script to tally or "confirm" the tool's own output. The summary table already gives per-category P/W/F counts; to compare peers, run it N times and read the tables.

> **Before writing a validator row, open `docs/agents/memory/CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md`;**
> **after any `r.Declare` edit run `go run ./cmd/conformance-register -check`** (literal declarations,
> a `§` on a normative doc first). It also holds the gate's real exit, `POLL_PORT`/`PI_PORT`
> collisions, `make test-starved` and carry-the-teeth.

## Code style & conventions

- Idiomatic Go: `sync.RWMutex` + goroutines; sentinel errors + `errors.Is/As`; functional options (`PeerOption`) for builders; `context.Context` on every I/O op; small provider-defined interfaces (`ContentStore`, `LocationIndex`, `Handler`).
- **No backward-compat shims.** Pre-1.0 takes clean breaks: remove conventions not in the current spec; convert removed-convention asserts into negative/invariant tests rather than leaving them green.

## Project structure

- **`core/`** — protocol library; **13 packages in a strict DAG** (no import cycles): `errors → ecf → hash → entity, crypto, store, types, wire → capability → handler → protocol, tree → peer`. **A package may only import packages to its left.** Outside the chain: `session` (S-1 crypto, imports no core package) and `internal/testutil` (a test helper) — `ls core/` shows 15 dirs.
- **`ext/`** — system extensions, each depending only on `core`. **`ls ext/` is the only source of truth for what is there.** Answer "is there an `ext/X`?" by looking, never from memory.
- **`cmd/`** — CLIs / validation / interop (inventory: `cmd/README.md`), plus `cmd/internal/` (`validate`, `interop`, `config`, `hygiene` — not importable outside `cmd`).
- **`docs/`** — `architecture/` (specs, guides), `agents/memory/` (durable engineering memory), `validation/` (conformance reports, spec-issues), `reviews/`, `status/` (dated snapshots + trackers), `outbox/` (routing packets we have sent).
- **Module direction: `core ← ext ← cmd`.** Core never imports ext or cmd.

## Versioning — our number is ours ([ADR-0002])

**Canonical statement + the reasoning: `CHANGELOG.md` §Versioning.** Enforced by
`cmd/internal/hygiene/version_test.go`. The short form:

- **`0.y.z` is this repo's own 3-field SemVer**, forward-only from the published
  `v0.8.0`. **`v7.NN` is the protocol revision we implement** and rides out-of-band.
  **`N · 0F · 0S · 0W @ <commit>`** is what we measured. Three numbers, three jobs —
  ADR-0002 separated them on purpose, and conflating them is the failure it names.
- **Never adopt a sibling's release number.** `entity-core-protocol`'s `0.8.x` is the
  *spec repo's* version. The fleet shares a cut **date**, not a **number**, and the
  numbers are expected to diverge. This is not theoretical: on 2026-08-23 a
  coordination pass wrote `## [0.8.2]` — the protocol's number — into our CHANGELOG,
  and nothing in the tree contradicted it because nothing in the tree had ever said
  what our number was. **A convention that is not written down gets decided by
  whoever asks last.**
- **A cut is ONE edit across every declaration site** — the CHANGELOG heading,
  `ext/go.mod`, `cmd/go.mod`, README §Module paths. The trap is go-specific and
  silent: a sibling-path `replace` hides a stale `require` from *us* and from nobody
  else, because a consumer resolving `.../cmd@vX` gets the requires **without** the
  replaces. A `cmd` cut that still requires the previous `core` publishes a build
  reproducible only inside this workspace. `TestModuleRequiresMatchTheLatestRelease`
  is the gate; it goes RED the moment a release heading lands unaccompanied.
- **Public surface — what "breaking" is measured against:** the wire (the status
  and code a peer answers, whether a request is admitted, the bytes sent and
  accepted) and the exported Go API of `core` and `ext`. **Out:** `cmd/` (CLIs,
  validator rows and output), every `internal/` package, log prose.
- **This cut is `0.11.0`** (`0.10.0` is published). Derive the breaking verdict
  from `git diff upstream/master dev` and the commits, never from the CHANGELOG's
  own prose, and write it into the release section.

## Citations on the PUBLISHED surface: name the finding, not the hash

Published history is re-authored at the release boundary, so an internal `dev` SHA in a file
that ships resolves to nothing for a public reader; a sibling's SHA is worse. **In anything that
ships, cite the SYMBOL and the finding, not a `dev` commit.** A *receipt* SHA (recording the
state a claim was verified against) is required by ADR-0012 and stays — mark it so the next
sweep does not "fix" it. The pointer-vs-receipt distinction and the worked case:
`docs/agents/memory/PUBLISHED-SURFACE-CITATIONS.md`.

## Boundaries — do NOT modify

- **Cross-repo git:** git in `entity-core-go` is in scope — commit/push freely, no per-commit asking (don't force-push or rewrite published history). **Reading a sibling repo is fine (including `git log`/`git show`); never commit, stage or write in one.** **Branch work goes in a linked worktree under `~/.cache/scratch/`, never here:** workbench builds against this tree.
- **Spec is the upstream source of truth.** Don't edit `../entity-core-protocol/...` or `../entity-system-architecture/...` from here, and don't write implementation reviews/reports there — those go in `entity-core-go/docs/`. A handed `PROPOSAL-*.md` is **already merged** on the arch side: do the Go impl, don't ask whether to also update the spec or whether to proceed. Spec ambiguities and corrections **to** a proposal go in `docs/validation/spec-issues/` here, and get routed.
- **`EXTENSION-DURABILITY`** is **archived by the spec seat ("do not build")** and go no longer implements it; an EXECUTE's `durability_request` is ignored as an unknown member.

## Protocol / interop invariants agents repeatedly get wrong

These broke Python/Rust interop before. Treat them as load-bearing — a regression here is a silent hash mismatch, not a test you'll notice:

- **Hash wire format = a 33-byte CBOR byte string** (`algorithm || digest`), **NOT a CBOR map.** The `Hash` type carries custom CBOR marshal/unmarshal. In-memory it's `Algorithm byte` + `Digest [64]byte` (comparable → usable as a map key); the algorithm byte stays with the hash everywhere, validated once on receipt.
- **Entity `data` stays `cbor.RawMessage`.** Never decode it into a Go map and re-encode — the roundtrip loses byte fidelity → hash mismatch. Byte fidelity is the whole point.
- **ECF must use `CoreDetEncOptions()`.** Any non-deterministic CBOR output breaks hashes.
- **Hash input is `{type, data}` ONLY** — never URI, never content_hash.
- **All paths are absolute, `/{peer_id}/rest`.** Detection is `HasPrefix("/")` (absolute → pass through), not a heuristic; qualify peer-relative paths via `QualifyPath`, and `CleanPath` after any prefix concatenation. **Build URIs with `entity.PathToURI()`** (strips the leading `/` to avoid triple-slash). Reserved `./` / `../` / bare `*/rest` are rejected; there is no `self` token. Path bugs here are coding-discipline failures, not spec gaps — don't file a spec ambiguity for a self-inflicted one.
- **Invariant-pointer paths use 66-char hex with the format byte included** (`00…` for ECFv1-SHA-256 — lowercase hex, format code included; ENTITY-CORE-PROTOCOL "Hex encoding convention" under the invariant-pointer pattern, **normative for chain-participating capabilities** — a cap that travels in a transported/re-verified authority chain MUST bind its signature at the invariant-pointer path or it's untransportable cross-peer), NOT the 64-char digest-only form — every invariant-pointer path (signature / namespace / descriptor) MUST go through `h.Bytes()`, not `EffectiveDigest()`. Watch the trap: if Go's writer and reader share the same wrong form, Go-on-Go PASSes deceptively — the **cross-impl FAIL is the true signal**, so before routing a path-divergence as a sibling's bug, grep Go's own `Bytes()`/`EffectiveDigest()` uses for internal consistency.
- **A "for every X" MUST is driven at a non-cheapest X, or it is not driven.** The only revocation row revoked a root, so a root-only `is_revoked` hid a no-op `revoke` of every delegated token at all three seats (S-7). `docs/agents/memory/CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md`.
- **Wire framing follows the connection's ACTIVE format, never the home** (§4.5a 1, 1b; first frame and authenticate at the floor). Only home ≠ active sees it: PASS 9, `C1=1`. `PROTOCOL-WIRE-INVARIANTS.md`.
- **A multi-binding write is judged after its last binding, all of it, until two passes agree** (ratified 2026-11-05): an accepted statement can move what another reads. Defer to `MutationContext.Scope`; test both orders. Gate: `TestMergeOrder_*`.
- **Every §6.3 phase runs on every road §6 names** (sync, invoked, local create/supersede/revoke; ratified 2026-11-09, third bite). Gates: `TestArrivalCapEffects_*`, `TestCapLifetime_ALocalCreateRunsTheCapEffects`. `PROTOCOL-WIRE-INVARIANTS.md`.
- **A check gated on a successful decode refuses when the decode fails** — never `if Decode() == nil { check }` with no else; ask `crypto.DecodesAsPeerID` and refuse on false. go's hello answered 200 to undecodable peer_ids until 2026-10-06 (`PROTOCOL-WIRE-INVARIANTS.md`; gates: `TestNoPeerIDCheckRunsOnlyWhenDecodeSucceeds`, `…CallerCapability…`). Same for a granter that does not resolve: refuse, never frame it at the local peer — after R-1 that fails open (gate: `TestNoGranterFrameFallsBackToLocal`).
- **Live is not valid; a link counts only from a counted parent; hooks take the caller's `ctx`.** Liveness never verifies a statement's signature. Gate: `TestNoLivenessFilterCountsAnUnverifiedStatement`. `CAPABILITY-AUTHORIZATION.md`.
- **A whole-chain test runs in its §5.5 pass, never in the per-link loop** (ratified 2026-12-08, third bite: G4, G11, -K K2): structural (type, M3, `NEVER_MATCH`), then format, then root trust, then per link. Gates: `TestVerifyChain_*_K2`. `CAPABILITY-AUTHORIZATION.md`.
- **One grant, one link** (ratified 2026-11-09): a clock-stamped mint is unique per millisecond only. A cap that would reproduce one another link holds takes a later `created_at`; both cascades read the granted-cap index, never the slots. Gate: `TestGrantedCaps_*`. `CAPABILITY-AUTHORIZATION.md`.
- **R-1's request overlay reads as bound.** A handler deciding what to PERSIST asks `store.DurableIndex`/`DurableContent`, never `hctx.LocationIndex`/`Store` (the overlay). `PROTOCOL-WIRE-INVARIANTS.md`.
- **No default self-grant (rev 14).** A handler's own grant is its sub-dispatch authority, its outbound E1 gate, AND its serve bound absent `max_scope`; declare each, never `/*/*` as authority. A nil serve bound means "no ceiling": an empty one must never be nil. `CAPABILITY-AUTHORIZATION.md`.
- **§4.4 `default_connection_grants` are load-bearing.** When a handler is advertised in the default grants and the spec says peers "depend on" it, the disposition is **implement the handler** — never drop the advertised grant. Spec is contract, not aspiration.
- **An entity resolved from a wire-supplied `included` map BY HASH for an authority decision MUST have its map key bound to its recomputed content hash at the trust boundary** — self-consistency (`Validate`) is NOT that binding, and skipping it is a capability/identity FORGERY. Bind at the boundary (`entity.VerifyIncludedKeyBinding`: each entry self-consistent AND `key == ContentHash`), not per-call-site. The attack, the sites, and the teeth: `docs/agents/memory/CAPABILITY-AUTHORIZATION.md`.
- **A signature is judged by §3.5's read recipe, not where it sits:** `target`, `signer` = its key's identity hash, strict verify on `key_type`, `algorithm` ignored (`capability.IsSignatureBy`). Every reader verifies; nothing carried is stored (`KeepCarriedSignature`). `PROTOCOL-WIRE-INVARIANTS.md`.
- **A handler never re-judges a grant (core §5.2).** It applies the first authorizing entry; any further decision from the caller's grants goes through `check_permission`/`check_grant_covers`/`check_path_permission`, never a field match. A rule refusing what the core admits is a core amendment, not an extension's: go built one twice (withdrawn 12-13); gate `TestNoHandlerReJudgesAGrant`. "granter = X" still reads the ROOT (`VerifyChain`, PD-2). `CAPABILITY-AUTHORIZATION.md`.

> **The lessons behind these invariants** — the DR-3 raw-message blindness, the byte-identity
> decisions, the `included`-map key-binding forgery, the shared-matcher and sentinel traps, and
> the `compute/error` two-form rule — live in `docs/agents/memory/`
> (`PROTOCOL-WIRE-INVARIANTS.md`, `CAPABILITY-AUTHORIZATION.md`, `COMPUTE-ERROR-SEMANTICS.md`).

### Posture on protocol work (Go leads)

- **A PROPOSAL is the floor for implementation; a FOLD is not — and "implement against the landed spec, wait for the fold" is a leak, not the method.** We implement from a landed proposal or a draft and do **not** wait for arch to fold it into the core spec. Implementing is *how* a proposal gets validated: the wire feedback lets arch fold **once**, not merge→amend→re-merge. The bar is: (1) there is a proposal/draft behind the change — do not invent semantics from nothing; (2) the reading has **low degrees of freedom** and the impl cohort basically agrees. Clear the bar → implement now, hand arch the **result**, do not ask a question. **"Confirm go's reading" is not an ask:** state, gate, relay it; cc arch. A **genuine** ambiguity — the analysis is open, the cohort splits, a value judgment is in play — is the exception you route (`docs/validation/spec-issues/`), while still implementing the unambiguous rest.
- **A round has a scope; a finding outside it is filed, not absorbed (operator ruling, 2026-11-04).** Keep finding holes; route each to its own round (core, or a dedicated extension round), never into the list the current fold waits on. The companion grew from ~25 items to 60 over 16 drafts because every pre-existing IDENTITY/QUORUM hole joined it. Fix in-round only a defect in an item the round already carries.
- **Work is ordered by priority, never by the tag (operator, 11-25 to 12-16).** The release closes where the work stands when the operator calls. **Aim at the right design; never ask "fold X or hold".** Order: core folds and core peers current, then file sync. **Releases go forward from `dev`: "ship X now" never means a backport.** **A ruled fix is done, never put to the operator as a timing question**, nor relayed as "hold until the operator rules". The operator's question is only whether something is a real functional problem.
- **Two modes, never mixed (operator, 2026-11-12).** *Implementing* a design: get it right, per the bullet above. *Reviewing* whether a design is right: attack it — what is each mechanism for, could less do it, what does it break — and a green build or a cohort that agrees is **zero** evidence. A build report never says a design holds. The floor defines what a peer must do; it need not make every corner case cheap. Before building any rule: for every write it causes, which token authorizes it? "None" → route it first. Gate (mints only): `TestEveryMintSiteNamesItsAuthority`; other durable writes are unchecked. `CAPABILITY-AUTHORIZATION.md`.
- **Defer the GATE, never the IMPLEMENTATION.** The wire-conformance-check-deferral discipline (a check must not ride an unruled / cross-impl-divergent discriminator) is about not shipping a *conformance gate* that encodes a contested reading — it is **not** license to withhold the *behavior*. Build the behavior from the proposal now; hold only the specific gate whose PASS/FAIL turns on a genuinely open semantic, and while it is held, cite the **proposal** (not a not-yet-folded or colliding §number) at the impl site.
- **Don't defer on "implementation-defined" or "Rust/Python don't have it yet."** We are the impl team — implementation-defined means *we* define it; multi-Go-peer validation is real validation; cross-impl is downstream feedback.
- **Don't gate a merged spec on "hot path / blast radius."** The hot path is the system. Make the change additive (opt-in, nil-default) so there's no blast radius to agonize over, then implement it. Reserve questions for genuine value judgments; for a real **spec ambiguity**, write it up under `docs/validation/spec-issues/` and keep implementing the unambiguous parts.
- **On a fresh probe that FAILs one cohort sibling on a wire-shape detail:** check whether adjacent categories already tolerate that shape (reuse their extractor, e.g. `extractStatusAndCode`) before calling it a peer bug — a too-strict probe FAILs a tolerated divergence. Flag the divergence in writing; don't gate the cycle on it. (This is *not* "permissive forever," and never relabel a real FAIL "pre-existing" without bisecting.)

## Verify build state before you assert it — READ THE LIVE WORKTREE

Any claim about what another repo *has built* — a flag it honors, a surface it lacks, a seam that
is unbuilt — is a **build-state claim**, and it decays the moment that repo commits. Before making
one:

- **Open the tree.** `git status` + HEAD + **read the actual source**. A report, a handoff, or
  `git log` alone is not sufficient; run `git log --since` on every sibling the claim touches.
- **Cite `(repo, commit, date)` at the point of the claim**, not in a preamble.
- **Never carry a dated measurement across a commit change.** If the target moved, re-measure or
  re-pin — a number is only true of the commit it was taken at (ADR-0012).
- **A peer's correction outranks our inference, immediately.** They can read their own tree.

**The shape, so it is recognizable:** a stale build-state claim is always *plausible* — it was
true when written and reads fine forever after. Review does not catch it; only opening the tree
does.

The accumulated instances of this class — build-state staleness, the sibling-negative miss,
"filed not yours", the contradiction and over-broad-spec-text rules, the routing-and-census
discipline — are in `docs/agents/memory/SPEC-READING-AND-CROSS-IMPL-ROUTING.md`.

## Cross-impl validation deliverable

When validating Python/Rust against a spec change, the deliverable is a **written per-peer report under `docs/validation/reports/`** (dated filename, matching prior reports: headline pass/partial/blocked, category table, each gap with spec requirement + probed request shape + peer response + why it matters + suggested fix/test, repro steps) — not chat output that evaporates. Run the validator, report what you observed, and stop: don't dig through the sibling's git history or internals to root-cause — that's a separate job.

## Memory — what this repo has learned, by topic

The hard-won lessons that used to live in this file — every "earned/ratified/candidate" narrative
behind the terse rules above — now live under **`docs/agents/memory/`, entered through its
`INDEX.md`**. They are durable and published; findable **by symptom**. Load one by trigger, never
all at once:

- **`CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md`** — running `validate-complete.sh` to a true exit 0; writing wire/oracle checks that discriminate.
- **`PROTOCOL-WIRE-INVARIANTS.md`** — receive-boundary / hash / ECF / dispatch traps that fail silently.
- **`CAPABILITY-AUTHORIZATION.md`** — grants, matchers, exclude semantics, presented authority (PD-2).
- **`COMPUTE-ERROR-SEMANTICS.md`** — the `compute/error` two-form rule.
- **`SPEC-READING-AND-CROSS-IMPL-ROUTING.md`** — build-state claims, sibling claims, routing, census.
- **`PUBLISHED-SURFACE-CITATIONS.md`** — pointer-vs-receipt citation on files that ship.
- **`THE-RATCHET-AND-DIVERGENCE-RULE.md`** — worked examples of the methodology in this repo.

**When a session ends holding something durable, put it in the right home** (`AGENTS-STANDARD.md`
§Documentation): *how do I work here today?* → this file, kept small; *what would I otherwise
rediscover the hard way?* → `docs/agents/memory/`; *where are we this week?* → `docs/status/`. And
**an entry that could become a test, a lint rule or a gate SHOULD become one** — then it leaves
memory.
