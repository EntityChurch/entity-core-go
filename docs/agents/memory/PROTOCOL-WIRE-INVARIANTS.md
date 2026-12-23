# Protocol Wire Invariants

Wire-format and dispatch invariants whose violation is a silent hash mismatch or a blind gate, not a failing test. Read before touching the receive boundary, ECF, paths, or the dispatch context.

_Moved verbatim from `AGENTS.md` during the 2026-09 memory split; content unchanged. Find an entry by its symptom._

---

## Raw-message preservation blinds gates to a non-canonical construct inside the data (DR-3), and any byte-identity decision

  > **The SAME raw-message preservation that protects byte fidelity BLINDS every downstream gate to a non-canonical construct INSIDE the data — a receive-boundary canonicality rule (no CBOR tags, §6.3) must be a SEPARATE explicit walk over the data bytes, because hash validation and the typed decode both structurally cannot see it (candidate, first bite 2026-09-16 — the DR-3 gap; rust AND py each found it in their own trees and flagged go).** 0.8.2.26 DR-3 withdrew §4.11's framing-arm ban on `non_canonical_ecf` and PARTITIONED the input: a tagged-but-decodable frame moves to `ENTITY-CBOR-ENCODING` §6.3 (older than the fold, never implemented on any go boundary). go's relay scored the whole `.26` fold *"nothing in either of your trees moves"* — true for eight deltas, FALSE for DR-3, and false in the direction a delta-counting reader cannot see (§0's *"no delta adds an obligation to a conformant peer"* is true and does not reach a rule the withdrawal handed the input to). **DRIVEN, not reasoned (both siblings marked go `[code read, NOT a drive]`; the drive is the signal):** an EXECUTE whose entity `data` carried a CBOR tag was ADMITTED 200, identical to its untagged twin — a peer rust and py refuse, served. Why every gate was blind: the receive decoder runs default `DecOptions` (tags allowed), `Entity.Data` is `cbor.RawMessage` (captured raw), so a tag in a data field is never parsed by the entity decode AND a tagged entity self-verifies (the sender hashed the same tagged bytes) — hash validation cannot see a construct it hashed over. go's only strict-ECF validator (`cmd/.../strict.go`, `TagsForbidden`) had NO caller on the protocol boundary — the third *"validator with no consumer"* in this class (rust ratified it), the sibling of *"a Skip-on-missing-file guard is only a guard if its path is live."* **Three enforcement points. (1)** a ruling that WITHDRAWS a prohibition is not a no-op — grep the spec for the rule the withdrawn input is handed to (`ENTITY-CBOR-ENCODING §6.3`) and ask *do I implement THAT*, not *does this delta oblige me*; a relay's per-delta *"does your tree move?"* **"no"** on a withdrawn-prohibition row is exactly where the real work hides, and relaying arch's scoring faithfully does not make the "no" true of your tree. **(2)** a receive-boundary canonicality rule binds at the ONE boundary primitive every transport shares (`Envelope.ValidateAll` — TCP `validateRecv`, http-connection, httplive, `wire.ReadEnvelope`, the `protocol` dispatch pre-validator all pass through it), as an explicit walk (`ecf.ForbidTags`, any-depth major-6 reject) — NOT in the typed decode (blind to a raw-message field) and NOT as an uncalled `cmd/` validator. **(3)** a NEW receive-boundary refusal that rejects a WHOLE-decoded frame MUST keep the connection (§4.9(c): the stream is synchronized on the next boundary, so serve() CONTINUES on the coded 400, matching the pre-admission undecodable arm, the dialer reader, and rust/py) — a close cascades on a shared multiplexed connection, and **a green go-on-go unit suite cannot see it; the release gate is what surfaces it.** The cascade here was concrete and instructive: the CAP-6a ingest check mints an out-of-range temporal field, which go's ECF encoder serialises as a **bignum tag 2**, so DR-3's boundary check now refuses it as `non_canonical_ecf` (both refusals fail-closed — the CAP-6a security property holds either way), and the pre-fix close destroyed the shared connection → **961** later checks cascaded to FAIL, invisible to `go test` (68 pkgs green) and caught only by `validate-complete.sh`. Wide reading (§6.3 any depth, incl. tag 55799 — item A/SA-PY-66 answered by drive: go is wide, matching rust/py, so row (5a)'s narrow *"data-field position"* describes no impl). Teeth: `core/ecf.TestForbidTags`, `core/peer.TestDR3_TagInDataFieldRefused` (wire, incl. 55799), `core/peer.TestDR3_TagRefusalKeepsConnection` (§4.9(c)), all mutation-verified both directions. Owed onward: routed to arch (fold row (5a) to §6.3-wide; the whole-decoded hash/key-binding failure's own close-vs-continue question) and cohort (the 3-way tag drive). Same *"cross-impl signal is the true signal"* + *"run the gate to a true exit 0, not go test"* family, on the axis of a withdrawn prohibition + a raw-message-blinded boundary.
  > **RATIFIED 2026-09-16 — a spec sentence that PINS one property (a code) does not license inferring a SECOND property (an ordering, a disposition) from its neighbourhood; when your IMPLEMENTATION's behaviour on an unstated property is DERIVED FROM a code-pin's wording, that derivation is a spec-issue to route, not intent to implement — and the tell is that a code COMMENT reasons its way to the inferred property. Two bites one arc apart, DIFFERENT shapes (ordering vs disposition), neither found by review — promoted (this is arch's `0.8.2.29`-B / `0.8.2.30` pattern, adopted; it bit GO directly both times).** DR-3's "Owed onward … close-vs-continue" question above is now RULED and LANDED as the second bite. **Bite 1 — item B (`0.8.2.29`, arch's round-4 relay §4): CONTINUE.** go's `serve()` had THREE dispositions on a whole-decoded `validateRecv` failure (close on hash/key-binding, continue on tag) — the close was inferred from N4's CODE pin (`hash_mismatch`), which pinned no disposition. Every failure at that point is whole-decoded (RecvEnvelope already decoded the frame → stream synchronized on the next boundary), so §4.9(c)/§4.10 make CONTINUE the only disposition conformant on a multiplexed connection; the per-cause split was the smell. Fixed `core/peer/connection.go` (the arm `continue`s unconditionally; the only forced close is a DESYNCHRONIZED stream — truncated/oversize — handled in `classifyRecvError`). Teeth: `TestServe_HashBindingRefusalEmitsCodedFrameAndContinues` sends a SECOND mis-keyed frame and requires its own coded 400 — mutation-verified RED (restore the `return` → the second read EOFs). **Bite 2 — CQ-30 (`0.8.2.30`, arch's ruling §1): 501 is POST-`check_permission`; go was the live outlier and it was a SECURITY leak.** go's `execute.go` ran `checkOpInManifest` (→501) BEFORE the capability check, and the code comment reasoned the ordering from §6.2's *"the caller's authority is irrelevant"* — which is a CODE rule (do not report an authorized caller's undefined op as 403), never an ORDERING rule. §6.7 refutes the operation-enumeration oracle **on the strength of this order alone**: op-existence-first makes 501-vs-403 a two-valued oracle over a handler's manifest for any caller holding *any* grant on the path. go's bootstrap grant covers `system/tree`×`get`, so anyone holding it could enumerate `system/tree`'s operation set. Fixed by moving the 501 check BELOW `FindMatchingGrant` (Dimension 1 gates on the operation, so an unauthorized+undefined op is 403; an AUTHORIZED caller — wildcard ops — still gets 501, leaking nothing). go ACCEPTED the ruling without argument (spec MUST, confirmed live, divergence rule). **Enforcement, two points, both concrete: (1)** grep any spec/routing sentence that PINS a code and ask what UNSTATED property (order, disposition, retry) your code infers from it — if a comment or a test NAME reasons to that property, it is derived, and a derived property is routed, not shipped. **(2) an authorization-ORDERING leak is invisible to every gate whose client drives the code row under a WILDCARD/covering cap** — the validate connection cap is `OpenAccessGrants` (wildcard ops), so the 501-row check measured the row and never the order; the ordering surfaces ONLY under a cap UNAUTHORIZED for the probed op. Pair any code-row check with a scoped-cap probe that lacks the operation grant and assert 403 (`cmd/internal/validate/connectivity_section33.go` `undefined_op_unauthorized_is_403_not_501`, mutation-verified ON THE WIRE — reintroduce op-existence-first, rebuild the peer, the probe flips 403→501). Both bites: gate a true `PASS 0..5 exit 0` @ `<this commit>`, `-race` clean, register unchanged. Owed onward: the cohort DRIVES CQ-30 (arch relay §5 item 1 — rust/py have the same order to verify, and no existing check drives it); the `ECP-R44` re-score is arch's (its prior PASS is void under CQ-30, handed to the conformance seat, not go's file).
  > **Broadened 2026-08-20 (rust caught it): the no-decode-then-re-encode rule governs ANY byte-identity DECISION, not just entity-data hashing — and a spec's word `byte-identical` is the tell.** The §4.3 pin-delta compares the submitted `pinned_bindings` against the stored ones; my first cut re-encoded the *decoded* `[]PinnedEntry`, which drops a §4.2 forward-compat key a pin may carry — so a config that adds or strips that key read as "no change" and rewrote the registry's **most privileged row** (a pin bypasses the §4.1 step-2 filter and the §6a.9.1 ceiling) under `registry-configure` alone. **Fail-open, on the exact row the check exists to protect.** Same root cause as the entity-data rule, one field deeper: a decode-then-re-encode is lossy on unmodelled keys, and a byte-identity comparison is exactly where that loss becomes a security verdict rather than a hash mismatch. Enforcement: when a spec MUST turns on `byte-identical` (or you are comparing two encodings of the "same" value for an authz/dedup/change decision), compare the **raw field bytes** (`cbor.RawMessage` extracted from the stored entity's `Data`), never a `Decode → re-Encode` of the typed struct. `git grep` for `ecf.Encode(` on a decoded value feeding a comparison. Teeth: `ext/registry` `TestPinDeltaComparesRawBytesNotDecoded` (mutation-verified). The Go-on-Go unit suite could not have witnessed this — go's own codec never emits the unmodelled key, so only a hand-built forward-compat fixture (or a cross-impl peer) bites; **rust reading `byte-identical` literally is what found it**, the same "cross-impl FAIL is the true signal" shape as the invariant-pointer path.

---

## Wire-entry and in-process dispatch populate the handler context by different mechanisms

- **The wire-entry and in-process-entry dispatch paths populate the handler CONTEXT by different mechanisms, so an equivalence test that asserts only the RESULT misses a field one path drops (earned 2026-08-18, workbench-go caught it with a kernel reproducer).** `handleExecute` (wire) seeds `hctx.Resource = normalizeResourceTargets(...)` **directly** on the handler's context; `DispatchLocalExecute` (the SDK entry, how every in-process consumer dispatches) instead re-dispatches through `makeLocalExecute`, whose child context takes its resource from `execOpts.Resource` — **not** from `rootCtx.Resource`, because that closure is also the sub-dispatch path where §5.2 forbids inheriting the parent's resource. So `DispatchLocalExecute` set `rootCtx.Resource` and it never reached the handler: every in-process ENTRY dispatch that named a resource dropped it to nil, silently, at 200. `dispatch_equivalence_test.go` asserted RESULT-hash equality across the two surfaces and `subdispatch_resource_dimension_test.go` drove both sub-dispatch directions — but nothing entered through `DispatchLocalExecute` with a resource and read it back off the handler's context, so the drop was invisible for as long as it existed. The rule: **when two entry paths claim observable equivalence, the equivalence test asserts the handler-visible CONTEXT (resource, bounds, caller-cap, every dimension the two paths set by different mechanisms), not just the Result** — a field the wire path sets on `hctx` directly and the local path must thread through an `ExecuteOption` is exactly where a newly-added field silently diverges. Enforcement: `TestDispatchLocalExecute_CarriesResourceToHandler` (a handler that records `req.Context.Resource`, driven through the entry point, teeth-verified red pre-fix); when you add a field that the handler context carries, assert it reaches the handler through BOTH entry surfaces. (Fix: `DispatchLocalExecute` passes `handler.WithResource(req.Resource)`, mirroring wire entry.)

---

## A restart-durable rollback-defense counter held only in memory silently rolls back

- **A restart-durable rollback-defense counter held ONLY in process memory silently rolls back on restart — recover it from the store at startup (candidate, first bite 2026-08-18 (r), workbench-go's cross-impl run).** `ext/publishedroot`'s publisher minted `seq` from an in-memory `lastSeq` that started at 0 every construction, so a process restart republished `seq=1` over a store that already carried `seq=N` — and §6.5.3.1 makes `seq` a **rollback defense**, so every consumer that saw `N` rejects the new head, the defense working as designed against a bug. The tell it was a bug and not a design: **the same concept was already implemented correctly one directory over** — `ResolutionLogData`'s §11.2 seq "is recovered on startup by walking this prefix and taking max+1" (`core/types/registry_ext.go`), and published-root simply didn't do the equivalent. Same meta-shape as the (g) family: one place got a concept right, another held it in memory only, and **nothing compared them**. The rule: **a monotonic / rollback-defense value that is bound in the durable store MUST be recovered from that store before the next mint, not carried in zeroed process memory** — held in memory it is correct until the first restart and then silently wrong, which no same-process test can see. Enforcement: `TestSetupAuthorityRecoversSeqAcrossRestart` drives two publishers over ONE store+index and asserts the second continues the chain (teeth: seq=1 without the recovery); when you add a store-bound counter, add a two-lifetime restart test, and `git grep` for a sibling that already recovers-on-startup before writing a fresh one. (Fix: `SetupAuthority` reads the bound head at `PublishedRootStoragePath()`, seeds `lastSeq`=`pr.Seq` and `lastHash`=the bound hash.)


---

## A check that runs only when decoding succeeds must refuse when it fails — go's hello answered 200 to a peer_id that does not decode

- **Symptom (found 2026-10-06, reviewing arch's ruling on py `SA-PY-73` q2):** go's `hello` answered **200** to a `peer_id` that was absent, not Base58, a truncated varint, an empty digest, key_type `0xFF`, or a code above a byte. §4.7 step 4 names every one (`400 invalid_request`; `0xFF` and above-a-byte decode and are step 7, `400 unsupported_key_type`). `authenticate` answered the same values `401 identity_mismatch` / `authentication_failed` instead of step 4's `400`.
- **Mechanism:** both handlers ran their key-type checks inside `if dec, err := PeerID(x).Decode(); err == nil { … }` with no `else`. The failure branch fell through to "no finding". **Not a bypass** — `authenticate` still refused (no key derives such a value, and `authenticate.peer_id` must equal hello's), measured end to end — but a refusal one step late, under the wrong code, after a nonce was issued.
- **Why nobody knew:** every probe in the check set sent a value that **decodes** (C-16's wrong lengths, the SHA-256 spelling, `0xFE`). The failure branch was never driven, by us or by the gate, so the gate reported go clean. rust passed the new probe first time; py fails one shape (empty digest → `unsupported_key_type`).
- **Same class as the dead-path drift gate in `AGENTS.md` (a `Skipf` on a missing spec file):** a control that disables itself on bad input. Second shape → applied as a rule here: **when a check is gated on a successful parse, write the failure branch as a refusal, and drive it with an input that does not parse.**
- **Also fixed in the same unit:** go's decoder refused `0xFF` (§7.4 `decode_peer_id` checks no form — arch ruled it decodes) and accepted non-minimal varints (Y-2, ruled malformed). `readVarint` is now minimal-only, ≤ 9 bytes, no reserved-value refusal; `crypto.DecodesAsPeerID` is §7.4's "decodes". `400 invalid_authenticate`, an undefined spelling, became `invalid_request`.
- **Teeth:** `TestHelloPeerIDMalformedCorpus` / `TestAuthenticatePeerIDMalformedCorpus` (19 rows red on the pre-fix tree), `TestNoPeerIDCheckRunsOnlyWhenDecodeSucceeds` (hygiene: refuses the `Decode(); err == nil` shape outside an allowlist that must state its spec reason; fails closed if it scans fewer than 100 files), and the wire probes `connect_hello_undecodable_peer_id_invalid_request` and `connect_hello_non_minimal_varint_peer_id_invalid_request` (K-9, kept separate because Y-2 is draft).

## Well-formedness BEFORE canonicity — and a precondition in a doc comment is not enforced by writing it

- **The `invalid_request` / `non_canonical_ecf` split is RFC 8949 well-formedness (ECF 1.11 §9.2), so the well-formedness walk must run FIRST; run the canonical scan first and the earliest fault in byte order picks the code (earned 2026-10-05, found by an audit run on rust's grep).** `ecf.RequireCanonical`'s own doc said *"the caller MUST run it only on bytes ecf.Decode has already accepted as well-formed"* — and both receive sites called it BEFORE the decode. Measured wrong: a stray `0xff`, ai 31 on majors 0/1/6, a frame truncated after a tag head (§9.2 names it), and any non-canonical feature followed by a malformation all came back `non_canonical_ecf`. Fix: `wire.DecodeFrame` = `ecf.Wellformed` (syntactic, `checkBuiltinTags=false`, bounded at `MaxNestedLevels` — also §4.10(d)'s first walk) → `RequireCanonical` → struct decode, and both readers call it (the copy-pasted second site is how the order could have drifted). **Rule: when a function documents a precondition on its input, grep its callers the day you write it — the comment does not enforce itself.** Teeth: `TestDecodeFrame_WellformednessDecidesTheCode` (swap the order → exactly the seven "was" rows go red).

- **A refused frame's `request_id` must be recovered with a decode the refusal's cause cannot defeat (§4.11 "where available"; rust §5's class, 2026-10-05).** go recovered it via a full `Envelope` decode then a typed `ExecuteData` decode, so an unassigned simple as the `uri` (or as an `included` key) lost an id that was present — the coded refusal went out uncorrelated and the sender blocked to its deadline. A status-scoring gate cannot see this: the refusal *is* on the wire. Now `wire.BestEffortEnvelope` falls back to `{root.type, root.data}` and `bestEffortRequestID` decodes `request_id` alone. Teeth: `TestDecodeFrame_RefusedFrameKeepsItsRequestID`, `TestBestEffortRequestID_SurvivesABadTypedField` (its control asserts the typed decode DOES fail on the input).

---

## A first-writer-wins slot that does not verify is a suppression primitive

> **Superseded 2026-10-25 by post-0.8.3.30 C DRAFT 2.** There is no write rule at a pointer, and
> nothing is permanent there. The choke-point check below (`refuseUnverifiedSignatureSet`) and the slot predicate
> are deleted, and so is the auto-binding of carried signatures. What survives is the lesson: **presence is not
> validity.** It moved from the writer to every reader. Each reader runs §3.5's read recipe
> (`capability.IsSignatureBy`) on whatever it finds, and a failure is *not found here*. The entries below are the
> history of how the writer side was tried and why it kept producing findings.

- **Anything bound at a constructable path by whoever arrives first MUST be verified before it is bound — otherwise
  it forges nothing and suppresses everything (candidate, 2026-10-06 (c), H-11).** `IngestEnvelopeSignatures` bound
  every `included` `system/signature` at `/{signer}/system/signature/{target}` on every authenticated EXECUTE without
  verifying it; a later different entity is `signature_path_conflict`. Readers verify (`VerifySpecificSigner`), so a
  junk signature was never *accepted* — it was *in the way*: the genuine one could no longer be bound, and every read
  of that signer's signature on that target failed. Once a statement counts only when its signature does, that is
  how a signed revocation is made to stop counting. Fix: verify before binding; a slot holding a signature that does
  not verify is reclaimed by one that does; a verified binding is never displaced. Teeth:
  `core/protocol.TestIngestSignatureVerifiedBeforeBinding_H11` (verification off → red). The shape to look for
  elsewhere: **presence in an index read as validity** — arch's 2026-10-06 audit found it a layer up across the
  extensions.
- **Promoted to a ratified discipline, 2026-10-06 (d) — the second bite was a different shape.** H-11 was the
  envelope-ingest path; building core rev 3 S-10 found the same unverified bind on every OTHER path that reaches the
  tree — `tree:put`, merge, revision checkout, handler writes. **Enforcement point:** `HandlerContext.TreeSet`
  (`refuseUnverifiedSignatureSet`), the one choke point every handler bind passes; teeth
  `core/tree.TestSignatureSlotVerifyBeforeBind_K28` and `TestTreePutRefusesJunkSignature_K28` (call removed → both red);
  wire `security.signature_junk_does_not_suppress_genuine` (rust and py: junk displaces the verified binding). **Rule:
  a verify-before-bind lives at the choke point, never at one entry path** — an ingest-only check left four others open.
- **The occupant is judged AT THE SLOT, by the one predicate — never against the newcomer (candidate, 2026-10-21,
  DRAFT 3 F167).** The ingestion planner kept its own copy of "does the occupant verify" (`boundSignatureVerifies`)
  and required the occupant's `signer` hash to equal the CARRIED signature's. The same key under a second
  `system/peer` (a further data member) names another signer hash and derives the same slot, so a verified occupant
  read as a squatter and was displaced. It was invisible while ingestion refused on conflict, and surfaced the moment
  DRAFT 3 made ingestion skip instead — the new test failed on its first run. `TreeSet` was right all along:
  `capability.SignatureVerifiesAtSlot(store, occupant, slotPeerID, target)` resolves the occupant's OWN signer and
  asks whether it derives the slot's peer_id. Fix: the planner calls that predicate and its copy is deleted. Teeth:
  `core/protocol.TestIngestSkipsACarriedSignatureWhoseSlotHoldsAVerifiedOne`; wire
  `security.signature_ingestion_skips_a_held_slot`. **rust had the identical shape** (`bind_verified_signature`,
  2026-10-21 read). The general form is keystone's cause A in code: one rule, two statements, which drift. **No gate
  yet** — the F160 scan (`TestNoIncludedLoopChoosesBeforeItVerifies`) sees loop order, not which predicate decides.

## A signature lives at its SIGNER's slot — filing it under another peer's is a claim that the other peer signed

**Ratified on arrival, 2026-10-06 (d): four instances in four shapes, all found in one gate run.** V7 §3.5 keys the
invariant pointer by signer, `/{signer}/system/signature/{hex}`. The peer-relative shorthand `system/signature/{hex}`
means *this tree's own peer* — correct only when this peer signed. go wrote someone else's signature there in four
flows, each self-consistent (written and read at the same wrong path, so its own tests passed): the peer-issued
resolver cache (the registry's signature at the consumer's slot), the PRECEDE-1 `offline_preseed` vector, the
issuer's read of a requester's ownership proof (**wire-visible**: the issuer now reads `/{target_peer_id}/…`), and the
encryption probes (the client's signature in the target's slot). V7 §3.5's discovery-locality paragraph predicts the
mask exactly: *"typically masked by conformance tests that assert the divergent convention."* **Enforcement point:**
the S-10 choke point above refuses the bind (signer must derive the slot's peer_id). **To look for:** any
`LocalSignaturePath(…)` whose signature was not made by this peer's own key — `types.InvariantSignaturePath(signerPID, …)`
is the form for anyone else's. Companion defect, swept by `TestNoSignatureAlgorithmFromEntityType`: a signature's
`algorithm` is the key type, never the identity entity's `Type` (`"system/peer"`, seven sites).

## Re-signing a hash read from the tree "to reproduce" a signature is a signing oracle

**Candidate, 2026-10-06 (d) (core rev 3 S-11).** Subscription delivery and the network handler produced a handler
grant's signature by re-signing the capability hash at `system/capability/grants/{pattern}` — *"deterministic ed25519
reproduces it byte for byte."* It reproduces it only if the bound capability is the one the peer minted; it signs
whatever is bound there. Read the signature bound at install (`capability.LocalBoundSignature`). **Enforcement point:**
`cmd/internal/hygiene.TestSigningSitesAreReviewed` — every production `Sign` call is listed with what it signs; a new
one fails until reviewed.

## A request-scoped view reads as bound — persist against the durable state, never through the view (2026-10-08)

**Symptom.** After core rev 7 R-1 (an inbound EXECUTE's signatures are request-scoped unless its chain is rooted
at an operator-chosen grantee), `convergence.bisync_a_to_b` warned, and in pair mode `c3_inscope_lands` and
`cbx_crosspeer_chain_bounds_globally` failed. The PD-2 outbound check at the continuation's host said
*"no signature found for capability …"* when the installed continuation fired.

**Cause, in two layers.** (1) A continuation's deferred dispatch verifies its `dispatch_capability` chain after the
install request is gone, and landed §6.5 had bound that chain's signatures and identities for every caller; CA-12
persisted only the links. (2) The fix — `install` persisting the chain material as its authorized effect — first
bound **nothing**: it planned against `hctx.LocationIndex`, which is the request overlay, and through the overlay
the request's own signatures already read as bound (`existing == ent` → skip). The S-10 slot guard had the same
blind spot.

**Rule (candidate, earned once).** Anything a handler persists as its own effect asks
`store.DurableIndex(hctx.LocationIndex)` / `store.DurableContent(hctx.Store)` whether it is already there. A read
that serves the request (verification, lookup) uses the overlay; a decision about what to WRITE uses the durable
state. A bound signature also stores its signer's `system/peer` (`HandlerContext.persistSignerIdentity`), or it
can never be verified once the request ends. Gate: `TestRequestOverlay` (core/store) and the convergence rows above.

**Corollary for other seats.** Any flow that defers authority — continuations, inbox installs, stored grants — loses
its signatures under R-1 at a seat that implements request-scoping, unless the installing handler persists them.
Routed to arch in go's revision-7 report.

## A mint is stamped by the clock its validity is judged on, and reuse never hands back a dead token (2026-10-09)

Revision 9 made every handshake and renewal capability expire. Building it turned up three defects, none of
which a unit test of the mint would have caught:

- **The handshake mint stamped `created_at` by the wall clock, while validity is judged on `F`** (S-8). The
  two agree in production, so nothing noticed. When the clock seam moved `F`, renewal re-issued a token that
  was already expired on `F`. Stamp every mint by `capability.FreshnessNow()`.
- **R3a's "same token on every handshake" meets revocation.** A holder revoked its own handshake token, and
  the reconnect handed it back. A cached token is reused only when no marker or cache entry names it, its
  `created_at` is not ahead of now, and more than half its lifetime remains, which is what lets renewal
  extend authority.
- **Content addressing makes a same-millisecond re-mint the revoked token itself.** Identical fields hash
  identically, so "mint fresh" produced the revoked hash. Step `created_at` (and `expires_at`) **back**
  until no marker or cache entry names the result. go first stepped forward, and py caught that a step
  forward mints a token not yet valid on `F`: only the declared skew saved it.

Gate: `TestHandshakeTokensExpire` (core/protocol), which covers all three (its same-millisecond arm fails on
a forward step), and
`security.revocation_case_a_own_handshake_token_bound` on the wire.

**The general shape:** a content-addressed thing that is *re-created* rather than *looked up* inherits every
fact recorded against its hash, revocation included.

## The configuration S-9 keeps revocations for is wider than policy and deny (2026-10-09)

"This peer's configuration names the key" includes any entry an **extension** keys by a party. go's test
read policy, deny and bound grants, and missed role assignments. A role-holding key whose revocation landed
in the evictable cache would have had its role handed back on eviction. Core cannot import an extension, so
an extension registers its party-keyed configuration with `capability.RegisterPartyConfig`. Gate:
`TestRoleAssignmentIsPartyConfiguration` (ext/role). **A new extension that keys configuration by a party
registers, or this hole reopens.**

## A bounded cache of revocations needs a way out that is not eviction (2026-10-09)

Revision 9 gave two revocation caches the same job, and only S-9's had a promotion rule (*"bound if the key
gains authority while cached"*). S-7's marker cache had none, so a record cached because the **revoker**
could not resolve the token stayed evictable while the **holder** presented the whole chain at use. Since
revocations are never refused, junk revokes could evict it and the authority came back. py found it by
comparing the two caches, not with a probe (SA-PY-82). go built it as `BindCachedMarkers`: at the revocation
step, where the chain has verified, a cached link's marker is bound with that chain's earliest `expires_at`.
Gate: `TestCachedMarkerBoundWhenChainResolves` (core/capability), with a control half that shows the
eviction.

Fixing it turned up a second gap. **The outbound sub-dispatch revocation check did not consult the cache at
all.** Every `RevocationContext` that a verifier builds has to carry every cache.

**The general shape:** when two parts of the spec share one structure, compare their clauses side by side.
A clause one has and the other lacks is a finding before any symptom is.


## Every wire response is signed at one point, and a library-built peer has no wired identity hash (2026-10-15)

- **§3a (carried-request DRAFT 2): every response that crosses a wire is signed and names its `request`.** go signs in
  `Dispatcher.DispatchEnvelope` (via `SignWireResponse`), and in three `core/peer` wrappers for the replies the reader
  builds itself: `decodeRefusal`, `sessionClosing` and `signRefusal`. **A new reply path that writes a response
  without going through one of them sends it unsigned.** Over `plain`, every go caller then discards it and times
  out, with no error at the responder.
- **It happened, five times at once (2026-10-15).** The `503 session_closing` and four reader refusals (`413`, the
  undecodable-frame `400` at both read loops, truncated, wrong root type) all went out unsigned. That stayed hidden
  through a clean PASS 6 over `plain`, because no row drove those frames at a `plain` caller. **Gates:**
  - `TestDispatchEnvelopeSignsWireResponses`: the dispatcher half;
  - `TestEveryReaderRefusalIsSigned`: the reader half. It is a source sweep: each builder may be called only inside
    its wrapper, and it fails closed if a builder is renamed.
- **A dispatch error is not a reply.** Until 2026-10-15, an EXECUTE whose root did not decode as one returned an
  error from `handleExecute`. The reader logged it and sent nothing, so the caller waited out its deadline. This is
  the decode-gated shape above (`if Decode() == nil` with no else), on the reply side. It is now a signed `400`
  naming the envelope (F114, DRAFT 6). **When a dispatch path returns an error for a frame a peer sent, ask what the
  peer receives.** The gate is the oracle row `session_preadmission_refusal_names_only_an_established_envelope`.
- **`Dispatcher.LocalIdentityHash` is wired only by `cmd/entity-peer`.** A peer built from the library (every
  `core/peer` test) leaves it zero, so anything keyed on it behaves differently in tests and in the binary. Signing
  derives the identity from the keypair when it is zero. Do not wire it in the library to "fix" this: it also switches
  on handler-grant verification (`execute.go`, the `LocalIdentityHash.IsZero()` guard), a separate behaviour change.
- **Superseded by the entry below (DRAFT 6):** a refusal no longer names the root. It names the envelope, and only
  when the frame passed the receive boundary.

## `request` names the envelope, and only an envelope the receive boundary passed (2026-10-16)

- **The name is `protocol.RequestName`** (carried-request DRAFT 6 §3a): SHA-256 over the ECF array
  `[root.content_hash, included keys…]`, keys in ECF §1.3 order, a `system/hash` under `0x00`. **One function for the
  caller and the peer.** The root's hash does not cover `included`, where the signatures that decide an answer live,
  so naming the root let a broken copy's refusal end the real request's wait (F120).
- **It recomputes nothing, so it proves nothing on its own.** A responder may name an envelope only once
  `wire.DecodeFrame` (canonical over the whole frame) and `Envelope.ValidateAll` (every hash, every key binding) have
  passed it. **Every pre-boundary refusal passes the zero hash**, and `signRefusal(hash.Hash{})` is the shape
  `TestEveryReaderRefusalIsSigned` admits.
- **Every receive path must run the whole boundary, not only the session's.** `ext/httplive` decoded with
  `ecf.Decode` alone and would have named a non-canonical envelope (fixed 2026-10-16). When adding an attachment,
  decode through `wire.DecodeFrame`.
- **The hashes cover `{type, data}` and the key set, nothing else** (F121). An extra key in the envelope map, or
  beside `type`/`data`/`content_hash` in an entity map, is canonical and earned the honest name at go until DRAFT 7.
  **When a construction claims "the hashes fix X", list every byte of X the hashes do not cover.**
- **The wire wrapper is closed (DRAFT 7, built `8dab8b9`).** `wire.DecodeFrame` → `closedWrapper`, after canonicity
  and before the struct decode: envelope keys `root` + `included` only when it has entries, and entity keys
  `type`/`data`/`content_hash`, matched on encoded bytes. Otherwise `invalid_request` with no name. Inside `data` stays
  open. **An empty `included` is written as absent by every sender.** Go's `omitempty` does it, and py's `to_dict`
  did not (go `-16-c` §4). A request with no author (`renew`, `ping`, an unauthored read) is the usual empty case.
  Gates: `TestDecodeFrameClosedWrapper`, row `session_wrapper_closed_extra_keys_name_nothing`.
- **Read a varint before you judge the code it carries.** `hash.FromBytes` took a lead byte `0x80` as a one-byte
  code, so the non-minimal `0x80 0x00` was answered `unsupported_content_hash_format`. Core §7.3 makes it malformed:
  `invalid_request`. Gate: `TestFromBytesMultiByteFormatCode`.
- **A caller never matches on `request_id` alone**, refusal or not. The id-only arm (DRAFT 3–4) is deleted.
- **Gates:** `TestRequestNameKnownAnswer` (the vector, pinned, rebuilt from the envelope's own bytes),
  `TestRequestNameSeparatesEnvelopes`, `TestBrokenCopysRefusalIsDiscarded`, `TestNoNameEndsNothing`,
  `TestPreAdmissionCodesAndNames`; oracle rows `session_preadmission_refusal_names_only_an_established_envelope`
  and `session_broken_copy_refusal_names_the_copy`.

## A core decode struct that also carries extension members makes the core judge them

- **Symptom (keystone `-17-a` §5, 2026-10-17; ruled as D-9 in the post-0.8.3.28 amendment DRAFT 2):** a mistyped `deliver_token` on a request whose signature failed was `400 invalid_request` at go, while every other peer answered `401`. go was the only peer whose answer to one input depended on which extensions it runs, and that answer came ahead of the signature.
- **Mechanism:** `types.ExecuteData` is the one struct for the EXECUTE, so it also carries `deliver_token` (EXTENSION-INBOX) and `durability_request` (EXTENSION-DURABILITY) as typed fields. `ExecuteDataFromEntity`'s typed decode is core member types (§5.2's first step), so a member §3.2 does not declare could still fail it. §2.10 forbids this: *"Type validation checks defined fields only."*
- **Fix:** `executeDecode` holds the two extension members raw. A mistyped one decodes to zero with a `…Malformed` flag, and the extension refuses it where it reads it, after §5.2's order (`execute.go`: `missing_deliver_token` when `deliver_to` is present; `invalid_request` for durability).
- **Rule:** adding a field to `ExecuteData` for an extension also means adding it to `executeDecode` as `cbor.RawMessage`, with its flag. Otherwise the core starts judging it again, and nothing fails until another peer's answer is compared with ours.
- **Teeth:** `TestAnExtensionMemberIsNotJudgedAtMemberTypes` and `TestExecuteDataDecodeHoldsExtensionMembersApart`. Row `session_amend_d9_extension_member_not_core_typed`. `TestExecuteDataTypesOnlyTheSpecMembers` re-derives §3.2's member set from the spec text, and fails on a typed field the spec does not declare.


## `system/signature` is the one entity whose own bytes no signature covers (2026-10-22)

> **Superseded 2026-10-25 by C.** `types.IsCanonicalSignature` is deleted, and `algorithm` is
> ignored. C §3 rules that a signature entity with a further member is the signer's own signature, because only the
> key makes the bytes. Requiring the canonical encoding was the right move for a rule that defended a permanent
> pointer. Once nothing is permanent, nothing reads a difference between two signatures that both verify, so there
> is nothing left for it to decide. **What still holds, as the reader's rule:** judge only the fields the math covers
> (`target`, the signer as the identity of its key, the signature under `key_type`), and ignore every other field.

A capability, a request and an identity are each signed over their own content hash, so every member they carry,
known or unknown, is covered. A `system/signature` signs its *target*; nothing signs the signature entity. So every
field and every encoding choice in it is free to whoever builds it, unless the invariant pointer fixes it. That is
why the same defect came back field by field: F173 the `signer`, F174 the `algorithm`, F175 the encoding of the
signature bytes, and on 2026-10-22 an extra data member (§2.10 ignores it) and a non-canonical map encoding. Each
gave P's genuine signature a second content hash that still verified. Under "first valid arrival holds the pointer"
that is a permanent denial of P's own write. Under arch's DRAFT 2 "smallest hash wins" a third party could keep
trying member values until one hashed below P's.

**The rule:** a signature is judged by doing the math, never by where it is stored or which copy
arrived first. The pointer is a convenience index. The entity at `/{p}/system/signature/{hex(t)}` is valid exactly
when it is byte-for-byte the canonical encoding of `{target: t, signer: H(identity of a key deriving p), algorithm:
that key_type, signature: s}` and `s` verifies strictly. Under Ed25519 exactly one entity passes, so no order or
tie-break rule has anything to decide, and go deleted its held-slot arm.

**Enforced:** `types.IsCanonicalSignature` inside `capability.SignatureEntityVerifiesAtSlot` (re-encode the four
decoded fields, compare content hashes); unit `TestASignatureWithAFurtherMemberDoesNotTakeTheSlot`; wire row
`security.signature_slot_takes_only_the_signers_own_entity` (four relabels). **The general move:** when an authority
decision reads an entity that is not itself covered by a signature, require the canonical encoding of exactly the
fields you checked, rather than closing one field at a time. go `f3af71e`, `63bc19e`.

## The floor WebSocket listener cannot share the stream port (2026-10-22)

go first served B §3's WebSocket floor on the stream port by handing a socket that opened with `GET ` to the
WebSocket handler. The gate refused it at once: S-1 (K-1) and channel §4.4 close a byte stream on the stream port
that is not a Flight 1, an HTTP request line included, with no byte (`session_malformed_flight_closed_no_byte`,
`plain_http_request_line_closed_no_byte`). Serving only `/ws` there and closing other paths passes both rows and
still breaks the rule, because an upgrade is not a Flight 1 either. **The floor is its own listener**, on an ephemeral
port of the same host, always on, published as the peer's own `websocket` profile (`listenFloorWebSocket`).
`TestAListeningPeerServesTheFloorOverWebSocketAndPublishesIt` asserts the separate port and the no-byte close.
go `bcd4a50` (refused) → `20eec7d`.

## Go's `crypto/ed25519` is not the protocol's verifier (2026-10-25)

Measured: the standard library **admits** the identity point as `A` and `R` with `S = 0` (keystone's F181), an `A`
encoded with `y = p + 1` (non-canonical), and an order-2 `A` whenever `k` is even. It does refuse `S ≥ L`, and a
non-canonical `R` can never match the encoding it recomputes. Core §7.3 (C DRAFT 3 item 7) makes the set **exact**, so
a lenient verifier is non-conformant. **Enforcement:** `crypto.Verify` runs `strictEd25519Points` and
`strictEd448Points` (`core/crypto/strict.go`) before the library. `TestEd25519SmallOrderSetIsTheTorsionSubgroup`
derives the small-order list from the curve equation, and `TestStrictEd25519RefusesTheExactSet` asserts that the
library alone admits each case, so a library that tightens later turns that row into a visible no-op rather than a
silent one. Wire row: `attestation.signature_strict_verification_refuses_the_exact_set`. **Never call
`ed25519.Verify` directly for a protocol signature**; `cmd/corpus-sig-verify` is an offline tool and the only
exception.

## At a pointer the fields are not compared — and a sweep for the lookup misses the sites that read the pointer themselves (2026-10-25)

**Symptom:** a relabelled genuine signature (its `signer` or `target` field rewritten) is refused at some reads and
accepted at others. C DRAFT 3 item 2: at the invariant pointer **no field is compared**; the key is the expected
signer's and the bytes must verify over the hash the reader asks about. In `included`, fields may still *locate* a
candidate.

**What happened:** go reported C DRAFT 3 as built after sweeping the shared lookup and `algorithm`. Eight reads that
fetch the pointer **themselves** still compared both fields first: the substitute verifier, relay's local and remote
resolvers, the core handler-grant check, registry binding, manifest and register-request verification, and httplive's
outbound verify. Fail-closed, so nothing widened, but it was a conformance divergence that a relabel row would catch
at any of them.

**Do:** at a pointer use `capability.IsSignatureBy` / `IsSignatureByPeer`, or `crypto.Verify` under a pinned key
over the hash you are asking about. **To sweep:** `grep -rn '\.Target != \|\.Signer != '` over `core/` and `ext/`, then
open each hit and ask whether the candidate came from `included` (fine) or from a tree path (not fine). No gate:
a grep cannot tell the two apart. **Candidate**, bit once.

## Keeping a signature before the binding that makes its statement reachable (companion DRAFT 8, 2026-10-26)

`keep` refuses a target that is not held. The TREE publisher and the relay advertise bind the signature **before**
the reference (the head, the advertise path). If they bind the head first, a reader that sees the new head caches a
snapshot with no signature: `v5_outbound_dial` measured that as two failures in two. The text said *"keep once the
head is bound."* go uses `handler.KeepAhead` instead:
1. Retain the statement under a transient effect.
2. `keep` the signature.
3. The caller binds the reference.
4. Release.

**The reader's half (2026-12-07).** Binding the signature first closes the publisher's window, not the reader's: a
reader that fetched manifest N, then asks for N's signature after the head moved to N+1, gets a 404 from a host that
serves the closure of its current signed root. `v5_outbound_dial` failed that way twice (10-19, and pass 8 at a SHA-384
home on 12-07: the peer log showed seq 912→915 in 200 ms, from other categories' writes). `Outbound.FetchPublishedRoot`
now re-reads the manifest on a signature 404, only while the manifest moves, three reads at most. Gates:
`TestOutboundFetchPublishedRoot_HeadMovedUnderTheSignatureReadIsReRead` and its two bounds.

**Retentions are per effect** (`store.Retain(h, effect)` / `Release(effect)`, `EffectAt(kind, binding path)`). A
re-install or renewal adds to its path's effect and never releases first, because a failed write would leave a bound
authority holding nothing. The row that fails a never-releasing peer is `security.signature_keep_released_at_its_end_event`.

## A keeper selects from what the same write binds — never from what it only carries (companion DRAFT 12 item 34, DRAFT 13 item 42, 2026-11-03)

`handleMerge` binds a merge's bindings in Go map order, so one merge carrying a quorum and its update binds the update
first about half the time. A keeper runs once, at the statement's bind. `entitledSigners` asked `IsQuorumID`, which
reads the binding, found no quorum, fell back to `[quorum_id]`, and kept nothing: the synced update never took effect.
IDENTITY's cert keeper reached the same function through `CurrentSignerSetCtx` and failed the same way. Rust found the
shape at rust first (rust's `-11-02-b` §4), and go's code had it too.

**The first fix was wrong the other way, and the reason is the lesson.** `46467aa` used *"in the content store"* as the
proxy for *"arrived with this write"*. But a merge's `source_envelope` `included` lands in the content store before
anything binds, so the keeper selected from whatever the caller **carried** — including a predecessor it never binds,
whose `new_signers` the caller wrote. Arch caught it by reading (item 42: *binds, not carries*). Same family as
*presence is not validity*: content-store presence answers "did bytes arrive", never "is this under authority here".

- **The rule:** a keeper selects from bound state **and** what the same write binds (`store.MutationContext.WriteBinds`,
  set by `handleMerge` before its bind loop). Never from content-store presence. The **order** in which one write binds
  MUST NOT change what is kept. Selection only: `keep` verifies, and readers judge bound state.
- **The trap:** an in-process test that binds the quorum first is green forever, so bind the statement first. And a
  test that puts the quorum in the content store without saying the write binds it now *should* keep nothing. That is
  the control, not a regression.
- **Gates:** `TestQuorumSyncKeepsWhenTheUpdateBindsBeforeItsQuorum`, `TestIdentitySyncKeepsWhenTheCertBindsBeforeItsQuorum`
  (both orders, both hooks); the controls `TestQuorumSyncKeepsNothingForAQuorumCarriedAndNotBound`,
  `TestIdentitySyncKeepsNothingForAQuorumCarriedAndNotBound`, `TestQuorumSyncSelectsFromAPredecessorOnlyWhenTheWriteBindsIt`;
  the plumbing `TestMergeHandsItsHooksWhatItBinds`. On the wire: `convergence.quorum_keeper_selects_from_what_the_merge_binds`.

## A verdict on a multi-binding write is given once, after its last binding — never per binding (2026-11-05) — RATIFIED

**Second bite of bind order, different shape: ratified.** The first (above) was what a keeper *selects*; this one is
what a judge *decides*. Identity's sync hook judged each binding of a `tree:merge` as it landed, fail-closed, and never
revisited an unbinding. A correct statement that bound before what its verdict reads was refused at the contact: a
recovery bound before the quorum-publish that seeds the reader's entry (items 49/54), and a cert bound before the quorum
it verifies over (§6.3, pre-existing). Both refused correct events; neither admitted one.

**Why nothing saw it.** The keeper fix made the *signature* survive bind order, and its test asserted only that —
`TestIdentitySyncKeepsWhenTheCertBindsBeforeItsQuorum`'s cert-first arm kept the signature while the cert itself was
unbound. The D17 two-peer rows send every statement in a merge of its own, so a wire row could not see it either. Found
by reading rust's `-11-05-a` §3.1, which built the per-merge pass deliberately and asked whether go's per-binding hook
could hit it. A subagent's in-process probe measured it red in both cases before any theory was written.

- **The rule:** a hook whose verdict on one binding can depend on another binding of the same write defers to the
  write's `store.WriteScope` (`MutationContext.Scope`), which `handleMerge` finishes after its last binding — including on
  a failure part-way, so nothing bound goes unjudged. Inside the finisher: seed before judging, judge in dependency order
  (certs, handoffs, the rest), then judge **every** statement again, accepted ones too, until two passes agree; run a
  side effect once, on first acceptance; unbind what is refused at that fixed point. A write binding one entity judges
  immediately. (Until `5417d92` only what was refused was re-judged — see the third bite below.)
- **The trap:** a test of the hook in the good order is green forever, and one asserting only a side effect (a kept
  signature) is green while the statement is gone. **Assert the statement is still bound**, in the bad order, and
  carry a fail-closed control: deferral must not leave an incorrect statement bound.
- **Gates:** `TestMergeFinishesItsScopeAfterItsLastBinding` (`core/tree`: the plumbing; red with no `scope.Finish`),
  `TestMergeOrder_PublishAndRecoveryInOneMerge`, `TestMergeOrder_QuorumAndItsCertInOneMerge` (red at `1b8eb77`, red
  judging per binding, red judging before seeding), `TestMergeOrder_AnIncorrectRecoveryInTheSameMergeIsStillUnbound`
  (the control).
- **Cohort:** rust judges once per merge, publishes first (`PostMergeHook`). py judges after its bind loop but in one
  pass in bind order — a read, not a measurement, that a recovery and its publish in one merge may reproduce go's case 1
  there.

**Third bite, same family (2026-11-05, arch `-11-05-b` §3.1, the identity repair set §7.2): re-judging only what was
refused is not a fixed point.** An accepted statement's side effect can change what another statement's verdict reads,
and nothing accepted was judged again. Item 54's entry move is the case: one merge carries Q's recovery onto `k1` signed
by `k1` (it moves the entry for `k1`) and Q′'s recovery naming `old_handle = k1` against the entry Q′'s publish had
seeded. Both are tier-2 recoveries, so bind order alone decided Q′'s verdict. Arch found it by reading
`convergeArrivals`; go drove it in-process before changing a line (`TestMergeOrder_TwoStatementsReadingOneEntry`, red
X-first). **The trap:** *"re-judge the refused"* reads as a fixed point and is one only while acceptance is
side-effect-free. **The residue, unproved:** a statement accepted, its effect run, then refused on a later pass keeps
its effect; two movers onto one key are last-writer-wins. Row:
`identity_d17_two_peer_two_statements_reading_one_entry_in_both_orders` (≥4 rounds and both path orders — go's merge
binds in map order, so path order alone does not drive it). Red at rust `525e003` (path order) and py `39b8b46`.

**Fourth bite — the residue, for the effects no verdict reads (2026-11-06, G-A2 = arch's G-R38-2, repair set §8.3).**
go's arrival road ran none of §6.3 phase 2's cap effects (`applyArrival` carried a `TODO(side-effects)`): a retirement
that arrived by sync left the retired controller's local peer→controller cap authorizing — dispatch re-checks no
liveness — and an accepted controller of this agent's quorum was minted nothing until the next `configure`. Driven
red in-process first (`TestArrivalCapEffects_ASyncedRetirementRevokesTheRetiredControllersCap`). **The rule:** an
effect a verdict reads (the entry move) runs on first acceptance; a cap effect, which none reads, runs once per write
AFTER the fixed point and its unbinds, only for statements still accepted and bound — because nothing un-revokes a
cap. One function, `applyCapEffects` (`ext/identity/cap_effects.go`), serves the invoked and arrival roads; the mint
predicate is configure's own `enumerateLiveControllerCerts`. Rust's shape is `apply_cap_effects` after its arrival
loop; py's is the `_EFFECTS_CAPS` pass. **Gates:** `TestMergeOrder_ARetirementRefusedAtTheFixedPointRevokesNoCap`
(red X-first with the effects moved into `applyArrival`), `TestMergeOrder_CapEffectsDoNotDependOnBindOrder`,
`TestArrivalCapEffects_*`.

**Fifth bite — the local-create road ran no phase 2 (2026-11-09, cut F; RATIFIED: every §6.3 phase runs on every road
§6 names).** §6 lists the roads `process_attestation` converges: sync, local `create_attestation`, local
`supersede_attestation`, L0. §6.3's pseudo-code mentions the local create only in phase 1's failure arm, and go read
that as "phase 1 only": `handleCreateAttestation`, `handleSupersedeAttestation` and `handleRevokeAttestation` ended at
`localCreateVerified`. A controller cert of the anchor created at the agent minted no cap until the next `configure`.
Under §7.10 that is a lockout, because a renewal created locally leaves the controller holding a cap that ends at the
first cert's expiry. **This is the third road to skip a phase:** the local create skipped phase 1 (item 52,
2026-11-04), the arrival skipped the cap effects (G-A2, above), and now the local create skipped phase 2. **How it
was found:** F-1's in-process renewal test used the arrival road and passed. The wire row's renewal control used a
local create, which is how a harness stages a cert, and failed. **An in-process test of one road does not speak for
another.** When a rule adds an effect, drive it once per road. **Gates:** `TestArrivalCapEffects_*` (arrival),
`TestCapLifetime_ALocalCreateRunsTheCapEffects` (local create), `identity_r80_a_controller_cap_ends_no_later_than_its_cert`
(renewal by local create, over the wire). Supersede and L0 have no row of their own yet. Fix:
`localCreateProcessed` (`ext/identity/ops.go`). py ran the effects all along. rust's `create_attestation` reads as
phase 1 only at `30a2b9d`, not driven (go `-09-k` §4). Text ask: A-G-09l-1.

**And a wire row cannot wait out an expiry.** Core §5.5 admits a cap until F ≥ end + S, with S up to 300 s (go: 30 s).
Measured: K presented 0.5 s after its `expires_at` was admitted 200. So a row about *what bounds* `expires_at`
asserts the field, plus a control that a later bound is honoured. The refusal at `expires_at` belongs to §5.5's own
rows, or to an in-process test with a pinned clock (`capability.SetFreshnessClock`).


**Fourth bite, same family (2026-11-20): what a verdict reads must be HELD before the first binding, not only bound
by the last one.** Under A-67's staging row (supplied bytes persist only if bound), `73c24347` persisted each leaf of
a `tree:merge` at its own bind. A hook reads by hash what another binding of the merge names, so a publish bound
ahead of its cert was judged with the cert not yet held. The deferred finisher does not save this case: the first
verdict had already read an absence. Only PASS 7 caught it (`identity_d17_two_peer_one_merge_is_judged_after_its_last_binding`,
red in round 1 or 2 depending on map order); the unit suite was green. Bisected with `~/.cache/scratch/gate/d17.sh`
across the builder's commits. **The rule:** a write that stages its inputs persists the whole set it will bind
(`binds`, computed before binding for companion item 42) **before** its first binding, after every refusal and never
on `dry_run` (`a254226c`). The same holds for any future "persist only what you bind" row.
## A revocation is never unbound on arrival — and one ahead of its chain loses its carried signature (2026-11-05)

**The ruling** (identity repair set §7.4): unbinding is fail-closed for a statement that grants and fail-open for one
that removes — a revocation unbound because its revoker's chain had not arrived is gone when the chain comes, and its
target stays live. go alone unbound one. `refuseArrival` now keeps its carried signatures and leaves it bound,
unjudged; readers judge it (`IdentityIsAuthorizedRevoker`). Gate: `TestArrival_ARevocationAheadOfItsChainStaysBound`.

**What driving it on the wire found:** the revocation stays bound, but its signature does not. Item 42's keeper
resolves entitled signers from bound state; Q is not bound yet, so Q resolves to itself and nothing is kept — the
pointer answers 404. Kept bound, it never verifies unless the signature reaches the reader again; a re-merge of the
same binding is no arrival. The row binds the pointer in the later sync, and the question is routed (A-G-05i-1). **The
lesson:** a ruling that keeps a statement *"until it verifies"* is only half built if nothing can make it verify —
drive the *until*, not only the keep.

## A read that failed is not an absence — and the error channel has to exist before a caller can use it (2026-11-20; second bite 2026-12-16; third 2026-12-20) — RATIFIED

**Symptom:** a revocation, a sweep or an admission decision answers as though nothing were there, while the store
actually failed the read. `SqliteLocationIndex.Get` and `SqliteContentStore.Get` folded every SQL error, and every
undecodable stored hash, into `(zero, false)`. So `markerExists` reported *not revoked* (S-2), registry
`revocationFor` reported *no revocation*, and ROLE's exclude/unassign sweeps listed nothing, revoked nothing and
answered `200` (G-5).

**Rule (-K DRAFT 3 §3.3, Amendment 1 item 3):** a read whose answer decides authority goes through the checked
channels:
- `store.GetChecked` (point read on a location index);
- `store.GetEntityChecked` (content store);
- `store.ListChecked` (listing).

A failure is `500 storage_error`, never an absent record. **A write's error is not housekeeping either when the write
IS the act:** `revokeRoleDerived` discarded `RevokeCapability`'s error and reported the token revoked with no marker
written.

**Why it hid:** the two-value `Get` contract has no way to say "could not read". Every call site was individually
reasonable, and the defect was in the interface. Compile-time assertions in `core/store/list_checked_test.go` now pin
`GetReader` and `EntityReader` on every implementer, so a new index cannot silently fold failures through
`GetChecked`.

**Not yet a check:** nothing finds an authority-deciding call site that still uses plain `Get`. That is the remaining
gap, and the next bite should make it a gate.

**Second bite, another shape (2026-12-16, the per-file spike):** not a store that folds errors, but a walk that read
`cs.Get`'s `false` as "no such thing". At a receiver computing a derived version, a record entity not yet held read as
*no record*; the writing version's write set left out the record's unit, the cache kept it, and the version minted on
it was refused `derived_mismatch` by every other peer (S5/5, 3 runs in 10). The rule record had the same read: a miss
was the default rule. Found by tracing (a fresh uncached walk agreed with the minter; the first differing cache entry
was that write set), not by reading. **A content-addressed result computed from a read that missed is not wrong once:
it is wrong under a hash, and a cache keeps it.**

**Gate (this shape, this walk):** every content read in `ext/revision/perfile.go` goes through `pfWalk.get`, which
fails the walk `incomplete_walk` on a miss: `TestPerFile_EveryWalkReadIsChecked` (source-reading, fails if it matches
nothing) and `TestPerFile_AMissingReadFailsTheWalk`. The authority-deciding plain `Get`s elsewhere still have no gate.

**Third bite, the caller's shape (2026-12-20, `cmd/disk-sync`, go against a rust peer on its default build):** the walk
now failed correctly, and the caller read the failure as a pass. §3.7's going-in check returned `nil` from
`checkHistory` with `w.err = incomplete_walk` set, and `merge` tested only the `nil`. So a version refused `409` was let
in by the next pull of any head above it. Why the walk failed: `baseRoot`'s shared cache kept a root computed into the
refused check's scratch store, whose nodes were discarded with it. **A failed check is not a pass, and a cache entry
names a hash, never the bytes behind it.** Found by driving two real peers twice, then tracing the version: the first
check said `409`, the second said nothing.

**Gate:** `checkGoingIn` is the one reader. `409 derived_mismatch` on a mismatch, `walkFailure` on any error but a
shallow boundary (G-16g-3, ruled). `baseRoot` recomputes a cached root its store does not hold.
`TestPerFile_ARefusedVersionIsRefusedAgainAndAnIncompleteCheckRefuses` (red under `mut_pftrustcachedbase` and under
`mut_pffailedcheckpasses`; both at once reproduce the field defect) and `TestPerFile_CheckHistoryIsCalledOnlyThroughCheckGoingIn`
(source-reading, fails if it finds no definition).

## The wire surface is authored under the connection's active format, never the home — and only a mixed-format run can see it (2026-11-22)

**What happened.** py asked whether go reads the negotiated format before the frame that negotiates it (py's R3a guard
did). go does not — every read of `ConnectionState.ActiveHashFormat` follows its store — but the audit found the mirror
defect: **go authored its wire surface under the HOME format**, through every `ToEntity()` that defaults to
`entity.DefaultHashAlgorithm()`. On a SHA-384 home that negotiated down to SHA-256 (a SHA-384 go advertises
`[sha384, sha256]`, so it does), measured on the wire: the EXECUTE_RESPONSE root and its signature at `0x01`, every
outbound EXECUTE and its signature at `0x01`, and the responder's first frame carrying a `0x01` signature over its proof.
§4.5a item 1 (framing under the active format), item 2 (never outside it) and item 1b (first frame and authenticate under
the floor) — all three broken. And go's responder judged no format on a session authenticate at all: §4.7 step 4's
"authenticate authored under a supported format other than the floor" was admitted.

**Why nothing caught it.** Every run sets the target and the validator to ONE format (`HASH_TYPE` sets both), so active =
home = floor-or-not together, and "under the active format" and "under the home format" are the same byte. Same class as
the ratified *a "for every X" MUST is driven at a non-cheapest X*: a rule that tells two values apart is driven only by a
run in which they differ.

**The rule.**
- A wire-surface entity (EXECUTE / EXECUTE_RESPONSE root, the signature over it, a connect EXECUTE) names its format:
  `ToEntityFormat(c.activeFormat())` / `SignResponse(…, format)` / `CreateAuthenticatedExecuteFormat(format, …)`. The
  zero `ActiveHashFormat` is the floor, which is what item 1b wants before negotiation.
- The session handshake's first frame and authenticate are `hash.AlgorithmSHA256` explicitly.
- Content (handler results, carried entities) keeps its own format (item 2) — do not "fix" it.
- **Gates:** `TestWireSurfaceFollowsTheActiveFormatNotTheHome` (core/peer, negotiated-down arm + SHA-384 control),
  `TestSessionAuthenticateOutsideTheFloorIsStructure` (core/protocol, incl. 409-before-400 order), and the wire category
  `active_format`, scored by `validate-complete.sh` PASS 9 (target at a SHA-384 home, validator at the floor). Its posture
  row FAILs when the run does not negotiate down. All three wire rows were red against `56a9aca0`, green after.

**Not done here (named, not swept):** the dialer's held-cap reuse (`selectOutboundCapability`) has no format guard (the
responder's R3a guard does); and item 5 — a cap or deliver token minted under the home, carried on a connection that
negotiated down — is unaudited (`protocol/async.go` delivery, `ext/subscription/delivery.go`).

## A function that loops on a parameter refuses the values it cannot use — the callers' guards are not its guard (2026-11-25)

**What bit us.** `ChunkFastCDC(data, 0)` derived all-zero §3.6.2 parameters, `findBoundary` returned the offset it was
given, and the loop appended empty ranges forever. A scratch probe passing chunk size 0 reached 87.7 GB in 56 s and the
kernel OOM-killed it, taking the host down with it. Every production caller already substituted the default
for a zero `chunk_size`, so nothing in the shipped peer could reach it — which is exactly why nothing caught it.
`ChunkFixed(data, 0)` returned nil, and `BuildBlob` turned that nil into a blob declaring `total_size` bytes held by no
chunk: the same defect, silent instead of loud.

**The rule.** A loop driven by a parameter that can come off the wire (`chunk_size` is a blob field any peer chooses)
refuses, at the function, every value it cannot make progress on, and the builder downstream refuses an output that
does not account for its input. A guard at each caller is one forgotten caller away from the hang.

**The spec half.** §3.6.2's formulas are undefined below target 4, and DOMAIN-LOCAL-FILES §5.5 tells a receiver to
recompute at the INCOMING blob's `chunk_size`. The three kernels differ at 0 (go loops, rust errors then writes, py
logs and drops the write), so it is routed to arch rather than chosen here.

**Gates:** `TestChunkFastCDCZeroTargetReturnsNil` (panics its own binary after 250 ms rather than allocate — a hang
test must never be able to take the machine), `TestChunkFastCDCSmallTargetsCover`,
`TestBuildBlobRefusesRangesThatDoNotCover`. All red without the fix. **And cap every scratch run** (`AGENTS.md`).

## A CBOR null into a pointer field never reaches its UnmarshalCBOR — presence is read raw (2026-11-29)

**Symptom.** `tree:put` with `expected_hash: null` at a bound path answered `200` and overwrote. The decoder looked
safe: `hash.Hash.UnmarshalCBOR` maps null, undefined and `h''` to the zero Hash, which reads as CAS-create. But
`PutRequestData.ExpectedHash` is a `*hash.Hash`, and **fxamacker decodes a CBOR null into a nil pointer without calling
the element's `UnmarshalCBOR`**. So null read as *absent*, and absent is unconditional. Arch read the decoder and wrote
in `-29-j` that go treats null as create. It did not, and go's own mirror recipe sent exactly this input, because a
continuation `select` whose source misses yields null.

**Rule.** Where a field's *presence* is the meaning (a condition, a CAS guard, "the caller asked"), read the key raw
from `map[string]cbor.RawMessage` and classify it there: absent, null, the one sentinel spelling, a well-formed value,
malformed. Never let a typed decode decide presence. The same trap held at `authenticate.grant.token`: an entity-shaped
grant (no `token`), `h''` and the 33 zero bytes all decoded to the zero Hash, so a well-formed ZERO_HASH was refused as
"no token".

**Gates:** `TestZeroHash_*` (core/tree), `put_null_expected_hash_at_a_bound_path_409_binding_unchanged` on the wire;
the null arm fails with null read as absent.

## A present empty value is a value — `len(x) == 0` is not a presence test (2026-11-30, -41-A Z6)

**Symptom:** a peer treats `[]` as if the field were absent and applies the absent default: `authenticate`
`hash_formats: []` / `key_types: []` established a session; `max_scope: []` served under the handler's whole own
grant; `register` `requested_scope: []` granted `internal_scope`.

**Cause:** one Go idiom. fxamacker decodes a present `[]` to a **non-nil, empty** slice and an absent or null member to
`nil`; `len(x) == 0` cannot tell them apart. On the way out, `omitempty` drops `[]`, so a stored declaration
(`HandlerManifestData.MaxScope`, `HandlerData.MaxScope`) came back as absent even after the read was fixed: the defect
was in two layers.

**Rule:** test presence with `x == nil`; tag a field whose `[]` means something `omitzero`, never `omitempty`. A
typed request struct with `omitempty` cannot send `[]` either, so every oracle row for an empty value writes the
member raw (decode the typed encoding to a map, set it, re-encode, re-sign what covers it).

**Gates:** `TestSessionAuthenticateEmptyListIsAPresentValue`, `TestServeBound_SelectsMaxScopeElseOwnGrant`,
`TestMaxScopePresentEmptySurvivesStorage`, `TestRegisterReadsAPresentEmptyRequestedScope`; wire rows
`session_authenticate_empty_{hash_formats,key_types}_400_*`. **Not swept:** the class has no lint. Remaining sites
from the 2026-11-30 audit are listed in `docs/status/HANDOFF-2026-11-30-a-…` §Open item 6.

## Before establishment, every exit path is a no-byte decision — a cleanup's `Close` is a byte, and a refusal that reads on answers twice (2026-12-02, -42-A DRAFT 5)

Two shapes of one defect, both found by keystone's and go's DRAFT 5 rows. **(1)** serve's deferred cleanup ended
every session with `Connection.Close`, and `session.Conn.Close` seals a `CLOSE`: 19 bytes under ecs. Each explicit
pre-establishment refusal called `endNoByte`, but an exit nobody had classified (a read error at the (g) cap, the
(f) deadline, a transport error) fell through to the cleanup and sent a byte §4.10(e)–(h) forbids. Keystone measured
it (K-02b-6). **(2)** A §4.11 refusal of an `authenticate` (non-canonical, undecodable, an unbound `included` key) was
answered and then `continue`d, like the same refusal on a session, so a second `authenticate` behind it was answered.
§4.2 answers the session's **first** `authenticate`.

**Rule:** a responder's session ends before establishment with no byte unless it ends by a refused
`authenticate`'s drain, and the cleanup enforces that default rather than each call site. Any refusal of the
first `authenticate` ends in `drainRefused`, never `continue`. **When you add an exit or a refusal arm to `serve`,
ask what it sends if the session is not established.**

**Gates:** wire rows `session_42a_g_authenticate_past_g_no_byte` (fails on a `CLOSE`) and
`session_42a_refused_authenticate_second_authenticate_unanswered`; both were checked to fail with the fix removed.
Under tls13 the holding bound is `TestRecordConnHoldsNothingPastTheRecord`. **Not gated:** the (f) deadline exit (a
10 s row on an undeclared value); it is covered only by the cleanup default.

**Sequel (2026-12-02, -42-A DRAFT 6): a drain reads the session, not the socket.** Go's `Conn.Drain` discarded raw
bytes, so it could not see the initiator's `CLOSE` or a message that fails to open, and every refused session ran to
the 2 s deadline. DRAFT 6 §4.2 ends the drain at a closed list (the initiator's `CLOSE`, the transport's end, a message
§4.0 ends a session on, the deadline, (e)), and every end but the first two is a *message*. A deadline end is as clean
on the wire as a `CLOSE` end, so no wire row sees the difference. **Rule:** a drain reads transport messages through
the binding's own reader (`recv.ReadMessage` over `c.rd` under tls13), opens each, holds nothing, and checks its end
list against the spec's. **Gate:** `TestDrainEndsAtTheInitiatorsClose` (ecs, tls13), which fails with the raw-byte drain.
The wire side is P4-b's teeth (a drain that ends **early** resets the probe's writes), and P7-a for a `CLOSE` received
before the `authenticate` (no byte, never a `CLOSE` back).

## 2026-12-09 — decode only what the step reads, or a later-ordered refusal is preempted (candidate)

**Bit three times in one round, at three sites:** the request's leaf was decoded whole to read its `grantee`
(`verifyRequest`), each link was decoded whole to read its `parent` (`CollectAuthorityChain`), and each link again
before pass 1 (`verifyChain`). A token whose `expires_at` was negative, or whose granter did not decode, then refused
`403` at whichever site decoded it first, ahead of collection's `400` (an unrun `parent`) and pass 2's `400` (an
unrun address elsewhere). §5.2's order is the order of the *tests*, and a decode that tests every member at once runs
all of them at the earliest step. **Rule:** a step reads only the members it judges: an address as `hash.Address`, the
rest left raw; a member that does not decode is carried (with a placeholder nothing reads) to the step that looks it
up. **Gates:** `security.chain_format_pass_precedes_a_malformed_granter_400` (CHAIN-PASS-3) and
`capability.chain_unrepresentable_time_is_pass_1_after_collection` (`-C` row 60), each red with any one of the three
sites reverted (`TestChainPassRowsAgainstThisTree`). The sibling rule above it in AGENTS.md (*"a check gated on a
successful decode refuses when the decode fails"*) is the other half: refuse, but at the right step.

## 2026-12-09 — a relative bound taken from an absolute one is taken after the clock read that applies it, on that clock (candidate)

S-15 caps a handshake token at its live entry's `expires_at` by turning it into "what is left" (`entry − now₁`); the
mint then stamps `expires_at = now₂ + left`. `HandshakeLifetime` read `now₁` on the wall clock **before** the mint read
`now₂` on the freshness clock F. Anything between (the session-slot lock, then core `-N`'s chain resolution) let the
token outlive its entry by that much: `c9_dead_entry_keeps_ttl_not_expiry` failed in two gate passes of four, and the
row printed a pointer, not the value. **Read the bound after the applying clock read, on the same clock**, so
`now₂ + (E − now₁) ≤ E` holds by `now₂ ≤ now₁`. **Gate:** `TestC9TokenNeverOutlivesItsLiveEntry`, which runs the row
under an F that advances 3 ms on every read, so the race fires every run (red with the old order). Second instance of
the shape → discipline.

## 2026-12-11 — a rule about an inbound request holds on both roads that serve one: the serve loop and the dialer-side reader (candidate)

**Symptom.** NETWORK `close` drained a session go had dialed, and the other end's request still running on it was
cut: `connection_broken`, not a `200`. The drain sent `CLOSE` at once.

**Cause.** go serves inbound requests on two loops: the accepting end's serve loop (`connection.go`, after the
handshake) and the **dialer-side reader**, which serves what the other end sends back over a connection this peer
dialed (§6.11 reentry). §4.0 *Close* was built on the first only. The dialer side neither refused `503
session_closing` while draining nor counted what it admitted, so `BeginDrain` saw no requests in flight. Every drain
test had dialed *into* go.

**Rule.** When a rule says what happens to an arriving request, find **every loop that dispatches one**. Here that
is two loops, and each has its own admission point. Put the rule in one function that both call. The same shape
bit at §6.3: every road §6 names, three times; see the ratified line in `AGENTS.md`.

**Enforcement.** Both loops admit through `Connection.refuseWhileDraining`. It counts first and reads the drain flag
second, so a drain and an admission cannot miss each other. `TestClose_EndsTheSessionByCoreCloseAndSendsNoConnectClose`
drives the dialed side and goes red when the count is taken out of the reader.

## 2026-12-11 — an authored request carries a capability granted TO this peer by its target, or it is not sent (core -C row 68)

**Symptom.** Asked to pull from a validator identity that delivered no grant in `authenticate`, go sent its `fetch`
back over the accepted session carrying the token **go had minted for that identity**. A conformant far end refuses it
(`grantee ≠ author`). The comment on `selectOutboundCapability` said this case "fails closed today"; that was only true
at the far end.

**Cause.** `Connection.selectOutboundCapability` falls back to the in-memory session cap. On a dialed connection that is
the cap the other end granted us. On an **accepted** connection it is the one we granted them.

**Rule.** The capability on an authored request is one this peer holds from its target, normally the grant the target
delivered at the handshake (§1.4 PD-2, §4.4). When none is held, the send is refused at this peer, `403
capability_denied`, before anything is written, never as a transport code, and the connection is left alone.

**Enforcement.** `grantedTo` gates both fallback slots. `errNoHeldCapability` is answered by `noHeldCapability`
(`core/peer/remote.go`). Tests: `TestAnAcceptorCarriesOnlyACapabilityItHoldsFromTheDialer` (red with either change
undone), and the validator row `an_ambient_send_carries_the_grant_its_target_delivered`. Not in `AGENTS.md`: it is at
its 30 KiB cap.

## A walk that swallows its errors turns every caller's error check into a no-op (HOST-FILESYSTEM Am. 7 18.5, 2026-12-14; 2026-12-19 twice) — RATIFIED, three bites

**What happened.** go's review told arch that `rescan()` discards its walk's error (`_ = watchedWalk(…)`), and arch
wrote the rule "a walk that fails anywhere unbinds nothing" on that evidence. Fixing the `_ =` would have changed
nothing: `watchedWalk` itself returned nil for every error `filepath.WalkDir` handed it, an unreadable directory and
a missing root included. Every caller's `if err != nil` was dead code. Under Am. 6's rescan-unbind, `chmod 000` on
one subdirectory would have unbound everything beneath it, on every replica, through 18.3's reverse delete.

**The rule.** A decision to REMOVE (unbind, delete, revoke) on the strength of an enumeration needs proof the
enumeration was whole, so a helper that walks reports "incomplete" distinctly from "found nothing". It may go on
past what it cannot read, since watching and binding only add, but it never returns nil for a walk it did not finish.
A vanished entry is not incomplete. When you find a swallowed error at a call site, read the callee before you write
up the finding: the site may be the smaller half.

**Gate:** `TestWatchedWalk_AnIncompleteWalkSaysSo` (`ext/hostfilesystem`). The Am. 6 build consumes `walkIncomplete`.

**Second and third bites, two shapes (2026-12-19, EXTENSION-REVISION 4.0's sweep): an unknown answered as a "no".**
- *A bound that met a boundary.* A version's generation bounds the descent walk. Once generations tolerated a parent
  not held (counting it as no parent, so a merge over a shallow history can complete), the walk pruned on that cut
  generation. A descent *through* a version not held then answered "does not descend" with no error, where it had
  failed as shallow history before. Nothing downstream could tell a known "no" from an unknown one. Rule: a bound
  computed across what is not held is never a pruning bound. Since per-file Am. 14 (§23.2) the descent test has
  three answers (`pfWalk.descent`): a line ending at a version whose parents are not all held ends with *no* only
  where the target descends from that version through held versions, the walk goes on through the held parents, and
  an unanswered test is never *no*. Gates: `TestPerFile_ADescentThroughAVersionNotHeldIsUnknown`
  (`mut_shallowparentnone`), `TestPerFile_ADescentFoundPastAnUnansweredLineIsYes`.
- *A boundary read as a write* (fourth shape, go `cfa1daf7`, ruled unsound by arch -20-a). To let a merge over a
  shallow history complete, the per-path base took a boundary's binding as its write. Below a boundary the writes to
  a path are one or several, and the walk cannot know which: a sync merge field-merging two writes leaves no record,
  so the boundary binds the result and wrote nothing. A base of two leaves the path open, so the guess resolved what
  a deep peer leaves open, and two peers minted two versions. Rule (§23.2): a walk never asks whether a boundary
  writes a path. It answers in three cases only, and the third (a base at one writing boundary) is kept only where
  it leaves the path open, as a base of several would. Gates: `TestPerFile_RevShallowBaseAtABoundary`
  (`mut_shallowboundarybase`), wire `rev_shallow_base_at_a_boundary_is_no_answer`.
- *A registration that drops its error.* `Handler.RegisterTypes` calls `ReflectType` and discards the error. A type
  whose shape cannot be reflected (a nested struct with no registered type) is simply not installed, and nothing
  says so. Only a wire row asking for the type saw it. Gate: `TestRegisterTypes_TheConflictRecordIsFourPointZeros`
  (`ext/revision`), the conflict record only. **Not swept:** every handler's `RegisterTypes` drops these errors the
  same way, and a check over all of them is owed.

- *A handler not served read as one that returned none* (fifth shape, go `0deee97a` G-20c-1, declined by arch -20-d as
  per-file §23.7). §5.1's own resolution tries entries "until one decides". go and rust both tried the next entry after
  a handler the peer does not serve, and go's wire arm depended on that, because its validator serves no handler. A
  peer without the handler knows nothing of what the handler would decide. Falling through writes a later entry's
  resolution where a peer serving it writes the handler's, so two automatic writes reach the person as a conflict.
  Rule: only a well-formed `resolved: false` hands the path on. Not served, an error, a refusal or an unusable answer
  ends the cascade and writes nothing (go's G-20d-1 reading). Gates: `TestDispatchMergeHandler_OnlyAnAnsweredNoneHandsThePathOn`,
  the unserved arms of `TestPerFile_RevOwnResolutionWhichConfig` (`mut_ownunservednone`), wire
  `rev_pf_own_resolution_which_config`. **The lesson is in when it happened:** this entry was written the session
  before, and go then stated a reading of the same shape in the same packet. It was framed as a test convenience
  (*"the validator cannot host a handler"*). **When a row needs a reading to be drivable, test that reading against
  this entry before stating it.**

**Five bites in five shapes: this is a discipline, not a candidate.** An operation that cannot finish its question
reports that distinctly. It never returns the answer that finishing would have given in the common case.


## A content-addressed result is computed from what names it, and nothing else (2026-12-16, the per-file spike)

Three defects in one spike, each the same shape: the minted bytes depended on something the version does not name.

A fourth, in a condition rather than in bytes (go `cfa1daf7`, 2026-12-19; arch -20-a): a boundary was stood on only
where *every version the walk read* descended from it. What a walk reads is what a kernel happens to load (`w.ents`),
so the answer depended on the walk's order and caching, never only on the history. A cross-peer answer is a function
of the history: a condition that reads "what this walk touched" is the same defect as bytes that read the heads.

- **The merge read the heads; the version names the cover.** go's first sync merge computed the state from the two
  heads it was asked to merge, and minted `{root, parents: cover}`. A checking peer recomputes from the parents, which
  are the cover. Where the two inputs disagree (a kept copy both heads display), every other peer refused the version
  `409 derived_mismatch` and the mesh never reached one head (S5/3 10/10). **The §9.2 check caught it the first run**;
  that is what the check is for. Fixed by computing over the cover (`syncMerge`, `heads = out.cover`).
- **A trie bound the deletion marker without holding it.** A peer that had never deleted anything bound the marker's
  hash in a merged trie; the next peer's fetch walked it and got `incomplete_walk`, forever. `putMarker` before any
  `TriePutAll` that binds it. (`emitDeletionMarkers` always did this; a new trie writer has to.)
- **Absence in the target is not deletion, and a display is not a write.** The transcription preserves a path the
  local trie binds and the target does not (in-flight writes). Under per-file, such a path is a display that ended (a
  kept copy, a record), and each peer kept whichever ones it had shown: same head, different live folders (K3).
  Under per-file the transcription unbinds it, conditionally on live still holding the old value.

**Check:** the harness's `liveVsRoot` names every path where a peer's live folder differs from its head's trie; K3
prints it. A live tree that is not its head's trie is a transcription that left something behind.

**And the authority half:** the writer rule (§4: a write to a conflict unit drops its record) was first done by
`removeLive` under REVISION's own grant, and refused `own_code_write_denied`, correctly: REVISION's grant covers no
binding in the prefix. The removal is part of the writer's write, so it carries that write's author and capability
(`fireHeld`'s `trigger`). Routed to arch to confirm (go -16-i).

## A head replaced by a version that does not descend from it breaks every site that places a version by ancestry — and a fallback that answers without an error hides it (2026-12-16, per-file DRAFT 5 §12.4; second and third bites 2026-12-17) — RATIFIED

A version whose parents are its cover (a 3.20 §21 cross-link; a per-file derived version) is no ancestor of the one
that replaces it: `{A, B}` then `{A, B, C}`. Everything in REVISION that compares a version with a head, or names one
as a position, assumed the new head descends from the old. Three sites, each failing differently:

- **`fetch-entities` admission** refuses the old head's root (`404 snapshot_not_found`) to a follower that read it a
  moment earlier: loud, and found first (G-16j-4). Fixed at go under the spike by computing a derived tree at receipt
  (`receiveDerived`), never fetching it.
- **`since`** that the responder cannot place is dropped by H-15, and the walk serves the whole history. **No error,
  so nothing reported it, under landed 3.21 too:** S8 dropped 24–33% of its `since`s, and those pulls carried 73–83%
  of every version served. It was found only by counting (`fetchObserved`, `-tags fetchcount`), when arch asked for
  the number before the fix (go -16-k). Fixed under the spike by a `since` list, the pointer's cover.
- **The relationship** answers `diverged` where one head covers the other; push refuses, and pulling first re-mints
  the same version. Read, not run (go's push is 501).

**The habit:** when a fallback replaces a refusal (a watermark dropped, a cache missed, a default taken), give it a
counter before you trust the build, and read the counter on a real many-peer run. "Not a fault, the walk runs as if
none were given" is true of one request and says nothing about how often. **And** when a new kind of version can
replace a head without descending from it, enumerate every ancestry read by subject (§12.4's table), not by waiting
for a run to hit the next one.

**Check:** `TestPerFile_RevSinceIsACover`, `TestPerFile_RevPullRacesGoingIn`, `TestPerFile_RevPushOverADerivedHead`
(spike), each red under its `mut_pf*` tag. The 3.21 cross-link case: `TestFollowingAm15_RevSinceIsUnder` and
`…RevRelationshipIsUnder` (default build, FOLLOWING §26), red under `mut_sinceone` / `mut_relancestry`.

**Second bite, another site (2026-12-17): admission.** A pull computes derived head D1 and binds its remote reference
to it; a concurrent pull rebinds the reference to D2, which does not descend from D1; the first pull's merge then finds
D1 reachable from no reference and re-asks whether its trie was supplied. The computed nodes never were. The merge
refused its own head `404 version_not_found` about 110 times a many-peer run, each retried by the next follow, so
every claim passed. 3.21 has the same road without set-nodes: the transfer skipped fetching a node the principal could
read at T1, a reference moved, and the merge's re-check at T2 refused it (1–4 a run). Fixed: what a transfer admitted
(supplied, computed, or readable when it checked) is what its merge admits (`supplyTree`, `tr.readable`).
**Third bite: the harness.** K4 placed the writer's "version after the put" — a head read after the put, which a
merge in between makes a derived version — by ancestry: a false red, 8 pairs in 87 loaded S5/5 runs (arch -17-a lead
2). And K5's supersession read only the entity the parent *showed*, so a resolution that closed a conflict naming
the write counted it lost.

**The rule (ratified):** a cross-link or derived version is a name for a set. **Every question that places a version
in history — admission, `since`, the relationship, a walk's stop, a harness claim — answers it by the content versions
under it (`contentUnder`), never by ancestry.** Enumerating sites by hand missed some three times (arch twice, go's
harness once). **Gate:** `TestEveryParentReaderIsClassified` — every function in `ext/revision` that reads a
version's parents is listed with why it is right about set-nodes; a new one fails until classified.

**And the fallback half, second shape:** a failure retried by the next cycle is a fallback too. The harness claim
`silent` fails a run when any peer bound a lost-error marker (an error a dispatch had no caller to hand to); red under
`mut_admitrecheck`. Its first version listed the absolute path and read nothing — the markers are peer-relative — so
it reported clean while switched off: read both spellings, and prove the claim red before trusting its green.

## A sync that passes one file at a time proves nothing about a burst (disk-sync bulk, 2026-12-20) — ANTI-PATTERN, first bite

disk-sync's seven one-file legs passed 7/7. The same pull with 300 files at once (`BULK=1 ./scripts/test-disk-sync.sh`)
found three silent defects, none visible one file at a time:

- **A bounded, non-blocking fan-out loses events, and a consumer whose effect cannot be re-derived loses data with
  them.** The reverse write's sink held 256; a pull binds a file in about two events; 137 of 300 files never reached
  the disk, logged only under debug. A bigger buffer moves the cliff; it does not remove it. **The tell:** a channel
  sized by a constant, a `select { case sink <- e: default: drop }`, and a consumer that cannot rebuild what it missed
  (here: §16.1 admits bytes for the writer the *event* names). Fix both halves, or route the half you cannot fix.
- **A persisted record rewritten whole at every change is O(N²) under a burst.** One disk-state record carried every
  pending write; 300 files stored 10 MB, and history kept every copy. One record per item.
- **An OS event for a directory names no file under it.** A directory renamed out of a watched root is one inotify
  event; unbinding that one path left every file beneath it bound. Rust had the same defect.

**The rule:** a sync, a watcher or a reverse write is not measured until it has carried hundreds of changes in one
burst, a directory moved as a unit, and a tool that rewrites its own files (`git`). Gates:
`TestPending_EachWriteIsItsOwnRecordAndTheCostIsLinear`, `dir_moved_out_test.go`,
`TestHFS18_ADirectoryLeftEmptyByARemoteDeletionGoesWithIt`; the sink loss is routed (arch G-20j-1).
