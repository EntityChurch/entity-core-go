# Engineering memory — entity-core-go

Durable, hard-won lessons that would otherwise be rediscovered the hard way. This is not a
status log and not a changelog: **no dates as structure, no session narration, superseded rather
than appended** (git holds the history). Each file is one part of the system; find an entry **by
the symptom you arrived with**.

These files were split out of `AGENTS.md` in the 2026-09 doc-standard cleanup — the content moved
verbatim, so an entry's provenance (dates, `earned/ratified/candidate`, cross-impl attribution) is
preserved as written. Read one **by trigger**, never all at once; `AGENTS.md` carries the terse
rule and points here for the worked example.

> **The rule that bounds this directory:** an entry that could become a test, a lint rule, a build
> assertion or a gate **SHOULD become one — and then it is deleted from here.** Memory is where a
> finding waits *while it is still only prose.*

| file | you are here because… |
|---|---|
| **`CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md`** | a `validate-complete.sh` run surprised you (a green exit that wasn't, a port collision, a posture FAIL), or you are about to write a new wire/oracle check and need it to discriminate; or a caller-side rule you just added fails a pass where the validator plays the other end; or you are removing a field that tests vary; or a bare run shows FAILs you are tempted to call posture; or a test's two arms answer alike (same content, same hash); or a sibling FAILs a row with `invalid_params`; or fixtures start getting `400 attestation_not_verified`; or a take-side row is green in-process and red on the wire (the keeper was never on the in-process path); or a gate peer timed out becoming ready (read its log for a panic first). |
| **`PROTOCOL-WIRE-INVARIANTS.md`** | you are touching the receive boundary, ECF/CBOR, hashing, paths, or the dispatch context — where a mistake is a silent hash mismatch or a blind gate, not a failing test; or a handler persists something while the request overlay (rev 7 R-1) makes it look already bound; or a response goes out unsigned and a `plain` caller times out; or you add a field to `types.ExecuteData` for an extension; or you are about to call a library signature verifier directly; or a writer must keep a signature before the binding that makes its statement reachable, or a retention needs its end event; or a keeper selects whose signatures to keep and the statement can bind before its quorum in the same write — or you are about to treat content-store presence as "arrived with this write"; or a sync hook judges a binding a multi-binding write makes, fail-closed (judge after the write, all of it, to agreement — `store.WriteScope`); or an arriving statement removes rather than grants (a revocation is never unbound on arrival, and its signature may not have been kept). |
| **`CAPABILITY-AUTHORIZATION.md`** | a `403` is wrong, a grant is silently widened or narrowed, or you are changing a scope matcher, exclude semantics, or the PD-2 outbound-authorization gate; or you are fixing a defect at the sites a ruling listed (F159: the list is a lower bound); or you are reviewing an ordered refusal list where a state read might come before authorization; or a quorum's signer set comes out wrong, or a verifier/resolver hook recurses (index presence is not validation; the bound lives in the `ctx`); or a handler binds a path it derived, or one handler composes another in-process (`TreeSet` refuses nothing); or a lifecycle event or a contacts anchor is judged by a quorum's own claim (DRAFT 15: a certified key never agreed; the reader's anchor decides); or a quorum's statement fails to verify where it should (a nil attesting-verifier index). |
| **`COMPUTE-ERROR-SEMANTICS.md`** | you are touching the compute evaluator or any of its error paths (`compute/error` has two in-language forms). |
| **`SPEC-READING-AND-CROSS-IMPL-ROUTING.md`** | you are about to claim something about a sibling implementation, go's own code, or the spec, route a finding, or converge an error code — the class of bug that is a plausible sentence nobody opened the tree to check. |
| **`PUBLISHED-SURFACE-CITATIONS.md`** | you are citing a commit in a file that ships publicly, or preparing a release cut (pointer vs receipt). |
| **`THE-RATCHET-AND-DIVERGENCE-RULE.md`** | you want the worked examples behind the methodology's ratchet and the cross-impl divergence rule as they play out here. |
