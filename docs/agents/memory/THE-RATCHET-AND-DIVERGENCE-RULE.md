# The Ratchet And Divergence Rule

How the methodology's ratchet and the cross-impl divergence rule actually play out in this repo — worked examples behind the terse statements in AGENTS.md.

_Moved verbatim from `AGENTS.md` during the 2026-09 memory split; content unchanged. Find an entry by its symptom._

---

## The divergence rule and the close-out ratchet, in practice

  > **The smell rides a ROUTED recommendation too, not just a fix — a lone seat matching a spec
  > MUST outranks a cohort emitting a convenience (earned 2026-09-04, B2; arch ruled against go).**
  > go correctly flagged B2 (`unsupported_mode`@501) as a genuine spec-vs-spec ruling and did not
  > converge it — but the *recommendation* attached to the route weighted the 2-1 cohort ("go's
  > §9.1 reading, matching rust"). arch ruled py's way: the corpus MUST (`EXTENSION-REGISTRY`
  > §6a.9.2 deliberately pins `unsupported_mode`) governs; a census of what peers emit cannot tell
  > you what the corpus mandates (arch AP-22). **Enforcement: before recommending a reading on a
  > routed spec-vs-spec, grep the corpus for the spelling the spec MANDATES (`[MUST]`, "pinned",
  > "MUST NOT fall back") — and if a lone seat holds that spelling against the majority, its
  > position is the default recommendation, not the cohort's.** No new discipline (the divergence
  > rule reaches the recommendation, not only the fix); recorded because the routing was right and
  > the recommendation was still wrong, which the "do not vote" framing did not obviously cover.
  > Sibling win the same cycle, worth the pair: arch's *prose* worklist ("go's 4 local-files
  > `storage_error` sites → `io_error`") contradicted arch's own just-landed line 836 (a tree bind
  > is `storage_error` anywhere); the 4 sites are `hctx.TreeSet` binds, so go verified against the
  > spec TEXT, kept `storage_error`, and routed the discrepancy rather than implementing the prose.
  > **When a routing packet's prose and the landed spec text diverge, implement the text and route
  > the prose** — the same "a newly-landed clause contradicting a prior ruling is a spec-issue to
  > route" discipline, now covering an arch *claim about our tree* that the spec text refutes.

**The close-out ratchet does not owe a NEW rule every time — reaching for one is itself the
anti-pattern** (earned 2026-08-16 by an audit of this session's own ratchets). The E-1 close-out
minted a "path helper must reference the owner's exported path function" invariant from
`encTierCCertPath` restating a literal. Traced (A1): the literal was byte-identical to
`identity.PublicCertPath`, it never diverged, no peer corrected it, and it only re-stated §8.4.2 /
D12 one layer down — **no bite, so below even the anti-pattern floor** ("bit us once"). It was sought
out to satisfy the ritual that a feature ends with a ratchet, and it diluted the load-bearing
protocol-invariants list; removed. The rule this earns: **a close-out whose feature only re-applied
existing disciplines closes out by recording that ("no new discipline earned"), not by minting a
novel one.** Enforcement: every ratchet addition names its bite — the incident, the peer correction,
or the `(file, commit)` where it manifested; an addition that can only cite "noticed while
implementing" is a candidate at most, and usually already covered. Audit ratchet additions against
the promotion ladder, not against the calendar.


## A surface that keeps breaking is a design question, not a longer list (candidate, 2026-11-11)

**Symptom:** each round on one surface closes its holes honestly and the next round finds new ones; fixes open holes;
packets keep announcing *the last cut*; the code grows faster than the feature. **Every step feels like the ratchet
working**, because every step is a real root cause promoted into a real rule.

**What happened:** IDENTITY/QUORUM/ATTESTATION, 10-06 → 11-10. `ext/identity` went 3,097 → 11,172 lines in 13 days;
cuts A–H found 1–3 new holes each, and the rate never fell; four packets in a row said *last cut*; at least four rounds
found a hole in an earlier fix. The first unambiguous signal was 11-02 (a fix opened a hole). go named the class, gated
it, and moved on. On 11-11 arch ruled that the middle layer was cut along the wrong line (key-linked search, no single
fold) and that the remedy is a redesign, not more patches. go's record had no comparison with the core's own hash-linked
walker and no outside analogue (X.509 path building, KERI) in the whole period.
`docs/reviews/2026-11-11-g-why-the-identity-cluster-became-a-treadmill.md` is the account.

**Why nothing fired:** the Foundation Audit (`METHODOLOGY.md` §7.3) triggers *before* design, and §7.4 has no audit →
foundation switch. The promotion ladder's top rung is one more implementation rule. And go's own posture
(*implement now, do not ask*; *building is not reviewing*) stops go judging the design without handing that job to
anyone.

**The rule, until a gate exists:** when one surface has had **a second hole in a fix**, or **three consecutive rounds
each finding a new hole**, the next packet on it carries a `## Foundation question`. That section covers three things:
the holes by class; which core mechanism already answers the same question, and why it isn't reused; and the nearest
outside analogue. Ask it. Do not answer it alone: the decision belongs to the spec's owners. It is cheap, and it usually
answers *no* (the 08-19 registry and 09-03 §3.3 audits asked it and got *no*).

**Ladder:** second bite in a different shape (the first was core rev 7–12's seam rule, 10-09 → 10-11), so it qualifies
for ratification. **There is no enforcement point yet, so it is not claimed as a discipline.** The proposed gate is two
packet header lines (`**Surface:**`, `**Fixes-hole-from:**`) plus a hygiene test that trips on the thresholds above and
fails closed on a missing `Surface:`, an unresolvable stem, or zero packets parsed. Replayed on the record, it trips on
11-02. The header lines belong in `AGENTS-STANDARD.md` and the switch in `METHODOLOGY.md` §7.4, so both wait on meta
(routed in `ROUTING-2026-11-11-a-entity-system-architecture-entity-core-keystone-go-s-review-the-diagnosis-holds-the-log-is-the-right-primitive-and-section-3-owes-three-rules` §4).
