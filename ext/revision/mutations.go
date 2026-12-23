package revision

// Known-bad mutations the many-peer scenario set runs under to report a
// claim's red rate (arch REQUIREMENTS-2026-12-15-a §3). Each is set only by
// a file built under its tag; in every other build each is false.
//
//	-tags mut_pairmint   two heads with one root go in by a cross-link of
//	                     the two heads themselves (the storm, B-568)
//	-tags mut_oneparent  a merge's version keeps only its local parent
//	-tags mut_versionrank   a merge chooses between two sides at a path by
//	                        version hash, as before FOLLOWING Am. 11 §22.3
//	-tags mut_smallestbase  a criss-cross merges against the smallest-hash
//	                        member of M, as before §22.4
//	-tags mut_innerresult  a virtual base binds the inner merge's whole
//	                       result (FOLLOWING Am. 12 §23.2, as ruled): `low`
//	                       at a conflict, `high` beside it under keep-both.
//	                       Not built: red at S5/5 (heads that never agree)
//	                       where §22.4's inner-base entity is green (go -16-d)
//	-tags mut_bindlow   a virtual base's inner merge binds `low` at a
//	                    conflict or keep-both and nothing beside it: go's
//	                    G-16a-1 repair, kept so its K5 red can be traced
//	                    and compared (arch -16-a A-16a-1)
//	-tags mut_innerdecides  a virtual base's inner merge runs the strategy,
//	                        field merge, deletion resolution and handler at
//	                        a path both members changed, and keeps a clean
//	                        resolution: §22.4 as built before FOLLOWING
//	                        Am. 13 §24.3
//	-tags mut_innerbase  a virtual base's inner merge binds the inner base's
//	                     entity at every path the members bind differently,
//	                     one-sided changes included (no clean take, §24.3)
//	-tags mut_keepbothmarker  keep-both ranks a deletion marker against an
//	                          edit by content hash, as before §24.4
//
// The per-file spike's (perfile.go), one per DRAFT 4 rule:
//
//	-tags mut_pfabsence      a path a writing version omits is read as a
//	                         delete (against per-file §10.5)
//	-tags mut_pfcover        an unbound state binds the marker where any
//	                         cover member binds the path, and nothing
//	                         otherwise: go's G-16i-2 as built (against
//	                         §10.6 and §11.5)
//	-tags mut_pfrecordwrite  a present record that differs from the base
//	                         state's is a write (§10.7 as DRAFT 3 wrote it,
//	                         against §11.2)
//	-tags mut_pfdisplaykept  a display the target no longer shows is kept,
//	                         as absence is not deletion (against §11.3)
//
// And one per DRAFT 5 rule (§12.5):
//
//	-tags mut_pfderivedfetch  a receiver fetches a derived version's tree
//	                          instead of computing it (against §12.4 site 1)
//	-tags mut_pfsinceone      a pull passes its remote pointer alone as
//	                          `since` (against §12.4 site 2)
//	-tags mut_pfrelancestry   the relationship by ancestry, never by cover
//	                          (against §12.4 site 3)
//	-tags mut_pfagreedread    a sync merge reads the frontier where every
//	                          cover member agrees (against §12.2)
//	-tags mut_pfwriterdrop    a writer whose live tree holds other bytes at a
//	                          record drops it (against §12.3's trap)
//	-tags mut_pfnoreread      a shallow follower refused its derived tree
//	                          does not re-read (against §12.4's retry)
//	-tags mut_pfleftoverkept  a writer keeps a record the live tree holds
//	                          where its parent binds the marker (against
//	                          §11.2: a leftover is in no version)
//	-tags mut_pfacceptnowrite the marker an accept binds under .conflicts/
//	                          is read as no write (against §11.2, §13.2)
//
// And one per DRAFT 10 pick rule (§18.3):
//
//	-tags mut_pfpick321       a pick that cannot decide answers 3.21's
//	                          *_with_conflicts word instead of undecided
//	                          (against 4.0 §4.4.15; the 3.21 path is gone, so
//	                          the mutation fakes its answer)
//	-tags mut_pfpickopenblind a pick reads an open conflict at a path it would
//	                          write as no decision, and closes it unasked
//	                          (against §18.3's second clause)
//	-tags mut_pfresolveendswrite resolve unbinds whatever the kept copy's
//	                          name binds, a person's edit included (against
//	                          §18.1: resolve ends displays, never a write)
//	-tags mut_pfresolveanyheld resolve admits any held entity, member of the
//	                          unit or not (against §18.1)
//	-tags mut_pfaskedfirst    an asked merge in sync or ahead is read before
//	                          the relationship (against §18.2)
//
// And one per DRAFT 8 rule (§15.5):
//
//	-tags mut_pfstalemember   a path the members bind differently is read
//	                          from the frontier, though every member holding
//	                          its whole frontier agrees (§12.2 as DRAFT 7,
//	                          against §15.1)
//	-tags mut_pfmarkeromit    a writing version binds no marker under
//	                          .conflicts/, for a unit it writes or carried
//	                          from its parent (against §15.2)
//	-tags mut_pfmarkerabsent  §12.3's check reads a marker and an absence
//	                          under .conflicts/ as one value (A-17d-2,
//	                          against §15.2)
//
// And FOLLOWING Am. 15 §26.4's two, in any build (the same switches as
// mut_pfsinceone and mut_pfrelancestry):
//
//	-tags mut_sinceone        a pull passes its remote pointer alone as
//	                          `since` (REV-SINCE-IS-UNDER)
//	-tags mut_relancestry     the relationship by ancestry, never by the
//	                          content versions under each head
//	                          (REV-RELATIONSHIP-IS-UNDER)
//
// And one per DRAFT 6 rule (§13.5):
//
//	-tags mut_pfheadfirst     a receiver computes derived versions head
//	                          first (against §13.1's order)
//	-tags mut_pfmissabsent    a read the walk cannot make is read as absent
//	                          (against §13.1: no record, the default rule)
//
// And go's own (go -17-a):
//
//	-tags mut_applyrw         an apply binds a path it read by a plain write,
//	                          not one conditional on the read (3.21
//	                          REV-APPLY-CONDITION-IS-ATOMIC)
//	-tags mut_admitrecheck    a pull's merge re-checks, against references
//	                          that may have moved, what its transfer admitted
//	                          as locally readable, and a derived tree it
//	                          computed is not supplied (the many-peer claim
//	                          `silent`: its own head refused 404)
//
// And FOLLOWING Am. 16 §28.4's three (arch -17-d A-17d-1):
//
//	-tags mut_sinceatorbehind  fetch's `since` read by §3.4's at or behind:
//	                           a cross-link whose content versions are each
//	                           behind `since` is withheld (REV-SINCE-BEHIND)
//	-tags mut_frontierskip     a version listed in `frontier` that is behind
//	                           `since` is skipped (REV-FRONTIER-BEHIND-SINCE)
//	-tags mut_checkoutbind     checkout binds the target over a live write
//	                           (REV-CHECKOUT-LEAVES-A-LIVE-WRITE)
var (
	mutSinceAtOrBehind bool
	mutFrontierSkip    bool
	mutCheckoutBind    bool

	mutPfHeadFirst    bool
	mutPfMissAbsent   bool
	mutAdmitRecheck   bool
	mutApplyRW        bool
	mutPfDerivedFetch bool
	mutSinceOne       bool
	mutPfRelAncestry  bool
	mutPfAgreedRead   bool
	mutPfWriterDrop   bool
	mutPfNoReread     bool

	mutPfAbsence     bool
	mutPfCover       bool
	mutPfRecordWrite bool
	mutPfDisplayKept bool

	mutPfStaleMember  bool
	mutPfMarkerOmit   bool
	mutPfMarkerAbsent bool
	// mut_pftrustcachedbase: baseRoot returns a cached base root its
	// walk's store does not hold, so a version refused once fails its next
	// check's walk instead of being refused again.
	mutPfTrustCachedBase bool
	// mut_pffailedcheckpasses: checkGoingIn reads a walk that failed for
	// any reason but a shallow boundary as a pass (go until disk-sync found
	// a refused version let in by the next pull).
	mutPfFailedCheckPasses bool
	mutPfAskedIgnored      bool // §5: a per-call value read as no value (the spike before it)

	mutPfWordInherited      bool // DRAFT 9 §16.1: the answer counts a conflict every member already records
	mutPfDryRun321          bool // §4.4.4: a dry run answers would_merge without the merge's own test, as 3.21's did
	mutPfAskedTwoOnly       bool // §5: a one-member cover decides nothing (go before rust -18-a)
	mutPfResolveRetired     bool // §4.4.5: resolve and status read the retired peer-local store, which holds nothing
	mutPfLeftoverKept       bool // §11.2: a writer keeps a record the live tree holds where its parent binds the marker
	mutPfAcceptNoWrite      bool // §11.2/§13.2: the marker under .conflicts/ is no write, so an accept closes nothing where it goes in
	mutPfPick321            bool // §4.4.15: an undecided pick answers 3.21's *_with_conflicts word
	mutPfPickOpenBlind      bool // DRAFT 10 §18.3: an open conflict at a path a pick writes needs no decision
	mutPfPickCopyShape      bool // §18.1/§18.3: a pick skips every copy-shaped path, an edited copy too (py SA-PY-190)
	mutPfPickKeepsCopies    bool // §11.3/§18.3: a pick that closes a unit keeps its kept copies (rust PF-PICK-COPIES)
	mutPfResolveEndsWrite   bool // DRAFT 10 §18.1: resolve unbinds an edited kept copy
	mutPfResolveAnyHeld     bool // DRAFT 10 §18.1: resolve admits an entity outside the unit
	mutPfAskedFirst         bool // DRAFT 10 §18.2: an asked merge in sync or ahead decides
	mutPfUndecidedNamesAll  bool // DRAFT 11 §19.4: undecided names every path, readable or not
	mutPfPickMintsEmpty     bool // DRAFT 11 §19.5: a pick that writes no path still mints a version
	mutPfPickHistoryWalk    bool // DRAFT 11 §19.1: a path the head wrote since the ancestor needs a decision, by a history walk
	mutOwnCountsWrites      bool // §10.2: own resolution counts the frontier's writes, not its entities (go before rust R-18j-1)
	mutOwnCopiesMarked      bool // §11.3: own resolution binds the marker at kept copies, as go did before rust R-18j-2
	mutOwnHandlerOnly       bool // §9.3, §11.5: own resolution runs a handler only; a built-in entry and a deletion_resolution resolve nothing (go before rust -18-j)
	mutRemotePrefixResolved bool // 3.23 §4.4.6: the caller resolves prefix before sending it (§4.4.9's old pseudocode)
	mutCommitRecordsNone    bool // §11.2 `commit (records)`: a commit leaves the live tree's records as they were (go before arch -19-a A-19a-2)
	mutCommitRecordsAllow   bool // §9.5: a commit binds a record its caller may not put (py before 5acae4c)
	mutCommitRecordsKeep    bool // §12.3's writer's trap: a commit keeps a live record the version binds with other bytes
	mutAVRecordsInStep      bool // §20.2: auto-version keeps the live tree's records in step (go before arch -19-a A-19a-1)
	mutAskedCopiesMarked    bool // §11.3, §16.4: an asked merge binds the marker at a decided unit's kept copies instead of ending them (py P-19a-2)
	mutRuleRedecided        bool // 4.0 §3.6 step 2: .merge-rule re-decided under the rule it gave, its record skipped (go and rust before arch -19-h A-19h-3)

	mutBehindUnbounded  bool // A5: behind since expanded whole, as before the bound
	mutGenUncached      bool // A5: no generation kept between operations
	mutHistoryWhole     bool // A5: the puller's local history built whole, as before
	mutCheckedNoDurable bool // A5: §9.2's checked kept per process only, as before

	mutPairMint     bool
	mutOneParent    bool
	mutVersionRank  bool // §2.2: the display shows what the smallest version hash in the frontier binds
	mutSmallestBase bool
	mutBindLow      bool
	mutInnerResult  bool
	mutInnerDecides bool
	mutInnerBase    bool
	// mutKeepBothMarker: keep-both ranks a deletion marker (§24.4's mutation).
	mutKeepBothMarker bool
	// mutNothingInRecords: a merge with nothing coming in keeps the live
	// tree's records in step anyway (against 4.1 §2.2, §4.4.4).
	mutNothingInRecords bool
	// Per-file Am. 14 (§23.2, §23.3; arch -20-a A-20a-1..3), each a reading
	// some kernel built: mutShallowBoundaryBase keeps a field merge that
	// resolves over a boundary's binding read as the base (go cfa1daf7);
	// mutShallowParentNone reads a parent not held as no parent in the
	// descent test; mutShallowNoThird refuses the third case outright;
	// mutShallowMaximalSoft keeps both members where a descent between two
	// has no answer; mutShallowLargest names the largest candidate boundary.
	mutShallowBoundaryBase bool
	mutShallowParentNone   bool
	mutShallowNoThird      bool
	mutShallowMaximalSoft  bool
	mutShallowLargest      bool
	// mutOwnPathFirst: a peer's own resolution reads the per-path entry
	// before the per-type entries (against §5.1's Which configuration;
	// REV-OWN-RESOLUTION-WHICH-CONFIG).
	mutOwnPathFirst bool
	// mutOwnTypeStops: the first configured entry ends the cascade whether
	// or not it decides (go before Am. 14: §5.1's "until one decides").
	mutOwnTypeStops bool
	// mutOwnUnservedNone: a handler the peer does not serve is read as one
	// that returns none, and the next entry is tried (go and rust before
	// per-file Am. 14 §23.7; G-20c-1, declined).
	mutOwnUnservedNone bool
)
