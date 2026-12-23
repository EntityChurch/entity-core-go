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
var (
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

	mutPairMint     bool
	mutOneParent    bool
	mutVersionRank  bool
	mutSmallestBase bool
	mutBindLow      bool
	mutInnerResult  bool
	mutInnerDecides bool
	mutInnerBase    bool
	// mutKeepBothMarker: keep-both ranks a deletion marker (§24.4's mutation).
	mutKeepBothMarker bool
)
