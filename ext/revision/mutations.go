package revision

// Known-bad mutations the many-peer scenario set runs under to report a
// claim's red rate (arch REQUIREMENTS-2026-12-15-a §3). Each is set only by
// a file built under its tag; in every other build both are false.
//
//	-tags mut_pairmint   two heads with one root go in by a cross-link of
//	                     the two heads themselves (the storm, B-568)
//	-tags mut_oneparent  a merge's version keeps only its local parent
var (
	mutPairMint  bool
	mutOneParent bool
)
