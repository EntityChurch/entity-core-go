package repos

// mutDirHead is the many-peer scenario set's known-bad K5 at S13 (arch
// REQUIREMENTS-2026-12-15-a §3): a directory committed as a child of the
// head, whatever its base (the behaviour REPOS Am. 8 §13e.1 replaces). Set
// only by mut_dirhead.go, under -tags mut_dirhead.
var mutDirHead bool
