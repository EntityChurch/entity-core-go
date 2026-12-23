//go:build !(spike_perfile || fetchcount || srcdigest)

package revision

// CompiledSourceDigest is empty in a build that does not embed its sources:
// a run that logs it says the compiled code is not recorded, never that it
// matches (add -tags srcdigest to record it).
func CompiledSourceDigest() string { return "" }
