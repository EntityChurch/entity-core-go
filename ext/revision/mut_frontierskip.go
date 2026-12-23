//go:build mut_frontierskip

package revision

// REV-FRONTIER-BEHIND-SINCE's mutation (FOLLOWING §28.4): a listed version
// behind `since` is skipped.
func init() { mutFrontierSkip = true }
