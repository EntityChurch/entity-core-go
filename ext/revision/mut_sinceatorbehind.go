//go:build mut_sinceatorbehind

package revision

// REV-SINCE-BEHIND's mutation (FOLLOWING §28.4): `since` read by at or behind.
func init() { mutSinceAtOrBehind = true }
