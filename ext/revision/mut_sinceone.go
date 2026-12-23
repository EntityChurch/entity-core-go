//go:build mut_sinceone

package revision

// REV-SINCE-IS-UNDER's mutation (FOLLOWING §26.4) in any build: a pull
// passes its remote pointer alone as `since`.
func init() { mutSinceOne = true }
