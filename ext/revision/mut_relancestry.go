//go:build mut_relancestry

package revision

// REV-RELATIONSHIP-IS-UNDER's mutation (FOLLOWING §26.4) in any build: the
// relationship by ancestry, never by the content versions under each head.
func init() { mutPfRelAncestry = true }
