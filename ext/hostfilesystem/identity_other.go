//go:build !linux && !darwin

package hostfilesystem

// rootIdentity: go reads no stable directory identity on this platform yet
// (Windows' volume serial and file ID are 18.1's informative choice). 18.1
// MAY write a marker file instead; go does not, so a root here records no
// identity and only the mass-unbind hold (18.2) guards it.
func rootIdentity(dir string) (string, error) { return "", errNoIdentity }
