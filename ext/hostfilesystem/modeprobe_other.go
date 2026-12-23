//go:build !unix

package hostfilesystem

import "os"

func deviceOf(os.FileInfo) (uint64, bool) { return 0, false }
