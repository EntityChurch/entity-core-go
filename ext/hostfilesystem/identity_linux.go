//go:build linux

package hostfilesystem

import (
	"fmt"
	"syscall"
)

// rootIdentity is HOST-FILESYSTEM Am. 7 18.1's identity on Linux: statfs's
// f_fsid with the root directory's inode number. The same after the same
// file system is mounted again; different for a mount point with nothing
// mounted on it (the parent file system's fsid) and for a directory created
// at the old name (a new inode).
func rootIdentity(dir string) (string, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return "", err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("linux:fsid=%x.%x:ino=%d", uint32(fs.Fsid.X__val[0]), uint32(fs.Fsid.X__val[1]), st.Ino), nil
}
