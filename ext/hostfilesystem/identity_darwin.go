//go:build darwin

package hostfilesystem

import (
	"fmt"
	"syscall"
)

// rootIdentity is HOST-FILESYSTEM Am. 7 18.1's identity on macOS: f_fsid
// with the root directory's inode number.
func rootIdentity(dir string) (string, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return "", err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("darwin:fsid=%x.%x:ino=%d", uint32(fs.Fsid.Val[0]), uint32(fs.Fsid.Val[1]), st.Ino), nil
}
