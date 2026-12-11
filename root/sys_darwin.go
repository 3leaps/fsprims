// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package root

import (
	"strings"

	"golang.org/x/sys/unix"
)

// traverseDirFlags opens an intermediate directory with O_EXEC|O_DIRECTORY
// (O_SEARCH): directory-only and no-follow, and usable as an openat directory
// with search permission alone.
const traverseDirFlags = unix.O_EXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// detectFsType classifies the filesystem fd is on from f_fstypename and the
// MNT_LOCAL flag.
func detectFsType(fd int) fsType {
	var st unix.Statfs_t
	if fstatfs(fd, &st) != nil {
		return unknownFsType()
	}
	var name strings.Builder
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		name.WriteRune(rune(c))
	}
	return fsTypeFromDarwin(name.String(), st.Flags&unix.MNT_LOCAL != 0)
}

func fsTypeBelowOS(_ ObjectId, _ fsType, _ ObjectId, childFd int) fsType {
	return detectFsType(childFd)
}

func fstatfs(fd int, st *unix.Statfs_t) error {
	for {
		if err := unix.Fstatfs(fd, st); err != unix.EINTR {
			return err
		}
	}
}
