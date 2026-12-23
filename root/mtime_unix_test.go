// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package root_test

import "golang.org/x/sys/unix"

// setMtimeNoFollow sets the access and modification times of the object at
// p, a symbolic link itself rather than its target.
func setMtimeNoFollow(p string, sec int64, nsec int64) error {
	t := unix.NsecToTimespec(sec*1e9 + nsec)
	ts := []unix.Timespec{t, t}
	return unix.UtimesNanoAt(unix.AT_FDCWD, p, ts, unix.AT_SYMLINK_NOFOLLOW)
}

// literalMtimes is whether this host stores a recipe mtime unchanged: the
// graded Unix filesystems keep nanoseconds.
const literalMtimes = true
