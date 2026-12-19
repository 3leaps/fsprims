// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

import (
	"os"
	"time"
)

// setMtimeNoFollow sets the modification time of the object at p. A
// symbolic link's own time is left unchanged.
func setMtimeNoFollow(p string, sec int64, nsec int64) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	t := time.Unix(sec, nsec)
	return os.Chtimes(p, t, t)
}

// literalMtimes is whether this host stores a recipe mtime unchanged: NTFS
// keeps 100 ns ticks, so a nanosecond recipe value is rounded.
const literalMtimes = false
