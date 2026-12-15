// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// statObjectID is the unix object identity (st_dev, st_ino) of a stat result.
func statObjectID(st *unix.Stat_t) ObjectId {
	return ObjectId{
		Kind:   "unix",
		Device: strconv.FormatUint(deviceNumber(st), 10),
		Inode:  strconv.FormatUint(uint64(st.Ino), 10),
	}
}
