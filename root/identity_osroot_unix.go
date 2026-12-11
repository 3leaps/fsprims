// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix && !linux && !darwin

package root

import (
	"os"
	"strconv"
	"syscall"
)

const platformNoFollowFlag = syscall.O_NOFOLLOW

func normalizePlatformLinkTarget(target string) string {
	return target
}

func objectIDFromFile(_ *os.File, fi os.FileInfo) (ObjectId, *Error) {
	return unixObjectID(fi)
}

func objectIDFromRoot(_ *os.Root, fi os.FileInfo) (ObjectId, *Error) {
	return unixObjectID(fi)
}

func unixObjectID(fi os.FileInfo) (ObjectId, *Error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return ObjectId{}, newError(ErrIo, "missing syscall.Stat_t on unix FileInfo")
	}
	return ObjectId{
		Kind:   "unix",
		Device: strconv.FormatUint(uint64(st.Dev), 10),
		Inode:  strconv.FormatUint(uint64(st.Ino), 10),
	}, nil
}
