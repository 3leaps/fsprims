// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package root

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unsafe"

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

// direntNameLen is d_namlen of a dirent record.
func direntNameLen(rec []byte) (int, bool) {
	off := int(unsafe.Offsetof(unix.Dirent{}.Namlen))
	if len(rec) < off+2 {
		return 0, false
	}
	return int(binary.NativeEndian.Uint16(rec[off:])), true
}

// getpathWords is a MAXPATHLEN (1024-byte) F_GETPATH buffer, as 8-byte words.
const getpathWords = 1024 / 8

// heldPathLeaf is the last component of the path F_GETPATH reports for fd,
// which carries the stored name of the object the descriptor holds.
func heldPathLeaf(fd int) ([]byte, bool) {
	words := new([getpathWords]uint64)
	// The kernel writes at most MAXPATHLEN bytes, the size of words. The
	// buffer is passed through the pointer-typed fcntl wrapper so it stays
	// live and in place for the call; its type is never read.
	for {
		err := unix.FcntlFstore(uintptr(fd), unix.F_GETPATH, (*unix.Fstore_t)(unsafe.Pointer(words)))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, false
		}
		break
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(words)), 8*getpathWords)
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	leaf := raw[bytes.LastIndexByte(raw, '/')+1:]
	return append([]byte(nil), leaf...), true
}

// openEntryProbe opens a directory entry on another device to read its
// filesystem type: a directory with traverseDirFlags (search only, no
// follow). macOS has no file mounts, so any other kind is not probed.
func openEntryProbe(dirFd int, name string, ft fileType) (int, bool) {
	if ft != typeDirectory {
		return -1, false
	}
	fd, err := openat(dirFd, name, traverseDirFlags, 0)
	return fd, err == nil
}
