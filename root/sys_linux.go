// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package root

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// traverseDirFlags opens an intermediate directory as a search-only O_PATH
// handle: directory-only and no-follow, and usable as an openat directory
// with search permission alone.
const traverseDirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// detectFsType classifies the filesystem fd is on from its statfs magic.
func detectFsType(fd int) fsType {
	var st unix.Statfs_t
	if fstatfs(fd, &st) != nil {
		return unknownFsType()
	}
	return fsTypeFromLinuxMagic(uint64(st.Type), func() (string, bool) { return fuseMountType(fd) })
}

// fsTypeBelowOS reuses one FUSE lookup: a FUSE child on the same device as a
// parent already classified from the FUSE magic is on the same FUSE
// superblock, so the mountinfo lookup is not repeated for every component.
func fsTypeBelowOS(parent ObjectId, parentType fsType, child ObjectId, childFd int) fsType {
	var st unix.Statfs_t
	if fstatfs(childFd, &st) != nil {
		return unknownFsType()
	}
	magic := uint64(st.Type)
	if magic == linuxFuseSuperMagic && parent.Device == child.Device && parentType.fuse {
		return parentType
	}
	return fsTypeFromLinuxMagic(magic, func() (string, bool) { return fuseMountType(childFd) })
}

// mountinfoMaxBytes is the largest mountinfo read when telling virtiofs apart
// from other FUSE mounts.
const mountinfoMaxBytes = 16 * 1024 * 1024

// procSuperMagic is the procfs statfs magic.
const procSuperMagic = 0x9fa0

// fuseMountType is the mountinfo type of the mount holding fd, keyed by the
// mount ID read from fd. It fails (and the mount is refused as FUSE) if the ID
// is unavailable, the file is not procfs, it cannot be read within the bound,
// or no line has that ID.
func fuseMountType(fd int) (string, bool) {
	mountID, ok := queryFdMountID(fd)
	if !ok {
		return "", false
	}
	infoFd, err := openat(unix.AT_FDCWD, "/proc/self/mountinfo", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false
	}
	var st unix.Statfs_t
	if fstatfs(infoFd, &st) != nil || uint64(st.Type) != procSuperMagic {
		_ = unix.Close(infoFd)
		return "", false
	}
	info := os.NewFile(uintptr(infoFd), "mountinfo")
	defer func() { _ = info.Close() }()
	text, err := io.ReadAll(io.LimitReader(info, mountinfoMaxBytes+1))
	if err != nil || len(text) > mountinfoMaxBytes {
		return "", false
	}
	return mountinfoFsType(text, mountID)
}

// queryFdMountID is the mount ID of the mount holding fd, from statx.
func queryFdMountID(fd int) (uint64, bool) {
	var stx unix.Statx_t
	for {
		err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stx)
		if err == unix.EINTR {
			continue
		}
		if err != nil || stx.Mask&unix.STATX_MNT_ID == 0 {
			return 0, false
		}
		return stx.Mnt_id, true
	}
}

func fstatfs(fd int, st *unix.Statfs_t) error {
	for {
		if err := unix.Fstatfs(fd, st); err != unix.EINTR {
			return err
		}
	}
}

// direntNameLen is the length of the NUL-terminated name of a getdents64
// record.
func direntNameLen(rec []byte) (int, bool) {
	for i, c := range rec[direntNameOff:] {
		if c == 0 {
			return i, true
		}
	}
	return 0, false
}

// heldPathLeaf is not available on Linux: the stored spelling of a directory
// comes from its parent's listing.
func heldPathLeaf(int) ([]byte, bool) { return nil, false }

// openEntryProbe opens a directory entry on another device (a mount point or
// a file mount) to read its filesystem type: an O_PATH no-follow handle,
// which grants no data access and opens no device or FIFO.
func openEntryProbe(dirFd int, name string, _ fileType) (int, bool) {
	fd, err := openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	return fd, err == nil
}
