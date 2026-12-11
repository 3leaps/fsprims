// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

// direntBufferBytes is the directory read buffer.
const direntBufferBytes = 32 * 1024

// Offsets of the dirent fields every engine reads; the name length is
// platform-specific (direntNameLen).
var (
	direntInoOff    = int(unsafe.Offsetof(unix.Dirent{}.Ino))
	direntReclenOff = int(unsafe.Offsetof(unix.Dirent{}.Reclen))
	direntTypeOff   = int(unsafe.Offsetof(unix.Dirent{}.Type))
	direntNameOff   = int(unsafe.Offsetof(unix.Dirent{}.Name))
)

// forEachDirent lists the directory held by dirFd from a private stream
// opened on "." relative to it (openDirStream), calling visit with each
// entry's raw name and the type the directory reports (typeUnknown when it
// reports none). "." and "..", and entries with inode 0 (an entry removed but
// still listed), are skipped. The first error, from the open, the read or
// visit, stops it.
func forEachDirent(dirFd int, visit func(name []byte, ft fileType) *Error) *Error {
	streamFd, err := openDirStream(dirFd)
	if err != nil {
		return mapErrno(err)
	}
	defer func() { _ = unix.Close(streamFd) }()
	return readDirents(streamFd, visit)
}

// openDirStream opens a private listing stream on the directory held by
// dirFd: "." relative to it, directory-only and no-follow.
func openDirStream(dirFd int) (int, error) {
	return openat(dirFd, ".", listOpenFlags, 0)
}

// readDirents reads every entry of the listing stream streamFd; see
// forEachDirent.
func readDirents(streamFd int, visit func(name []byte, ft fileType) *Error) *Error {
	buf := make([]byte, direntBufferBytes)
	for {
		n, err := readDirent(streamFd, buf)
		if err != nil {
			return mapErrno(err)
		}
		if n <= 0 {
			return nil
		}
		for rec := buf[:n]; len(rec) > 0; {
			name, ino, ft, reclen, ok := parseDirent(rec)
			if !ok {
				return newError(ErrIo, "malformed directory record")
			}
			rec = rec[reclen:]
			if ino == 0 || string(name) == "." || string(name) == ".." {
				continue
			}
			if verr := visit(name, ft); verr != nil {
				return verr
			}
		}
	}
}

// parseDirent decodes the first record of b: its name, inode, reported type
// and record length. ok is false for a record that does not fit in b.
func parseDirent(b []byte) (name []byte, ino uint64, ft fileType, reclen int, ok bool) {
	if len(b) < direntNameOff {
		return nil, 0, typeUnknown, 0, false
	}
	reclen = int(binary.NativeEndian.Uint16(b[direntReclenOff:]))
	if reclen < direntNameOff || reclen > len(b) {
		return nil, 0, typeUnknown, 0, false
	}
	rec := b[:reclen]
	nameLen, ok := direntNameLen(rec)
	if !ok || direntNameOff+nameLen > reclen {
		return nil, 0, typeUnknown, 0, false
	}
	ino = binary.NativeEndian.Uint64(rec[direntInoOff:])
	return rec[direntNameOff : direntNameOff+nameLen], ino, direntFileType(rec[direntTypeOff]), reclen, true
}

// direntFileType maps a dirent d_type. DT_UNKNOWN, and any type not listed
// (a whiteout), is typeUnknown: the entry is then typed with fstatat.
func direntFileType(t uint8) fileType {
	switch t {
	case unix.DT_DIR:
		return typeDirectory
	case unix.DT_REG:
		return typeRegular
	case unix.DT_LNK:
		return typeSymlink
	case unix.DT_FIFO:
		return typeFifo
	case unix.DT_SOCK:
		return typeSocket
	case unix.DT_CHR:
		return typeCharDevice
	case unix.DT_BLK:
		return typeBlockDevice
	default:
		return typeUnknown
	}
}

// readDirent is a directory read, retried on EINTR.
func readDirent(fd int, buf []byte) (int, error) {
	for {
		n, err := unix.ReadDirent(fd, buf)
		if err != unix.EINTR {
			return n, err
		}
	}
}

// entryType is ft, or, when the listing reported no type, the type of name
// in dirFd from fstatat(AT_SYMLINK_NOFOLLOW). An entry gone by then is
// not_found.
func entryType(dirFd int, name string, ft fileType) (fileType, *Error) {
	if ft != typeUnknown {
		return ft, nil
	}
	var st unix.Stat_t
	if err := fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return typeUnknown, mapErrno(err)
	}
	return fileTypeOf(&st), nil
}

// entryKindOf is the reported kind of an entry of type ft.
func entryKindOf(ft fileType) FileKind {
	switch ft {
	case typeDirectory:
		return KindDirectory
	case typeRegular:
		return KindRegularFile
	case typeSymlink:
		return KindSymlink
	default:
		return KindOther
	}
}
