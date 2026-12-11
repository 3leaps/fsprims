// SPDX-License-Identifier: MIT OR Apache-2.0

package root

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Filesystem-type policy: which guarantees each detected filesystem type
// allows.
//
// The type is always read from a held handle (or from kernel state keyed by an
// identifier read from it), never from a path. Every type the table does not
// name, and every failed query, refuses all guarantees. A refusal is
// unsupported_capability and names the detected type: the recognised name,
// otherwise the raw value read, otherwise "unknown".

// guarantee is a guarantee whose support depends on the filesystem it is
// exercised on.
type guarantee int

const (
	// guaranteeResolve: contained, no-follow resolution and reading (open_read,
	// read_dir, and every directory traversed to reach a target).
	guaranteeResolve guarantee = iota
	// guaranteeCreate: create_exclusive in a directory on this filesystem.
	guaranteeCreate
	// guaranteeIdentity: object identity (stat, same_object, expected-identity
	// open_root).
	guaranteeIdentity
	// guaranteeWalk: enumerating and descending a tree on this filesystem.
	guaranteeWalk
)

func (g guarantee) refusal() string {
	switch g {
	case guaranteeResolve:
		return "resolution and reading are not supported on this filesystem type"
	case guaranteeCreate:
		return "create_exclusive is not supported on this filesystem type"
	case guaranteeIdentity:
		return "object identity is not supported on this filesystem type"
	default:
		return "walk is not supported on this filesystem type"
	}
}

// fsAllows is the set of guarantees a filesystem type allows.
type fsAllows struct {
	resolve, create, identity, walk bool
}

var (
	allowsAll           = fsAllows{resolve: true, create: true, identity: true, walk: true}
	allowsNoIdentity    = fsAllows{resolve: true, create: true, identity: false, walk: true}
	allowsReadOnlyMedia = fsAllows{resolve: true, create: false, identity: true, walk: true}
	// allowsReadOnly is virtiofs: contained reads and listings only.
	allowsReadOnly = fsAllows{resolve: true}
	allowsNone     = fsAllows{}
)

// fsType is a detected filesystem type and the guarantees it allows.
type fsType struct {
	name   string
	allows fsAllows
	// fuse is set when the type was classified from the Linux FUSE magic, so
	// it came from a mountinfo lookup.
	fuse bool
}

func newFsType(name string, allows fsAllows) fsType {
	return fsType{name: name, allows: allows}
}

// unknownFsType is a failed type or locality query: refused, named "unknown".
func unknownFsType() fsType { return newFsType("unknown", allowsNone) }

func (t fsType) allowed(g guarantee) bool {
	switch g {
	case guaranteeResolve:
		return t.allows.resolve
	case guaranteeCreate:
		return t.allows.create
	case guaranteeIdentity:
		return t.allows.identity
	default:
		return t.allows.walk
	}
}

// require refuses with unsupported_capability, naming the type, unless g is
// allowed.
func (t fsType) require(g guarantee) *Error {
	if t.allowed(g) {
		return nil
	}
	return newFilesystemError(g.refusal(), t.name)
}

// maxFilesystemName is the longest filesystem type name an Error carries.
const maxFilesystemName = 64

// newFilesystemError builds the unsupported_capability refusal for a
// filesystem type that does not support a guarantee. Characters outside ASCII
// letters, digits, spaces and "._+-()" become '?', and the name is cut to 64
// characters.
func newFilesystemError(detail, filesystem string) *Error {
	var b strings.Builder
	n := 0
	for _, c := range filesystem {
		if n == maxFilesystemName {
			break
		}
		n++
		if c < 0x80 && (isASCIIAlpha(byte(c)) || (c >= '0' && c <= '9') || strings.ContainsRune(" ._+-()", c)) {
			b.WriteRune(c)
		} else {
			b.WriteByte('?')
		}
	}
	return &Error{Kind: ErrUnsupportedCapability, Detail: detail, filesystem: b.String()}
}

// linuxFuseSuperMagic is Linux FUSE_SUPER_MAGIC; virtiofs reports it too.
const linuxFuseSuperMagic uint64 = 0x65735546

// fsTypeFromLinuxMagic classifies a Linux statfs magic. fuseType is consulted
// only for the FUSE magic and returns the mount's type from mountinfo, if it
// can be read safely.
func fsTypeFromLinuxMagic(magic uint64, fuseType func() (string, bool)) fsType {
	switch magic {
	case 0xef53:
		return newFsType("ext4", allowsAll)
	case 0x01021994:
		return newFsType("tmpfs", allowsAll)
	case 0x9123683e:
		return newFsType("btrfs", allowsAll)
	case 0x58465342:
		return newFsType("xfs", allowsAll)
	case 0x2fc12fc1:
		return newFsType("zfs", allowsAll)
	case 0xf2f52010:
		return newFsType("f2fs", allowsAll)
	case 0xca451a4e:
		return newFsType("bcachefs", allowsAll)
	case 0x482b:
		return newFsType("hfsplus", allowsAll)
	case 0x4d44:
		return newFsType("fat", allowsNoIdentity)
	case 0x2011bab0:
		return newFsType("exfat", allowsNoIdentity)
	case 0x794c7630:
		return newFsType("overlayfs", allowsNoIdentity)
	case 0x73717368:
		return newFsType("squashfs", allowsReadOnlyMedia)
	case 0xe0f5e1e2:
		return newFsType("erofs", allowsReadOnlyMedia)
	case linuxFuseSuperMagic:
		var t fsType
		switch name, ok := fuseType(); {
		case ok && name == "virtiofs":
			t = newFsType(name, allowsReadOnly)
		case ok:
			t = newFsType(name, allowsNone)
		default:
			t = newFsType("fuse", allowsNone)
		}
		t.fuse = true
		return t
	case 0x6969:
		return newFsType("nfs", allowsNone)
	case 0x517b:
		return newFsType("smb", allowsNone)
	case 0xff534d42:
		return newFsType("cifs", allowsNone)
	case 0xfe534d42:
		return newFsType("smb2", allowsNone)
	case 0x01021997:
		return newFsType("9p", allowsNone)
	default:
		return newFsType(fmt.Sprintf("0x%x", magic), allowsNone)
	}
}

// fsTypeFromDarwin classifies macOS f_fstypename and the MNT_LOCAL flag. A
// volume that is not local is refused whatever name it reports.
func fsTypeFromDarwin(typeName string, local bool) fsType {
	if typeName == "" {
		return unknownFsType()
	}
	if !local {
		return newFsType(typeName+" (not local)", allowsNone)
	}
	switch typeName {
	case "apfs", "hfs", "zfs":
		return newFsType(typeName, allowsAll)
	case "msdos", "exfat":
		return newFsType(typeName, allowsNoIdentity)
	default:
		return newFsType(typeName, allowsNone)
	}
}

// fsTypeFromWindows classifies a Windows volume's filesystem name and whether
// its device is remote. A remote device is refused whatever name it reports.
func fsTypeFromWindows(fsName string, remote bool) fsType {
	if fsName == "" {
		return unknownFsType()
	}
	if remote {
		return newFsType(fsName+" (remote)", allowsNone)
	}
	switch fsName {
	case "NTFS", "ReFS":
		return newFsType(fsName, allowsAll)
	case "FAT", "FAT32", "exFAT":
		return newFsType(fsName, allowsNoIdentity)
	default:
		return newFsType(fsName, allowsNone)
	}
}

// mountinfoFsType is the type field of the Linux mountinfo line whose mount ID
// is mountID.
//
// The line is matched by its first field. The type is the field after the
// field that is exactly "-"; mount paths and sources are not read. The text is
// handled as bytes, so another mount's non-UTF-8 fields do not matter; only the
// matched type must be UTF-8.
func mountinfoFsType(mountinfo []byte, mountID uint64) (string, bool) {
	id := []byte(strconv.FormatUint(mountID, 10))
	for _, line := range bytes.Split(mountinfo, []byte{'\n'}) {
		fields := bytes.Split(line, []byte{' '})
		if !bytes.Equal(fields[0], id) {
			continue
		}
		rest := fields[1:]
		for len(rest) > 0 && !bytes.Equal(rest[0], []byte("-")) {
			rest = rest[1:]
		}
		if len(rest) < 2 || len(rest[1]) == 0 || !utf8.Valid(rest[1]) {
			return "", false
		}
		return string(rest[1]), true
	}
	return "", false
}
