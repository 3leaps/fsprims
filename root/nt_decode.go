// SPDX-License-Identifier: MIT OR Apache-2.0

package root

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Pure decoders and classifiers of the Windows engine. They take raw values
// and bytes, never handles, so they build and are tested on every OS.

// NTSTATUS values the Windows engine distinguishes.
const (
	statusInvalidParameter       uint32 = 0xC000000D
	statusAccessDenied           uint32 = 0xC0000022
	statusObjectNameInvalid      uint32 = 0xC0000033
	statusObjectNameNotFound     uint32 = 0xC0000034
	statusObjectNameCollision    uint32 = 0xC0000035
	statusObjectPathInvalid      uint32 = 0xC0000039
	statusObjectPathNotFound     uint32 = 0xC000003A
	statusObjectPathSyntaxBad    uint32 = 0xC000003B
	statusDeletePending          uint32 = 0xC0000056
	statusFileIsADirectory       uint32 = 0xC00000BA
	statusNotADirectory          uint32 = 0xC0000103
	statusNameTooLong            uint32 = 0xC0000106
	statusStoppedOnSymlink       uint32 = 0x8000002D
	statusIoReparseTagNotHandled uint32 = 0xC0000279
)

// Reparse tags, symlink flags and file attributes.
const (
	ioReparseTagSymlink       uint32 = 0xA000000C
	symlinkFlagRelative       uint32 = 0x1
	fileAttributeDirectory    uint32 = 0x10
	fileAttributeDevice       uint32 = 0x40
	fileAttributeReparsePoint uint32 = 0x400
)

// UTF-16 code units of the path syntax.
const (
	ntBackslash uint16 = '\\'
	ntSlash     uint16 = '/'
	ntColon     uint16 = ':'
	ntDot       uint16 = '.'
	ntQuestion  uint16 = '?'
	ntSpace     uint16 = ' '
)

// REPARSE_DATA_BUFFER: an 8-byte header (tag, data length, reserved), then
// for a symlink the substitute and print name offsets and lengths and the
// flags, then the path buffer at byte 20.
const (
	reparseHeaderBytes            = 8
	symlinkReparseSubstituteStart = 20
)

// mapNtstatus maps a failed NtCreateFile status to a category.
func mapNtstatus(status uint32) *Error {
	switch status {
	case statusObjectNameNotFound, statusObjectPathNotFound, statusDeletePending:
		return newError(ErrNotFound, "entry not found")
	case statusObjectNameCollision:
		return newError(ErrAlreadyExists, "entry already exists")
	case statusNotADirectory, statusFileIsADirectory:
		return newError(ErrWrongType, "object type does not match operation")
	case statusStoppedOnSymlink:
		return newPolicyError(ReasonLinkRefused, "symbolic link refused")
	case statusIoReparseTagNotHandled:
		return newPolicyError(ReasonReparseRefused, "reparse point refused")
	default:
		return newError(ErrIo, "operating-system I/O failure")
	}
}

// leafState is whether the final entry of a failed exclusive create is present.
type leafState int

const (
	leafAbsent leafState = iota
	leafPresent
	leafUnknown
)

// classifyNtCreateFailure classifies a failed NtCreateFile(FILE_CREATE) (F4
// unknown_mutation_outcome).
//
// Statuses the I/O manager or filesystem returns before any entry is created
// stay definite and are not probed:
//
//   - STATUS_OBJECT_NAME_COLLISION: already_exists (the existing entry, even a
//     dangling link, is not followed or mutated);
//   - STATUS_FILE_IS_A_DIRECTORY: already_exists. FILE_NON_DIRECTORY_FILE
//     makes NTFS report an existing directory-attributed entry (a directory, a
//     directory symlink or a junction) this way instead of as a collision; the
//     leaf is a single name in the held parent, so the status means that entry
//     holds the name and nothing was created;
//   - not-found statuses: not_found;
//   - STATUS_DELETE_PENDING: io_error; the name may still be held by an entry
//     awaiting deletion, so not_found would misreport it;
//   - STATUS_ACCESS_DENIED (the parent FILE_ADD_FILE check precedes creation),
//     name and path syntax statuses, STATUS_INVALID_PARAMETER, and type
//     mismatches: their usual mapping. A filesystem filter that denies after
//     the entry was made is not distinguished; such a denial is reported as a
//     definite io_error.
//
// Any other failure happened after the create was issued and may follow a
// creation. probe then inspects the leaf: absent means nothing was created and
// the failure is a definite io_error; present or unknown yields
// unknown_mutation_outcome. The caller must not retry blindly.
func classifyNtCreateFailure(status uint32, probe func() leafState) *Error {
	switch status {
	case statusObjectNameCollision, statusFileIsADirectory:
		return newError(ErrAlreadyExists, "target entry already exists")
	case statusDeletePending:
		return newError(ErrIo, "target name is held by an entry pending deletion")
	case statusObjectNameNotFound, statusObjectPathNotFound, statusAccessDenied,
		statusObjectNameInvalid, statusObjectPathInvalid, statusObjectPathSyntaxBad,
		statusNameTooLong, statusInvalidParameter, statusNotADirectory:
		return mapNtstatus(status)
	}
	if probe() == leafAbsent {
		return mapNtstatus(status)
	}
	return newError(ErrUnknownMutationOutcome, "create failed and whether the entry was created is unknown")
}

// classifyDirEntry classifies a listed entry from its attributes and EaSize,
// without opening it. For an entry with FILE_ATTRIBUTE_REPARSE_POINT, EaSize
// holds the reparse tag (MS-FSCC FileIdBothDirectoryInformation).
func classifyDirEntry(attributes, eaSize uint32) FileKind {
	switch {
	case attributes&fileAttributeReparsePoint != 0:
		if eaSize == ioReparseTagSymlink {
			return KindSymlink
		}
		return KindReparsePoint
	case attributes&fileAttributeDevice != 0:
		return KindOther
	case attributes&fileAttributeDirectory != 0:
		return KindDirectory
	default:
		return KindRegularFile
	}
}

// FILE_ID_BOTH_DIR_INFO layout (x86, x64 and arm64 alike): the LARGE_INTEGER
// fields make the record 8-byte aligned, ShortNameLength is one byte at 68,
// ShortName twelve UTF-16 units at 70, and FileId is 8-aligned at 96.
const (
	dirInfoAlign           = 8
	dirInfoNextEntryOffset = 0
	dirInfoFileAttributes  = 56
	dirInfoFileNameLength  = 60
	dirInfoEaSize          = 64
	dirInfoFileID          = 96
	dirInfoFileName        = 104
)

// dirRecord is one decoded FILE_ID_BOTH_DIR_INFO record. nextOffset is -1 for
// the last record of a batch.
type dirRecord struct {
	attributes uint32
	eaSize     uint32
	fileID     uint64
	name       []uint16
	nextOffset int
}

// decodeDirRecord decodes the FILE_ID_BOTH_DIR_INFO record at offset in a
// query buffer. Every field and the name are bounds-checked; a malformed
// record is io_error, never an out-of-bounds read.
func decodeDirRecord(b []byte, offset int) (dirRecord, *Error) {
	malformed := newError(ErrIo, "malformed directory record")
	n := uint64(len(b))
	if offset < 0 || offset%dirInfoAlign != 0 {
		return dirRecord{}, malformed
	}
	off := uint64(offset)
	headerEnd := off + dirInfoFileName
	if headerEnd > n {
		return dirRecord{}, malformed
	}
	nextEntry := uint64(binary.LittleEndian.Uint32(b[off+dirInfoNextEntryOffset:]))
	rec := dirRecord{
		attributes: binary.LittleEndian.Uint32(b[off+dirInfoFileAttributes:]),
		eaSize:     binary.LittleEndian.Uint32(b[off+dirInfoEaSize:]),
		fileID:     binary.LittleEndian.Uint64(b[off+dirInfoFileID:]),
		nextOffset: -1,
	}
	nameBytes := uint64(binary.LittleEndian.Uint32(b[off+dirInfoFileNameLength:]))

	recordBound := n
	if nextEntry != 0 {
		next := off + nextEntry
		if next > n || next%dirInfoAlign != 0 {
			return dirRecord{}, malformed
		}
		recordBound = next
		rec.nextOffset = int(next)
	}
	if nameBytes%2 != 0 {
		return dirRecord{}, malformed
	}
	nameEnd := headerEnd + nameBytes
	if nameEnd > recordBound {
		return dirRecord{}, malformed
	}
	rec.name = make([]uint16, nameBytes/2)
	for i := range rec.name {
		rec.name[i] = binary.LittleEndian.Uint16(b[headerEnd+uint64(2*i):])
	}
	return rec, nil
}

// isDotOrDotDot reports whether a listed name is "." or "..".
func isDotOrDotDot(name []uint16) bool {
	return (len(name) == 1 && name[0] == ntDot) || (len(name) == 2 && name[0] == ntDot && name[1] == ntDot)
}

// decodeUTF16 decodes well-formed UTF-16; an unpaired surrogate fails.
func decodeUTF16(units []uint16) (string, bool) {
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case u < 0xD800 || u > 0xDFFF:
		case u < 0xDC00 && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF:
			i++
		default:
			return "", false
		}
	}
	return string(utf16.Decode(units)), true
}

// decodeSymlinkReparseBuffer decodes an IO_REPARSE_TAG_SYMLINK reparse buffer
// (FSCTL_GET_REPARSE_POINT output) into whether SYMLINK_FLAG_RELATIVE is set
// and the substitute name.
func decodeSymlinkReparseBuffer(b []byte) (bool, []uint16, *Error) {
	if len(b) < 6 {
		return false, nil, newError(ErrIo, "short reparse buffer")
	}
	tag := binary.LittleEndian.Uint32(b[0:])
	dataLen := int(binary.LittleEndian.Uint16(b[4:]))
	if tag != ioReparseTagSymlink {
		return false, nil, newPolicyError(ReasonReparseRefused, "non-symlink reparse point refused")
	}
	totalEnd := reparseHeaderBytes + dataLen
	if totalEnd > len(b) {
		return false, nil, newError(ErrIo, "truncated reparse data")
	}
	b = b[:totalEnd]
	if len(b) < symlinkReparseSubstituteStart {
		return false, nil, newError(ErrIo, "short symlink reparse header")
	}
	subOff := int(binary.LittleEndian.Uint16(b[8:]))
	subLen := int(binary.LittleEndian.Uint16(b[10:]))
	flags := binary.LittleEndian.Uint32(b[16:])
	if subLen == 0 || subLen%2 != 0 || subOff%2 != 0 {
		return false, nil, newError(ErrIo, "unaligned or empty symlink substitute name")
	}
	start := symlinkReparseSubstituteStart + subOff
	end := start + subLen
	if end > len(b) {
		return false, nil, newError(ErrIo, "substitute name out of bounds")
	}
	sub := make([]uint16, subLen/2)
	for i := range sub {
		sub[i] = binary.LittleEndian.Uint16(b[start+2*i:])
	}
	return flags&symlinkFlagRelative != 0, sub, nil
}

// windowsLinkTargetComponents admits a symbolic link's substitute name as a
// link target under profile.
//
// A target without SYMLINK_FLAG_RELATIVE, or one that is rooted or
// drive-qualified, is an escape. Windows stores relative targets with `\` as
// its native separator, so `\` is translated to `/` before F3 admission; NTFS
// names cannot contain `\` or `/`, so the translation cannot alias a name
// character. The backslash rule of F3 therefore never fires for a Windows link
// target, and a target mixing `\` and `/` is admitted as if every separator
// were `/`. Every other F3 rule still applies.
func windowsLinkTargetComponents(relative bool, target []uint16, profile Profile) ([]string, *Error) {
	raw, ok := decodeUTF16(target)
	if !ok {
		return nil, newError(ErrInvalidName, "ill-formed UTF-16 in symlink target")
	}
	if !relative || strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "/") ||
		(len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':') {
		return nil, newPolicyError(ReasonEscape, "non-relative Windows symlink target refused")
	}
	return AdmittedComponents(strings.ReplaceAll(raw, `\`, "/"), profile, true)
}

// sanitizeWindowsRootWide refuses an empty root spelling or one containing
// NUL, trims trailing separators (keeping the one of a drive root `X:\`), and
// refuses a spelling that ends with a dot or a space (so a last segment of "."
// or ".." too) other than "." itself.
func sanitizeWindowsRootWide(wide []uint16) ([]uint16, *Error) {
	if len(wide) == 0 {
		return nil, newError(ErrInvalidName, "root path must not be empty or contain NUL")
	}
	for _, c := range wide {
		if c == 0 {
			return nil, newError(ErrInvalidName, "root path must not be empty or contain NUL")
		}
	}
	isSep := func(c uint16) bool { return c == ntBackslash || c == ntSlash }
	end := len(wide)
	for end > 1 && isSep(wide[end-1]) {
		if end == 3 && wide[1] == ntColon {
			break
		}
		end--
	}
	trimmed := wide[:end]
	if !(len(trimmed) == 1 && trimmed[0] == ntDot) {
		if last := trimmed[len(trimmed)-1]; last == ntDot || last == ntSpace {
			return nil, newError(ErrInvalidName, "root path must not end with dot/dot-dot segments or trailing dots/spaces")
		}
	}
	return append([]uint16(nil), trimmed...), nil
}

func rootNamespaceRefused() *Error {
	return newPolicyError(ReasonSpecialFile, "root path is not a disk directory spelling")
}

// asciiEqualFoldWide reports whether wide is ascii, ignoring ASCII case.
func asciiEqualFoldWide(wide []uint16, ascii string) bool {
	if len(wide) != len(ascii) {
		return false
	}
	lower := func(c uint16) uint16 {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	for i, w := range wide {
		if w > 0x7F || lower(w) != lower(uint16(ascii[i])) {
			return false
		}
	}
	return true
}

// isDrivePrefix reports whether p starts with `X:` for an ASCII letter X.
func isDrivePrefix(p []uint16) bool {
	return len(p) >= 2 && p[0] < 0x80 && isASCIIAlpha(byte(p[0])) && p[1] == ntColon
}

// checkUncTail validates a UNC tail `server\share[\...]` (after the leading
// `\\` or `\\?\UNC\`). It refuses a missing server or share, a "." or "?"
// server (the device namespace), and the pipe, mailslot and IPC$ shares, which
// name IPC objects rather than disk directories.
func checkUncTail(tail []uint16) *Error {
	var parts [][]uint16
	start := 0
	for i, c := range tail {
		if c == ntBackslash {
			parts = append(parts, tail[start:i])
			start = i + 1
			if len(parts) == 2 {
				break
			}
		}
	}
	if len(parts) < 2 {
		parts = append(parts, tail[start:])
	}
	var server, share []uint16
	server = parts[0]
	if len(parts) > 1 {
		share = parts[1]
	}
	if len(server) == 0 || len(share) == 0 ||
		(len(server) == 1 && (server[0] == ntDot || server[0] == ntQuestion)) {
		return rootNamespaceRefused()
	}
	for _, ipc := range []string{"pipe", "mailslot", "IPC$"} {
		if asciiEqualFoldWide(share, ipc) {
			return rootNamespaceRefused()
		}
	}
	return nil
}

func prefixedWide(prefix string, rest []uint16) []uint16 {
	out := utf16.Encode([]rune(prefix))
	return append(out, rest...)
}

// verbatimNtPath maps a verbatim or device-namespace spelling, if p is one;
// it returns nil for any other spelling.
//
// Only the verbatim drive (`\\?\X:\...`) and verbatim UNC
// (`\\?\UNC\server\share...`) forms are admitted; they map to `\??\` unchanged,
// as Win32 does. Every other spelling whose first four units are `\\.\`,
// `\\?\` or `\??\` (with either separator) is in the Win32 device namespace and
// is refused.
func verbatimNtPath(p []uint16) ([]uint16, *Error) {
	if len(p) < 4 {
		return nil, nil
	}
	isSep := func(c uint16) bool { return c == ntBackslash || c == ntSlash }
	deviceLead := isSep(p[0]) && isSep(p[1]) && (p[2] == ntDot || p[2] == ntQuestion) && isSep(p[3])
	ntLead := isSep(p[0]) && p[1] == ntQuestion && p[2] == ntQuestion && isSep(p[3])
	if !deviceLead && !ntLead {
		return nil, nil
	}
	if !(p[0] == ntBackslash && p[1] == ntBackslash && p[2] == ntQuestion && p[3] == ntBackslash) {
		return nil, rootNamespaceRefused()
	}
	rest := p[4:]
	if isDrivePrefix(rest) {
		if len(rest) == 2 {
			// `\\?\X:` would name the volume device; admit its root directory.
			return append(prefixedWide(`\??\`, rest), ntBackslash), nil
		}
		if rest[2] == ntBackslash {
			return prefixedWide(`\??\`, rest), nil
		}
		return nil, rootNamespaceRefused()
	}
	if len(rest) > 4 && asciiEqualFoldWide(rest[:3], "UNC") && rest[3] == ntBackslash {
		if err := checkUncTail(rest[4:]); err != nil {
			return nil, err
		}
		return prefixedWide(`\??\`, rest), nil
	}
	return nil, rootNamespaceRefused()
}

// ntPathFromFull converts a GetFullPathNameW result to an NT path, admitting
// only a drive directory (`X:\...`) or a UNC share (`\\server\share...`).
// Anything else, notably `\\.\NUL` for a reserved device name, is refused.
func ntPathFromFull(full []uint16) ([]uint16, *Error) {
	if isDrivePrefix(full) && len(full) > 2 && full[2] == ntBackslash {
		return prefixedWide(`\??\`, full), nil
	}
	if len(full) > 2 && full[0] == ntBackslash && full[1] == ntBackslash {
		tail := full[2:]
		if err := checkUncTail(tail); err != nil {
			return nil, err
		}
		return prefixedWide(`\??\UNC\`, tail), nil
	}
	return nil, rootNamespaceRefused()
}

// windowsObjectID formats a FILE_ID_INFO identity: the volume serial as 16
// uppercase hex digits and the 128-bit file id as 32, byte order preserved.
func windowsObjectID(volumeSerial uint64, fileID [16]byte) ObjectId {
	return ObjectId{
		Kind:         "windows",
		VolumeSerial: fmt.Sprintf("%016X", volumeSerial),
		FileID128:    fmt.Sprintf("%X", fileID[:]),
	}
}

// Volume device characteristics and types that make a volume remote:
// FILE_REMOTE_DEVICE, its VSMB form, and FILE_DEVICE_DFS, _NETWORK,
// _NETWORK_FILE_SYSTEM, _NETWORK_REDIRECTOR, _DFS_FILE_SYSTEM and _DFS_VOLUME.
const (
	fileRemoteDevice     uint32 = 0x10
	fileRemoteDeviceVsmb uint32 = 0x80000
)

var networkDeviceTypes = [...]uint32{0x06, 0x12, 0x14, 0x28, 0x35, 0x36}

// remoteFromDeviceInfo reports whether FILE_FS_DEVICE_INFORMATION describes a
// remote volume.
func remoteFromDeviceInfo(deviceType, characteristics uint32) bool {
	if characteristics&(fileRemoteDevice|fileRemoteDeviceVsmb) != 0 {
		return true
	}
	for _, t := range networkDeviceTypes {
		if deviceType == t {
			return true
		}
	}
	return false
}

// enumeratedIDConsistent reports whether the 64-bit file id a directory
// listing reported for an entry agrees with the 128-bit id read from a
// handle opened on that entry. It is a consistency check only: a listing id
// of zero, or a 128-bit id with no 64-bit form, is not compared.
func enumeratedIDConsistent(listed uint64, id [16]byte) bool {
	short, ok := shortFileID(id)
	return !ok || listed == 0 || listed == short
}

// shortFileID is the 64-bit file id a directory listing reports for the
// 128-bit file id id: its low eight bytes, when the upper eight are zero and
// the id is not zero.
func shortFileID(id [16]byte) (uint64, bool) {
	for _, b := range id[8:] {
		if b != 0 {
			return 0, false
		}
	}
	low := binary.LittleEndian.Uint64(id[:8])
	return low, low != 0
}

// normalizedNameLeaf decodes a FILE_NAME_INFO buffer (a 4-byte name length in
// bytes, then the UTF-16 name) and returns the last component of the name.
// It fails for an odd or overlong length and for an empty last component.
func normalizedNameLeaf(b []byte) ([]uint16, bool) {
	if len(b) < 4 {
		return nil, false
	}
	nameBytes := binary.LittleEndian.Uint32(b)
	if nameBytes%2 != 0 || uint64(nameBytes) > uint64(len(b)-4) {
		return nil, false
	}
	name := make([]uint16, nameBytes/2)
	for i := range name {
		name[i] = binary.LittleEndian.Uint16(b[4+2*i:])
	}
	leaf := name
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == ntBackslash {
			leaf = name[i+1:]
			break
		}
	}
	if len(leaf) == 0 {
		return nil, false
	}
	return leaf, true
}
