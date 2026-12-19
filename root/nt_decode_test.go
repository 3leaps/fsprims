// SPDX-License-Identifier: MIT OR Apache-2.0

package root

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
	"unsafe"
)

func w(s string) []uint16 { return utf16.Encode([]rune(s)) }

func wantErr(t *testing.T, what string, err *Error, kind ErrorKind, reason PolicyReason) {
	t.Helper()
	if err == nil || err.Kind != kind || err.Reason != reason {
		t.Fatalf("%s: got %v, want %s %s", what, err, kind, reason)
	}
}

func TestNtstatusMapping(t *testing.T) {
	for _, c := range []struct {
		status uint32
		kind   ErrorKind
		reason PolicyReason
	}{
		{statusObjectNameNotFound, ErrNotFound, ""},
		{statusObjectPathNotFound, ErrNotFound, ""},
		{statusDeletePending, ErrNotFound, ""},
		{statusObjectNameCollision, ErrAlreadyExists, ""},
		{statusNotADirectory, ErrWrongType, ""},
		{statusFileIsADirectory, ErrWrongType, ""},
		{statusStoppedOnSymlink, ErrPolicyDenied, ReasonLinkRefused},
		{statusIoReparseTagNotHandled, ErrPolicyDenied, ReasonReparseRefused},
		{statusAccessDenied, ErrIo, ""},
		{statusNameTooLong, ErrIo, ""},
		{statusObjectNameInvalid, ErrIo, ""},
		{0xC0000001, ErrIo, ""},
	} {
		wantErr(t, "status", mapNtstatus(c.status), c.kind, c.reason)
	}
}

func TestCreateFailureClassification(t *testing.T) {
	never := func() leafState { t.Fatal("definite statuses must not probe"); return leafUnknown }
	for _, st := range []uint32{statusObjectNameCollision, statusFileIsADirectory} {
		wantErr(t, "collision", classifyNtCreateFailure(st, never), ErrAlreadyExists, "")
	}
	wantErr(t, "delete pending", classifyNtCreateFailure(statusDeletePending, never), ErrIo, "")
	for _, st := range []uint32{statusObjectNameNotFound, statusObjectPathNotFound} {
		wantErr(t, "not found", classifyNtCreateFailure(st, never), ErrNotFound, "")
	}
	for _, st := range []uint32{statusAccessDenied, statusObjectNameInvalid, statusObjectPathInvalid,
		statusObjectPathSyntaxBad, statusNameTooLong, statusInvalidParameter} {
		wantErr(t, "definite", classifyNtCreateFailure(st, never), ErrIo, "")
	}
	wantErr(t, "not a directory", classifyNtCreateFailure(statusNotADirectory, never), ErrWrongType, "")

	// Ambiguous statuses: the leaf probe decides. STATUS_DISK_FULL,
	// STATUS_INSUFFICIENT_RESOURCES, STATUS_UNSUCCESSFUL.
	for _, st := range []uint32{0xC000007F, 0xC000009A, 0xC0000001} {
		wantErr(t, "absent", classifyNtCreateFailure(st, func() leafState { return leafAbsent }), ErrIo, "")
		wantErr(t, "present", classifyNtCreateFailure(st, func() leafState { return leafPresent }), ErrUnknownMutationOutcome, "")
		wantErr(t, "unknown", classifyNtCreateFailure(st, func() leafState { return leafUnknown }), ErrUnknownMutationOutcome, "")
	}
}

func TestDirEntryKindComesFromAttributesAndEaSize(t *testing.T) {
	reparse, dir := fileAttributeReparsePoint, fileAttributeDirectory
	for _, c := range []struct {
		attrs, ea uint32
		want      FileKind
	}{
		{reparse, ioReparseTagSymlink, KindSymlink},
		{reparse | dir, ioReparseTagSymlink, KindSymlink},
		// IO_REPARSE_TAG_MOUNT_POINT (junction) and a cloud-files tag.
		{reparse | dir, 0xA0000003, KindReparsePoint},
		{reparse, 0x9000601A, KindReparsePoint},
		// Without the reparse attribute, EaSize is an EA length, not a tag.
		{0, ioReparseTagSymlink, KindRegularFile},
		{dir, 0, KindDirectory},
		{fileAttributeDevice, 0, KindOther},
	} {
		if got := classifyDirEntry(c.attrs, c.ea); got != c.want {
			t.Fatalf("classifyDirEntry(%#x, %#x) = %s, want %s", c.attrs, c.ea, got, c.want)
		}
	}
}

// fileIDBothDirInfo mirrors FILE_ID_BOTH_DIR_INFO on a 64-bit target, where
// Go aligns int64 to 8 bytes as C does; it checks the decoder's offsets.
type fileIDBothDirInfo struct {
	NextEntryOffset uint32
	FileIndex       uint32
	CreationTime    int64
	LastAccessTime  int64
	LastWriteTime   int64
	ChangeTime      int64
	EndOfFile       int64
	AllocationSize  int64
	FileAttributes  uint32
	FileNameLength  uint32
	EaSize          uint32
	ShortNameLength int8
	ShortName       [12]uint16
	FileID          int64
	FileName        [1]uint16
}

func TestDirRecordOffsetsMatchTheStructLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the Go mirror matches the C layout only on 64-bit targets")
	}
	var d fileIDBothDirInfo
	got := []uintptr{unsafe.Offsetof(d.NextEntryOffset), unsafe.Offsetof(d.FileAttributes),
		unsafe.Offsetof(d.FileNameLength), unsafe.Offsetof(d.EaSize), unsafe.Offsetof(d.FileID),
		unsafe.Offsetof(d.FileName), unsafe.Alignof(d)}
	want := []uintptr{dirInfoNextEntryOffset, dirInfoFileAttributes, dirInfoFileNameLength,
		dirInfoEaSize, dirInfoFileID, dirInfoFileName, dirInfoAlign}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("offsets %v, want %v", got, want)
	}
}

func dirRecordBytes(next, attrs, ea uint32, name string, id uint64) []byte {
	units := w(name)
	rec := make([]byte, dirInfoFileName+2*len(units))
	binary.LittleEndian.PutUint32(rec[dirInfoNextEntryOffset:], next)
	binary.LittleEndian.PutUint32(rec[dirInfoFileAttributes:], attrs)
	binary.LittleEndian.PutUint32(rec[dirInfoFileNameLength:], uint32(2*len(units)))
	binary.LittleEndian.PutUint32(rec[dirInfoEaSize:], ea)
	binary.LittleEndian.PutUint64(rec[dirInfoFileID:], id)
	for i, u := range units {
		binary.LittleEndian.PutUint16(rec[dirInfoFileName+2*i:], u)
	}
	return rec
}

func TestDirRecordDecoderReadsFieldsAndBounds(t *testing.T) {
	first := dirRecordBytes(0, fileAttributeReparsePoint, ioReparseTagSymlink, "ab", 0)
	padded := (len(first) + 7) &^ 7
	buf := dirRecordBytes(uint32(padded), fileAttributeReparsePoint, ioReparseTagSymlink, "ab", 0)
	buf = append(buf, make([]byte, padded-len(buf))...)
	buf = append(buf, dirRecordBytes(0, fileAttributeDirectory, 0, "dir", 0x000100000000002a)...)

	r0, err := decodeDirRecord(buf, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r0.name, w("ab")) || r0.eaSize != ioReparseTagSymlink || r0.nextOffset != padded || r0.fileID != 0 {
		t.Fatalf("first record: %+v", r0)
	}
	r1, err := decodeDirRecord(buf, padded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1.name, w("dir")) || r1.attributes != fileAttributeDirectory ||
		r1.fileID != 0x000100000000002a || r1.nextOffset != -1 {
		t.Fatalf("second record: %+v", r1)
	}

	// A name running past the buffer, a misaligned offset, a next offset past
	// the buffer, a misaligned next offset, an odd name length and a short
	// header are malformed, never out-of-bounds reads.
	_, err = decodeDirRecord(buf[:len(buf)-2], padded)
	wantErr(t, "truncated name", err, ErrIo, "")
	_, err = decodeDirRecord(buf, 4)
	wantErr(t, "misaligned offset", err, ErrIo, "")
	_, err = decodeDirRecord(dirRecordBytes(4096, 0, 0, "x", 0), 0)
	wantErr(t, "next past buffer", err, ErrIo, "")
	misalignedNext := dirRecordBytes(dirInfoFileName+4, 0, 0, "x", 0)
	misalignedNext = append(misalignedNext, make([]byte, 64)...)
	_, err = decodeDirRecord(misalignedNext, 0)
	wantErr(t, "misaligned next", err, ErrIo, "")
	odd := dirRecordBytes(0, 0, 0, "xy", 0)
	binary.LittleEndian.PutUint32(odd[dirInfoFileNameLength:], 3)
	_, err = decodeDirRecord(odd, 0)
	wantErr(t, "odd name length", err, ErrIo, "")
	_, err = decodeDirRecord(make([]byte, dirInfoFileName-1), 0)
	wantErr(t, "short header", err, ErrIo, "")
	// A name that runs past the next record.
	overlap := dirRecordBytes(dirInfoFileName+8, 0, 0, "abcdefgh", 0)
	_, err = decodeDirRecord(overlap, 0)
	wantErr(t, "name past next record", err, ErrIo, "")
	// A huge NextEntryOffset does not wrap.
	_, err = decodeDirRecord(dirRecordBytes(0xFFFFFFF8, 0, 0, "x", 0), 0)
	wantErr(t, "huge next", err, ErrIo, "")
}

func TestUTF16DecodingIsStrict(t *testing.T) {
	if s, ok := decodeUTF16(w("a\U0001F600b")); !ok || s != "a\U0001F600b" {
		t.Fatalf("pair: %q %v", s, ok)
	}
	for _, bad := range [][]uint16{{0xD800}, {'a', 0xDC00}, {0xD800, 'a'}, {0xDBFF, 0xDBFF}} {
		if _, ok := decodeUTF16(bad); ok {
			t.Fatalf("%x decoded", bad)
		}
	}
	if !isDotOrDotDot(w(".")) || !isDotOrDotDot(w("..")) || isDotOrDotDot(w("...")) || isDotOrDotDot(w(".a")) {
		t.Fatal("dot classification")
	}
}

// symlinkReparseBuffer builds an IO_REPARSE_TAG_SYMLINK reparse buffer whose
// path buffer holds the substitute name then the print name.
func symlinkReparseBuffer(tag uint32, target string, flags uint32) []byte {
	sub := w(target)
	pathBuf := make([]byte, 4*len(sub))
	for i, u := range sub {
		binary.LittleEndian.PutUint16(pathBuf[2*i:], u)
		binary.LittleEndian.PutUint16(pathBuf[2*len(sub)+2*i:], u)
	}
	b := make([]byte, 20, 20+len(pathBuf))
	binary.LittleEndian.PutUint32(b[0:], tag)
	binary.LittleEndian.PutUint16(b[4:], uint16(12+len(pathBuf)))
	binary.LittleEndian.PutUint16(b[8:], 0)
	binary.LittleEndian.PutUint16(b[10:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint32(b[16:], flags)
	return append(b, pathBuf...)
}

func TestSymlinkReparseBufferDecoder(t *testing.T) {
	rel, sub, err := decodeSymlinkReparseBuffer(symlinkReparseBuffer(ioReparseTagSymlink, `..\b\file`, symlinkFlagRelative))
	if err != nil || !rel || !reflect.DeepEqual(sub, w(`..\b\file`)) {
		t.Fatalf("relative: %v %q %v", rel, string(utf16.Decode(sub)), err)
	}
	rel, _, err = decodeSymlinkReparseBuffer(symlinkReparseBuffer(ioReparseTagSymlink, `\??\C:\x`, 0))
	if err != nil || rel {
		t.Fatalf("absolute: %v %v", rel, err)
	}

	_, _, err = decodeSymlinkReparseBuffer([]byte{1, 2, 3, 4, 5})
	wantErr(t, "short", err, ErrIo, "")
	_, _, err = decodeSymlinkReparseBuffer(symlinkReparseBuffer(0xA0000003, "x", 0))
	wantErr(t, "junction", err, ErrPolicyDenied, ReasonReparseRefused)
	good := symlinkReparseBuffer(ioReparseTagSymlink, "abc", symlinkFlagRelative)
	_, _, err = decodeSymlinkReparseBuffer(good[:len(good)-1])
	wantErr(t, "truncated data", err, ErrIo, "")
	header := append([]byte(nil), good[:8]...)
	binary.LittleEndian.PutUint16(header[4:], 4)
	_, _, err = decodeSymlinkReparseBuffer(append(header, 0, 0, 0, 0))
	wantErr(t, "short symlink header", err, ErrIo, "")
	for _, mutate := range []func(b []byte){
		func(b []byte) { binary.LittleEndian.PutUint16(b[10:], 0) },      // empty
		func(b []byte) { binary.LittleEndian.PutUint16(b[10:], 3) },      // odd length
		func(b []byte) { binary.LittleEndian.PutUint16(b[8:], 1) },       // odd offset
		func(b []byte) { binary.LittleEndian.PutUint16(b[8:], 0xFFFE) },  // offset out of bounds
		func(b []byte) { binary.LittleEndian.PutUint16(b[10:], 0xFFFE) }, // length out of bounds
	} {
		b := append([]byte(nil), good...)
		mutate(b)
		_, _, err = decodeSymlinkReparseBuffer(b)
		wantErr(t, "bad substitute", err, ErrIo, "")
	}
}

func TestWindowsLinkTargetAdmission(t *testing.T) {
	parts, err := windowsLinkTargetComponents(true, w(`..\b\file`), ProfileContainment)
	if err != nil || !reflect.DeepEqual(parts, []string{"..", "b", "file"}) {
		t.Fatalf("relative target: %v %v", parts, err)
	}
	// Mixed separators are admitted as if every separator were `/`.
	parts, err = windowsLinkTargetComponents(true, w(`a/b\c`), ProfileContainment)
	if err != nil || !reflect.DeepEqual(parts, []string{"a", "b", "c"}) {
		t.Fatalf("mixed separators: %v %v", parts, err)
	}
	for _, target := range []string{`\x`, `/x`, `C:\x`, `c:x`, `\??\C:\x`} {
		_, err := windowsLinkTargetComponents(true, w(target), ProfileContainment)
		wantErr(t, target, err, ErrPolicyDenied, ReasonEscape)
	}
	_, err = windowsLinkTargetComponents(false, w("x"), ProfileContainment)
	wantErr(t, "absolute flag", err, ErrPolicyDenied, ReasonEscape)
	_, err = windowsLinkTargetComponents(true, []uint16{'a', 0xD800}, ProfileContainment)
	wantErr(t, "ill-formed", err, ErrInvalidName, "")
	// Every other F3 rule still applies.
	for _, target := range []string{`a\\b`, `a\b:c`, `a\NUL`, `a\b.`} {
		_, err := windowsLinkTargetComponents(true, w(target), ProfileContainment)
		wantErr(t, target, err, ErrInvalidName, "")
	}
}

func TestWindowsRootSpellingSanitization(t *testing.T) {
	for in, want := range map[string]string{
		`C:\data\`:  `C:\data`,
		`C:\data//`: `C:\data`,
		`C:\`:       `C:\`,
		`C:/`:       `C:/`,
		`\`:         `\`,
		`.`:         `.`,
		`rel`:       `rel`,
	} {
		got, err := sanitizeWindowsRootWide(w(in))
		if err != nil || !reflect.DeepEqual(got, w(want)) {
			t.Fatalf("sanitize(%q) = %q, %v; want %q", in, string(utf16.Decode(got)), err, want)
		}
	}
	for _, bad := range []string{"", "a\x00b", "..", `..\`, `dir\..`, `dir\.`, "dir.", "dir ", `dir.\`} {
		_, err := sanitizeWindowsRootWide(w(bad))
		wantErr(t, bad, err, ErrInvalidName, "")
	}
}

func TestVerbatimDriveAndUncMapToNtPaths(t *testing.T) {
	for in, want := range map[string]string{
		`\\?\C:\data\root`:         `\??\C:\data\root`,
		`\\?\C:`:                   `\??\C:\`,
		`\\?\UNC\server\share\dir`: `\??\UNC\server\share\dir`,
		`\\?\unc\server\share`:     `\??\unc\server\share`,
		`\\?\c:\x`:                 `\??\c:\x`,
	} {
		got, err := verbatimNtPath(w(in))
		if err != nil || !reflect.DeepEqual(got, w(want)) {
			t.Fatalf("verbatim(%q) = %q, %v; want %q", in, string(utf16.Decode(got)), err, want)
		}
	}
	for _, plain := range []string{`C:\data`, `\\server\share`, "rel", `\\?`} {
		if got, err := verbatimNtPath(w(plain)); got != nil || err != nil {
			t.Fatalf("verbatim(%q) = %q, %v; want nil", plain, string(utf16.Decode(got)), err)
		}
	}
}

func TestDeviceNamespaceAndIpcSpellingsAreRefusedLexically(t *testing.T) {
	for _, spelling := range []string{
		`\\.\pipe\fsprims`,
		"//./pipe/fsprims",
		`\\.\C:\data`,
		`\\.\NUL`,
		`\??\C:\data`,
		"/??/C:/data",
		`\\?\pipe\fsprims`,
		`\\?\GLOBALROOT\Device\NamedPipe\fsprims`,
		`\\?\C:data`,
		"//?/C:/data",
		`\\?\UNC\server\pipe\fsprims`,
		`\\?\UNC\server`,
		`\\?\UNC\.\share`,
	} {
		_, err := verbatimNtPath(w(spelling))
		wantErr(t, spelling, err, ErrPolicyDenied, ReasonSpecialFile)
	}
	for _, full := range []string{
		`\\server\pipe\fsprims`,
		`\\server\PIPE`,
		`\\server\mailslot\x`,
		`\\server\ipc$\x`,
		`\\server`,
		`\\server\`,
		`\\\share`,
		`\\?\share`,
		`\\.\NUL`,
		"NUL",
		`C:`,
	} {
		_, err := ntPathFromFull(w(full))
		wantErr(t, full, err, ErrPolicyDenied, ReasonSpecialFile)
	}
	for in, want := range map[string]string{
		`C:\data`:          `\??\C:\data`,
		`\\server\share\d`: `\??\UNC\server\share\d`,
		`\\server\pipes`:   `\??\UNC\server\pipes`,
	} {
		got, err := ntPathFromFull(w(in))
		if err != nil || !reflect.DeepEqual(got, w(want)) {
			t.Fatalf("ntPathFromFull(%q) = %q, %v; want %q", in, string(utf16.Decode(got)), err, want)
		}
	}
}

func TestWindowsObjectIDFormat(t *testing.T) {
	var id [16]byte
	for i := range id {
		id[i] = byte(i)
	}
	got := windowsObjectID(0xAB, id)
	want := ObjectId{Kind: "windows", VolumeSerial: "00000000000000AB", FileID128: "000102030405060708090A0B0C0D0E0F"}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestWindowsRemoteVolumeDetection(t *testing.T) {
	// FILE_DEVICE_DISK, local.
	if remoteFromDeviceInfo(0x07, 0) {
		t.Fatal("local disk reported remote")
	}
	for _, c := range [][2]uint32{{0x07, 0x10}, {0x07, 0x80000}, {0x06, 0}, {0x12, 0}, {0x14, 0}, {0x28, 0}, {0x35, 0}, {0x36, 0}} {
		if !remoteFromDeviceInfo(c[0], c[1]) {
			t.Fatalf("type %#x characteristics %#x not remote", c[0], c[1])
		}
	}
}

func TestWindowsFilesystemTable(t *testing.T) {
	for _, name := range []string{"NTFS", "ReFS"} {
		ft := fsTypeFromWindows(name, false)
		if !ft.allowed(guaranteeResolve) || !ft.allowed(guaranteeCreate) || !ft.allowed(guaranteeIdentity) || !ft.allowed(guaranteeWalk) {
			t.Fatalf("%s: %+v", name, ft)
		}
	}
	for _, name := range []string{"FAT", "FAT32", "exFAT"} {
		ft := fsTypeFromWindows(name, false)
		if !ft.allowed(guaranteeResolve) || !ft.allowed(guaranteeCreate) || ft.allowed(guaranteeIdentity) {
			t.Fatalf("%s: %+v", name, ft)
		}
	}
	remote := fsTypeFromWindows("NTFS", true)
	if remote.allowed(guaranteeResolve) || remote.name != "NTFS (remote)" {
		t.Fatalf("remote: %+v", remote)
	}
	for _, name := range []string{"ntfs", "CDFS", "UDF", "9P"} {
		if fsTypeFromWindows(name, false).allowed(guaranteeResolve) {
			t.Fatalf("%s allowed", name)
		}
	}
	if got := fsTypeFromWindows("", false).name; got != "unknown" {
		t.Fatalf("empty name: %q", got)
	}
	err := fsTypeFromWindows("NTFS", true).require(guaranteeResolve)
	if err == nil || !strings.Contains(err.Error(), "(filesystem type NTFS (remote))") {
		t.Fatalf("refusal: %v", err)
	}
}

func TestEnumeratedIDConsistent(t *testing.T) {
	var id [16]byte
	binary.LittleEndian.PutUint64(id[:8], 0x2a)
	if !enumeratedIDConsistent(0x2a, id) {
		t.Fatal("equal ids are inconsistent")
	}
	if enumeratedIDConsistent(0x2b, id) {
		t.Fatal("a listing id naming another object is consistent")
	}
	if !enumeratedIDConsistent(0, id) {
		t.Fatal("a listing that reports no id is compared")
	}
	id[15] = 1
	if !enumeratedIDConsistent(0x2b, id) {
		t.Fatal("a 128-bit id with no 64-bit form is compared")
	}
}

func TestShortFileIDNeedsAZeroExtendedNonzeroID(t *testing.T) {
	var id [16]byte
	if _, ok := shortFileID(id); ok {
		t.Fatal("a zero id is usable")
	}
	binary.LittleEndian.PutUint64(id[:8], 0x0102030405060708)
	if got, ok := shortFileID(id); !ok || got != 0x0102030405060708 {
		t.Fatalf("got %#x, %v", got, ok)
	}
	id[15] = 1
	if _, ok := shortFileID(id); ok {
		t.Fatal("a 128-bit id with upper bits is usable as a 64-bit one")
	}
}

func fileNameInfo(name []uint16, declared uint32) []byte {
	b := make([]byte, 4+2*len(name))
	binary.LittleEndian.PutUint32(b, declared)
	for i, c := range name {
		binary.LittleEndian.PutUint16(b[4+2*i:], c)
	}
	return b
}

func TestNormalizedNameLeafIsTheLastComponent(t *testing.T) {
	for _, tc := range []struct{ name, leaf string }{
		{`\Users\Me\StartFolder`, "StartFolder"},
		{"\\Caf\u00e9", "Caf\u00e9"},
		{"Bare", "Bare"},
	} {
		n := w(tc.name)
		leaf, ok := normalizedNameLeaf(fileNameInfo(n, uint32(2*len(n))))
		if !ok || !reflect.DeepEqual(leaf, w(tc.leaf)) {
			t.Fatalf("%q: got %v, %v", tc.name, leaf, ok)
		}
	}
	n := w(`\a\b`)
	for what, b := range map[string][]byte{
		"short header":    {1, 0},
		"odd length":      fileNameInfo(n, 3),
		"overlong length": fileNameInfo(n, uint32(2*len(n)+2)),
		"empty leaf":      fileNameInfo(w(`\a\`), 6),
		"empty name":      fileNameInfo(nil, 0),
	} {
		if leaf, ok := normalizedNameLeaf(b); ok {
			t.Fatalf("%s: got %v", what, leaf)
		}
	}
	// A declared length shorter than the buffer bounds the name.
	if leaf, ok := normalizedNameLeaf(fileNameInfo(n, 4)); !ok || !reflect.DeepEqual(leaf, w("a")) {
		t.Fatalf("bounded: got %v, %v", leaf, ok)
	}
}
