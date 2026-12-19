// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"errors"
	"os"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Native calls of the Windows engine. Every unsafe use converts a pointer to
// a live, correctly sized local or buffer for the duration of one call.

// Access masks, dispositions and create options.
const (
	// dirAccess is least access for a held or traversed directory: list,
	// traverse, attributes.
	dirAccess = windows.FILE_LIST_DIRECTORY | windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	// readAttributesAccess carries no data access, so it neither waits on
	// oplocks nor conflicts with share modes.
	readAttributesAccess = windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	readAccess           = windows.FILE_GENERIC_READ | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	writeAccess          = windows.FILE_GENERIC_WRITE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	shareAll             = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

	dispOpen   = windows.FILE_OPEN
	dispCreate = windows.FILE_CREATE

	optDirectory        = windows.FILE_DIRECTORY_FILE
	optNonDirectory     = windows.FILE_NON_DIRECTORY_FILE
	optOpenReparsePoint = windows.FILE_OPEN_REPARSE_POINT
)

// dirBufferWords is the directory enumeration buffer in 8-byte words (16 KiB).
const dirBufferWords = 2048

// ntCreate is NtCreateFile of name (UTF-16, no NUL), relative to parent when
// parent is not 0. It returns the handle, or the failing NTSTATUS.
//
// The handle is non-inheritable (OBJ_INHERIT is omitted) and the open carries
// a SecurityIdentification quality of service, so an IPC server reached by
// mistake cannot impersonate the caller. A non-negative status other than
// STATUS_SUCCESS still returned a handle and is success.
func ntCreate(parent windows.Handle, name []uint16, access, disposition, options uint32) (windows.Handle, uint32) {
	return ntCreateAttributes(parent, name, access, disposition, options, windows.OBJ_CASE_INSENSITIVE)
}

// ntCreateAttributes is ntCreate with the given OBJECT_ATTRIBUTES flags.
func ntCreateAttributes(parent windows.Handle, name []uint16, access, disposition, options, attributes uint32) (windows.Handle, uint32) {
	if len(name) > 0x7FFF {
		return 0, statusObjectNameInvalid
	}
	us := windows.NTUnicodeString{
		Length:        uint16(2 * len(name)),
		MaximumLength: uint16(2 * len(name)),
	}
	if len(name) > 0 {
		us.Buffer = &name[0]
	}
	sqos := windows.SECURITY_QUALITY_OF_SERVICE{
		ImpersonationLevel:  windows.SecurityIdentification,
		ContextTrackingMode: windows.SECURITY_STATIC_TRACKING,
		EffectiveOnly:       1,
	}
	// The size of a plain struct; no pointer is converted.
	sqos.Length = uint32(unsafe.Sizeof(sqos))
	oa := windows.OBJECT_ATTRIBUTES{
		RootDirectory: parent,
		ObjectName:    &us,
		Attributes:    attributes,
		SecurityQoS:   &sqos,
	}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	err := windows.NtCreateFile(&h, access, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, shareAll,
		disposition, options|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		var st windows.NTStatus
		if !errors.As(err, &st) {
			return 0, statusInvalidParameter
		}
		if int32(st) < 0 {
			return 0, uint32(st)
		}
	}
	return h, 0
}

// ntOpen is a parent-relative NtCreateFile of one UTF-8 component; the empty
// name reopens parent itself.
func ntOpen(parent windows.Handle, name string, access, disposition, options uint32) (windows.Handle, uint32) {
	return ntCreate(parent, utf16.Encode([]rune(name)), access, disposition, options)
}

// ntOpenExact is ntOpen without OBJ_CASE_INSENSITIVE, for observation opens
// of an enumerated or requested name. The open does not request a
// case-insensitive match, but the name may still match case-insensitively: on
// a default Windows host (obcaseinsensitive = 1) the object manager folds case
// regardless, as does a case-insensitive directory.
func ntOpenExact(parent windows.Handle, name string, access, disposition, options uint32) (windows.Handle, uint32) {
	return ntCreateAttributes(parent, utf16.Encode([]rune(name)), access, disposition, options, 0)
}

func closeHandle(h windows.Handle) { _ = windows.CloseHandle(h) }

// fullPathName is GetFullPathNameW of a NUL-terminated spelling, without the
// trailing NUL. The current directory can change between calls, so the call
// is retried a bounded number of times.
func fullPathName(nulTerminated []uint16) ([]uint16, *Error) {
	failed := newError(ErrIo, "failed to resolve root path")
	if len(nulTerminated) == 0 || nulTerminated[len(nulTerminated)-1] != 0 {
		return nil, failed
	}
	capacity := uint32(512)
	for range 3 {
		buf := make([]uint16, capacity)
		needed, err := windows.GetFullPathName(&nulTerminated[0], capacity, &buf[0], nil)
		if err != nil || needed == 0 {
			return nil, failed
		}
		if needed < capacity {
			return buf[:needed], nil
		}
		capacity = needed
	}
	return nil, failed
}

// isDiskHandle reports whether GetFileType classifies h as a disk file.
func isDiskHandle(h windows.Handle) bool {
	t, _ := windows.GetFileType(h)
	return t == windows.FILE_TYPE_DISK
}

// fileAttributeTagInfo is FILE_ATTRIBUTE_TAG_INFO.
type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

// tagInfo is the FileAttributeTagInfo of h: its attributes and reparse tag.
func tagInfo(h windows.Handle) (uint32, uint32, *Error) {
	var info fileAttributeTagInfo
	// info is a live local of the stated size.
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, 0, newError(ErrIo, "FileAttributeTagInfo query failed")
	}
	return info.FileAttributes, info.ReparseTag, nil
}

// fileStandardInfo is FILE_STANDARD_INFO.
type fileStandardInfo struct {
	AllocationSize int64
	EndOfFile      int64
	NumberOfLinks  uint32
	DeletePending  byte
	Directory      byte
}

// fileSize is the FileStandardInfo end-of-file of h.
func fileSize(h windows.Handle) (uint64, *Error) {
	var info fileStandardInfo
	// info is a live local of the stated size.
	if err := windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, newError(ErrIo, "FileStandardInfo query failed")
	}
	if info.EndOfFile < 0 {
		return 0, newError(ErrIo, "negative EndOfFile from FileStandardInfo")
	}
	return uint64(info.EndOfFile), nil
}

// fsName is the filesystem name GetVolumeInformationByHandleW reports for the
// volume holding h.
func fsName(h windows.Handle) (string, *Error) {
	var name [64]uint16
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &name[0], uint32(len(name))); err != nil {
		return "", newError(ErrIo, "GetVolumeInformationByHandleW failed")
	}
	n := 0
	for n < len(name) && name[n] != 0 {
		n++
	}
	return string(utf16.Decode(name[:n])), nil
}

var procNtQueryVolumeInformationFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryVolumeInformationFile")

// fileFsDeviceInformation is the FS_INFORMATION_CLASS of
// FILE_FS_DEVICE_INFORMATION.
const fileFsDeviceInformation = 4

// fileFsDeviceInfo is FILE_FS_DEVICE_INFORMATION.
type fileFsDeviceInfo struct {
	DeviceType      uint32
	Characteristics uint32
}

// isRemoteVolume reports whether the volume holding h is remote: the device
// reports FILE_REMOTE_DEVICE (or its VSMB form), or its device type is a
// network or DFS type.
func isRemoteVolume(h windows.Handle) (bool, *Error) {
	if err := procNtQueryVolumeInformationFile.Find(); err != nil {
		return false, newError(ErrIo, "NtQueryVolumeInformationFile is unavailable")
	}
	var info fileFsDeviceInfo
	var iosb windows.IO_STATUS_BLOCK
	// info and iosb are live locals; the length is info's size. LazyProc.Call
	// keeps the converted pointers alive for the call.
	r, _, _ := procNtQueryVolumeInformationFile.Call(uintptr(h), uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), fileFsDeviceInformation)
	if int32(uint32(r)) < 0 {
		return false, newError(ErrIo, "NtQueryVolumeInformationFile(FileFsDeviceInformation) failed")
	}
	return remoteFromDeviceInfo(info.DeviceType, info.Characteristics), nil
}

// getReparsePoint is the FSCTL_GET_REPARSE_POINT buffer of h.
func getReparsePoint(h windows.Handle) ([]byte, *Error) {
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var returned uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0,
		&buf[0], uint32(len(buf)), &returned, nil); err != nil {
		return nil, newError(ErrIo, "FSCTL_GET_REPARSE_POINT query failed")
	}
	if int(returned) > len(buf) {
		return nil, newError(ErrIo, "FSCTL_GET_REPARSE_POINT query failed")
	}
	return buf[:returned], nil
}

// newDirBuffer is an 8-byte aligned enumeration buffer and its byte view.
// FILE_ID_BOTH_DIR_INFO needs 8-byte alignment, which a []uint64 has.
func newDirBuffer() []byte {
	words := make([]uint64, dirBufferWords)
	// The byte view covers exactly the words' memory and keeps it alive.
	return unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 8*len(words))
}

// queryDirectoryBatch fills buf with the next FileIdBothDirectoryInfo batch
// of scan, restarting the enumeration when restart is set. It reports false
// once the enumeration is exhausted.
func queryDirectoryBatch(scan windows.Handle, buf []byte, restart bool) (bool, *Error) {
	class := uint32(windows.FileIdBothDirectoryInfo)
	if restart {
		class = windows.FileIdBothDirectoryRestartInfo
	}
	err := windows.GetFileInformationByHandleEx(scan, class, &buf[0], uint32(len(buf)))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) || (restart && errors.Is(err, windows.ERROR_FILE_NOT_FOUND)) {
		return false, nil
	}
	return false, newError(ErrIo, "directory enumeration failed on Windows")
}

// withHandle runs fn with f's handle, holding a reference so the handle stays
// open for the call. A closed file fails with io_error.
func withHandle(f *os.File, fn func(h windows.Handle) *Error) *Error {
	rc, err := f.SyscallConn()
	if err != nil {
		return newError(ErrIo, "held handle is not usable")
	}
	var res *Error
	if cerr := rc.Control(func(fd uintptr) { res = fn(windows.Handle(fd)) }); cerr != nil {
		return newError(ErrIo, "held handle is closed")
	}
	return res
}

// duplicateHandle duplicates h with the same access, non-inheritable.
func duplicateHandle(h windows.Handle) (windows.Handle, *Error) {
	var dup windows.Handle
	p := windows.CurrentProcess()
	if err := windows.DuplicateHandle(p, h, p, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, newError(ErrIo, "failed to duplicate root handle")
	}
	return dup, nil
}

// normalizedNameWords is a u32-aligned FILE_NAME_INFO buffer for a
// 32767-unit name.
const normalizedNameWords = 1 + 32768/2 + 1

// queryNormalizedNameLeaf is the last component of h's normalized name
// (FileNormalizedNameInfo: long names, stored case).
func queryNormalizedNameLeaf(h windows.Handle) ([]uint16, *Error) {
	words := make([]uint32, normalizedNameWords)
	// The byte view covers exactly the words' memory and keeps it alive.
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 4*len(words))
	if err := windows.GetFileInformationByHandleEx(h, windows.FileNormalizedNameInfo, &buf[0], uint32(len(buf))); err != nil {
		return nil, newError(ErrIo, "FileNormalizedNameInfo query failed")
	}
	leaf, ok := normalizedNameLeaf(buf)
	if !ok {
		return nil, newError(ErrIo, "FileNormalizedNameInfo query failed")
	}
	return leaf, nil
}

// fileBasicInfo is FILE_BASIC_INFO.
type fileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	_              uint32
}

// lastWriteTime is the FileBasicInfo LastWriteTime of h, converted exactly.
func lastWriteTime(h windows.Handle) (Mtime, *Error) {
	var info fileBasicInfo
	// info is a live local of the stated size.
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return Mtime{}, newError(ErrIo, "FileBasicInfo query failed")
	}
	return mtimeFromWindowsTicks(info.LastWriteTime), nil
}
