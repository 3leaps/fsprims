// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/3leaps/fsprims/root"
)

// independentIdentity is the identity of the object at p read without going
// through fsprims: an attribute-only CreateFileW with
// FILE_FLAG_OPEN_REPARSE_POINT (a link or other reparse point is observed as
// itself, never followed) and FILE_FLAG_BACKUP_SEMANTICS (so a directory can
// be opened), then GetFileInformationByHandleEx(FileIdInfo): the volume
// serial and the full 128-bit file id. ok is true.
func independentIdentity(p string) (root.ObjectId, bool, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return root.ObjectId{}, true, err
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return root.ObjectId{}, true, fmt.Errorf("CreateFileW: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info struct {
		VolumeSerialNumber uint64
		FileID             [16]byte
	}
	// info is a live local of the stated size (FILE_ID_INFO).
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return root.ObjectId{}, true, fmt.Errorf("FileIdInfo: %w", err)
	}
	return root.ObjectId{
		Kind:         "windows",
		VolumeSerial: fmt.Sprintf("%016X", info.VolumeSerialNumber),
		FileID128:    fmt.Sprintf("%X", info.FileID[:]),
	}, true, nil
}
