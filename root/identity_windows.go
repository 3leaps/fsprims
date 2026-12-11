// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileIDInfo is FILE_ID_INFO: the volume serial number and the 128-bit file
// identifier (F6 requires the full FILE_ID_128, not the 64-bit index).
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// fileID is the FileIdInfo identity of h.
func fileID(h windows.Handle) (ObjectId, *Error) {
	var info fileIDInfo
	// info is a live local of the stated size.
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return ObjectId{}, newError(ErrIo, "FileIdInfo query failed")
	}
	return windowsObjectID(info.VolumeSerialNumber, info.FileID), nil
}
