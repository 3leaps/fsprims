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

// fileIDInfoOf is the FileIdInfo of h.
func fileIDInfoOf(h windows.Handle) (fileIDInfo, *Error) {
	var info fileIDInfo
	// info is a live local of the stated size.
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fileIDInfo{}, newError(ErrIo, "FileIdInfo query failed")
	}
	return info, nil
}

// fileID is the FileIdInfo identity of h.
func fileID(h windows.Handle) (ObjectId, *Error) {
	info, err := fileIDInfoOf(h)
	if err != nil {
		return ObjectId{}, err
	}
	return windowsObjectID(info.VolumeSerialNumber, info.FileID), nil
}
