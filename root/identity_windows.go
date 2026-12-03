// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const platformNoFollowFlag = 0

func normalizePlatformLinkTarget(target string) string {
	if strings.HasPrefix(target, `\`) || strings.HasPrefix(target, `/`) || (len(target) >= 2 && isASCIIAlpha(target[0]) && target[1] == ':') {
		return target
	}
	return strings.ReplaceAll(target, `\`, `/`)
}

func objectIDFromFile(f *os.File, _ os.FileInfo) (ObjectId, *Error) {
	return windowsObjectIDFromHandle(syscall.Handle(f.Fd()))
}

func objectIDFromRoot(r *os.Root, _ os.FileInfo) (ObjectId, *Error) {
	f, err := r.Open(".")
	if err != nil {
		return ObjectId{}, newError(ErrIo, "failed to open root handle for identity")
	}
	defer func() { _ = f.Close() }()
	return windowsObjectIDFromHandle(syscall.Handle(f.Fd()))
}

// fileIDInfo mirrors FILE_ID_INFO: the volume serial number and the 128-bit
// file identifier (F6 requires the full FILE_ID_128, not the 64-bit index).
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

const fileIDInfoClass = 18 // FILE_INFO_BY_HANDLE_CLASS FileIdInfo

var procGetFileInformationByHandleEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileInformationByHandleEx")

func windowsObjectIDFromHandle(h syscall.Handle) (ObjectId, *Error) {
	var info fileIDInfo
	r1, _, _ := procGetFileInformationByHandleEx.Call(
		uintptr(h),
		uintptr(fileIDInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		return ObjectId{}, newError(ErrIo, "FileIdInfo query failed")
	}
	return ObjectId{
		Kind:         "windows",
		VolumeSerial: fmt.Sprintf("%016X", info.VolumeSerialNumber),
		FileID128:    fmt.Sprintf("%X", info.FileID[:]),
	}, nil
}
