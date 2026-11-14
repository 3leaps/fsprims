// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"fmt"
	"os"
	"strings"
	"syscall"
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

func windowsObjectIDFromHandle(h syscall.Handle) (ObjectId, *Error) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &d); err != nil {
		return ObjectId{}, newError(ErrIo, "GetFileInformationByHandle failed")
	}
	vol := uint64(d.VolumeSerialNumber)
	idx := (uint64(d.FileIndexHigh) << 32) | uint64(d.FileIndexLow)
	return ObjectId{
		Kind:         "windows",
		VolumeSerial: fmt.Sprintf("%016X", vol),
		FileID128:    fmt.Sprintf("%016X%016X", uint64(0), idx),
	}, nil
}
