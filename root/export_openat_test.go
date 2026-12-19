// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import "golang.org/x/sys/unix"

// Test-only seams for the openat engine. Tests that arm them must not run in
// parallel with other tests.

// CreateFault selects a one-shot create_exclusive fault.
type CreateFault int

const (
	// CreateFaultPostCreateFstat: the create succeeds, then the post-create
	// fstat fails.
	CreateFaultPostCreateFstat CreateFault = iota
	// CreateFaultErrnoAfterCreate: the create happens, then the open reports
	// the errno.
	CreateFaultErrnoAfterCreate
	// CreateFaultErrnoWithoutCreate: the open reports the errno without
	// creating anything.
	CreateFaultErrnoWithoutCreate
)

// ArmCreateFault arms fault for the next create_exclusive and returns the
// function that disarms it.
func ArmCreateFault(fault CreateFault, errno unix.Errno) (disarm func()) {
	armed := true
	switch fault {
	case CreateFaultPostCreateFstat:
		postCreateFstatHook = func() error {
			if !armed {
				return nil
			}
			armed = false
			return unix.EIO
		}
	case CreateFaultErrnoAfterCreate:
		createLeafHook = func(parentFd int, leaf string, flags int) (int, error, bool) {
			if !armed {
				return 0, nil, false
			}
			armed = false
			fd, err := unix.Openat(parentFd, leaf, flags, createFileMode)
			if err != nil {
				return -1, err, true
			}
			_ = unix.Close(fd)
			return -1, errno, true
		}
	case CreateFaultErrnoWithoutCreate:
		createLeafHook = func(int, string, int) (int, error, bool) {
			if !armed {
				return 0, nil, false
			}
			armed = false
			return -1, errno, true
		}
	}
	return func() {
		createLeafHook = nil
		postCreateFstatHook = nil
	}
}

// MarkFilesystemType classifies the object with identity id as the named
// filesystem type ("unknown", or a Linux type name from the policy table:
// "overlayfs", "squashfs", "virtiofs", "nfs", "ext4") wherever the engine
// detects a type, and returns the function that removes the mark. Marks
// stack: a later mark adds to earlier ones until its unmark runs.
func MarkFilesystemType(id ObjectId, name string) (unmark func()) {
	var t fsType
	switch name {
	case "overlayfs":
		t = fsTypeFromLinuxMagic(0x794c7630, nil)
	case "squashfs":
		t = fsTypeFromLinuxMagic(0x73717368, nil)
	case "virtiofs":
		t = fsTypeFromLinuxMagic(linuxFuseSuperMagic, func() (string, bool) { return "virtiofs", true })
	case "nfs":
		t = fsTypeFromLinuxMagic(0x6969, nil)
	case "ext4":
		t = fsTypeFromLinuxMagic(0xef53, nil)
	default:
		t = unknownFsType()
	}
	prev := fsTypeHook
	fsTypeHook = func(got ObjectId) (fsType, bool) {
		if got == id {
			return t, true
		}
		if prev != nil {
			return prev(got)
		}
		return fsType{}, false
	}
	return func() { fsTypeHook = prev }
}

// ArmLeafOpenHook runs hook before each open_regular leaf open with the leaf
// name, and returns the function that disarms it.
func ArmLeafOpenHook(hook func(name string)) (disarm func()) {
	leafOpenHook = func(_ int, name string) { hook(name) }
	return func() { leafOpenHook = nil }
}

// ArmPostCreateFault arms a one-shot fault for the next create_exclusive: the
// create succeeds, then the post-create fstat fails. ok is true where the
// engine has the seam.
func ArmPostCreateFault() (disarm func(), ok bool) {
	return ArmCreateFault(CreateFaultPostCreateFstat, 0), true
}
