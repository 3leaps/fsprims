// SPDX-License-Identifier: MIT OR Apache-2.0

package root

import (
	"strings"
	"testing"
)

func TestMountinfoTypeIsTheFieldAfterTheSeparator(t *testing.T) {
	info := []byte("21 1 0:19 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"26 21 0:36 / /mnt/\xff\xfe rw - tmpfs \xff rw\n" +
		"27 21 0:37 / /scratch rw,relatime shared:9 master:3 - virtiofs ROOTFS rw\n" +
		"30 21 0:40 / /mnt/a\\040-\\040b rw - fuse.sshfs host:/x rw\n" +
		"31 21 0:41 / /mnt/c rw - \xff\xfe x rw")
	check := func(id uint64, want string, wantOK bool) {
		t.Helper()
		got, ok := mountinfoFsType(info, id)
		if got != want || ok != wantOK {
			t.Fatalf("mount %d: got (%q, %v), want (%q, %v)", id, got, ok, want, wantOK)
		}
	}
	// Another mount's non-UTF-8 fields do not stop the match.
	check(27, "virtiofs", true)
	// A non-UTF-8 type is no type.
	check(31, "", false)
	check(21, "ext4", true)
	// Escaped spaces in the mount point do not shift the fields.
	check(30, "fuse.sshfs", true)
	// The ID must match the first field exactly, not a prefix.
	check(2, "", false)
	check(99, "", false)
	if got, ok := mountinfoFsType([]byte("27 21 0:37 / /x rw"), 27); ok {
		t.Fatalf("a line without a separator gave %q", got)
	}
}

func TestRefusalIsUnsupportedCapabilityNamingTheType(t *testing.T) {
	err := unknownFsType().require(guaranteeResolve)
	if err == nil || err.Kind != ErrUnsupportedCapability || err.Reason != "" {
		t.Fatalf("got %v, want unsupported_capability", err)
	}
	if !strings.Contains(err.Error(), "(filesystem type unknown)") || err.filesystem != "unknown" {
		t.Fatalf("refusal does not name the type: %v", err)
	}
	// Names are limited to a short run of safe characters.
	odd := newFilesystemError("d", "a/b\x00cé"+strings.Repeat("x", 80))
	if strings.ContainsAny(odd.filesystem, "/\x00é") || len(odd.filesystem) != maxFilesystemName {
		t.Fatalf("filesystem name not sanitized: %q", odd.filesystem)
	}
	if !strings.HasPrefix(odd.filesystem, "a?b?c?x") {
		t.Fatalf("filesystem name = %q", odd.filesystem)
	}
}

func TestLinuxTable(t *testing.T) {
	none := func() (string, bool) { t.Fatal("mountinfo read for a non-FUSE type"); return "", false }
	e := fsTypeFromLinuxMagic(0xef53, none)
	if !e.allowed(guaranteeResolve) || !e.allowed(guaranteeCreate) || !e.allowed(guaranteeIdentity) || !e.allowed(guaranteeWalk) {
		t.Fatalf("ext4 refused a guarantee: %+v", e)
	}
	o := fsTypeFromLinuxMagic(0x794c7630, none)
	if !o.allowed(guaranteeCreate) || o.allowed(guaranteeIdentity) || !o.allowed(guaranteeWalk) {
		t.Fatalf("overlayfs: %+v", o)
	}
	sq := fsTypeFromLinuxMagic(0x73717368, none)
	if !sq.allowed(guaranteeIdentity) || sq.allowed(guaranteeCreate) {
		t.Fatalf("squashfs: %+v", sq)
	}
	for _, magic := range []uint64{0x6969, 0x517b, 0xff534d42, 0x01021997, 0x12345678} {
		ty := fsTypeFromLinuxMagic(magic, none)
		if ty.allowed(guaranteeResolve) || ty.allowed(guaranteeWalk) {
			t.Fatalf("%s allowed", ty.name)
		}
	}
	if got := fsTypeFromLinuxMagic(0x12345678, none).name; got != "0x12345678" {
		t.Fatalf("raw magic named %q", got)
	}
}

func TestLinuxFuseIsRefusedUnlessMountinfoSaysVirtiofs(t *testing.T) {
	v := fsTypeFromLinuxMagic(linuxFuseSuperMagic, func() (string, bool) { return "virtiofs", true })
	if v.name != "virtiofs" || !v.allowed(guaranteeResolve) || v.allowed(guaranteeCreate) ||
		v.allowed(guaranteeIdentity) || v.allowed(guaranteeWalk) || !v.fuse {
		t.Fatalf("virtiofs: %+v", v)
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"fuse", true}, {"fuse.sshfs", true}, {"Virtiofs", true}, {"", false}} {
		f := fsTypeFromLinuxMagic(linuxFuseSuperMagic, func() (string, bool) { return tc.name, tc.ok })
		if f.allowed(guaranteeResolve) || !f.fuse {
			t.Fatalf("%s allowed", f.name)
		}
	}
}

func TestDarwinTable(t *testing.T) {
	if !fsTypeFromDarwin("apfs", true).allowed(guaranteeIdentity) {
		t.Fatal("apfs identity refused")
	}
	fat := fsTypeFromDarwin("msdos", true)
	if !fat.allowed(guaranteeCreate) || fat.allowed(guaranteeIdentity) {
		t.Fatalf("msdos: %+v", fat)
	}
	remote := fsTypeFromDarwin("apfs", false)
	if remote.allowed(guaranteeResolve) || remote.name != "apfs (not local)" {
		t.Fatalf("remote apfs: %+v", remote)
	}
	if fsTypeFromDarwin("smbfs", true).allowed(guaranteeResolve) {
		t.Fatal("smbfs allowed")
	}
	if got := fsTypeFromDarwin("", true).name; got != "unknown" {
		t.Fatalf("empty type named %q", got)
	}
}
