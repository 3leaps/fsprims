// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// These tests arm package seams and must not run in parallel.

func windowsTestRoot(t *testing.T) (*Root, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, dir
}

func TestWindowsRootVolumeIsClassified(t *testing.T) {
	r, _ := windowsTestRoot(t)
	// The test temp directory is on a local NTFS or ReFS volume.
	if n := r.sys.fstype.name; n != "NTFS" && n != "ReFS" {
		t.Fatalf("temp volume classified as %q", n)
	}
	if id, err := r.Identity(); err != nil || id == (ObjectId{}) {
		t.Fatalf("identity not read on an identity-capable type: %+v, %v", id, err)
	}
}

func TestWindowsCreateFailureAfterCreateIsUnknownOutcome(t *testing.T) {
	r, dir := windowsTestRoot(t)
	createLeafHook = func(parent windows.Handle, leaf string) (windows.Handle, uint32, bool) {
		h, st := ntOpen(parent, leaf, writeAccess, dispCreate, optNonDirectory|optOpenReparsePoint)
		if st != 0 {
			return 0, st, true
		}
		closeHandle(h)
		return 0, 0xC000007F, true // STATUS_DISK_FULL after the entry was made
	}
	defer func() { createLeafHook = nil }()
	_, err := r.CreateExclusive(ProfileContainment, "a/made")
	if err == nil || err.Kind != ErrUnknownMutationOutcome {
		t.Fatalf("got %v, want unknown_mutation_outcome", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "a", "made")); serr != nil {
		t.Fatalf("the hook did not create the entry: %v", serr)
	}
}

func TestWindowsCreateFailureWithoutCreateIsDefinite(t *testing.T) {
	r, dir := windowsTestRoot(t)
	createLeafHook = func(windows.Handle, string) (windows.Handle, uint32, bool) {
		return 0, 0xC000007F, true
	}
	defer func() { createLeafHook = nil }()
	_, err := r.CreateExclusive(ProfileContainment, "a/absent")
	if err == nil || err.Kind != ErrIo {
		t.Fatalf("got %v, want io_error", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "a", "absent")); !os.IsNotExist(serr) {
		t.Fatalf("an entry exists: %v", serr)
	}
}

func TestWindowsPostCreateIdentityFailureIsUnknownOutcome(t *testing.T) {
	r, dir := windowsTestRoot(t)
	postCreateIdentityHook = func() *Error { return newError(ErrIo, "injected") }
	defer func() { postCreateIdentityHook = nil }()
	_, err := r.CreateExclusive(ProfileContainment, "a/new")
	if err == nil || err.Kind != ErrUnknownMutationOutcome {
		t.Fatalf("got %v, want unknown_mutation_outcome", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "a", "new")); serr != nil {
		t.Fatalf("the entry was not created: %v", serr)
	}
}

// markAllVolumes classifies every handle as t and returns the function that
// removes the mark.
func markAllVolumes(t fsType) func() {
	fsTypeHook = func(windows.Handle) (fsType, bool) { return t, true }
	return func() { fsTypeHook = nil }
}

func TestWindowsFilesystemPolicyWithoutIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	unmark := markAllVolumes(fsTypeFromWindows("FAT32", false))
	defer unmark()

	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot on FAT32: %v", err)
	}
	defer func() { _ = r.Close() }()
	if id, err := r.Identity(); err == nil || err.Kind != ErrUnsupportedCapability || err.Filesystem() != "FAT32" || id != (ObjectId{}) {
		t.Fatalf("root identity on a type that refuses it: %+v, %v", id, err)
	}
	if r.identity != (ObjectId{}) {
		t.Fatalf("identity read on a type that refuses it: %+v", r.identity)
	}
	if _, err := r.Stat(); err == nil || err.Kind != ErrUnsupportedCapability || err.filesystem != "FAT32" {
		t.Fatalf("root stat: %v", err)
	}
	id := ObjectId{Kind: "windows", VolumeSerial: "0", FileID128: "0"}
	if _, err := OpenRootWith(dir, RootOptions{ExpectedIdentity: &id}); err == nil || err.Kind != ErrUnsupportedCapability {
		t.Fatalf("expected-identity open: %v", err)
	}
	data, held, err := r.OpenReadWith(ProfileContainment, "f", ReadOptions{MaxBytes: 4})
	if err != nil || string(data) != "x" {
		t.Fatalf("read: %q %v", data, err)
	}
	defer func() { _ = held.Close() }()
	if _, err := held.Stat(); err == nil || err.Kind != ErrUnsupportedCapability {
		t.Fatalf("held stat: %v", err)
	}
	if _, err := held.Identity(); err == nil || err.Kind != ErrUnsupportedCapability || err.Filesystem() != "FAT32" {
		t.Fatalf("held identity: %v", err)
	}
	created, err := r.CreateExclusive(ProfileContainment, "new")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_ = created.Close()
}

func TestWindowsUnknownFilesystemRefusesResolution(t *testing.T) {
	dir := t.TempDir()
	unmark := markAllVolumes(unknownFsType())
	defer unmark()
	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatalf("a root on an unknown type still opens: %v", err)
	}
	defer func() { _ = r.Close() }()
	for what, err := range map[string]*Error{
		"read":   func() *Error { _, e := r.OpenRead(ProfileContainment, "f", 4); return e }(),
		"list":   func() *Error { _, e := r.ReadDir(ProfileContainment, "a", 4); return e }(),
		"create": func() *Error { _, e := r.CreateExclusive(ProfileContainment, "n"); return e }(),
		"stat":   func() *Error { _, e := r.Stat(); return e }(),
	} {
		if err == nil || err.Kind != ErrUnsupportedCapability || !strings.Contains(err.Error(), "(filesystem type unknown)") {
			t.Fatalf("%s: %v", what, err)
		}
	}
	if _, serr := os.Lstat(filepath.Join(dir, "n")); !os.IsNotExist(serr) {
		t.Fatalf("refused create left an entry: %v", serr)
	}
}

func TestWindowsCreateRefusedOnReadOnlyType(t *testing.T) {
	dir := t.TempDir()
	unmark := markAllVolumes(fsType{name: "ro", allows: allowsReadOnlyMedia})
	defer unmark()
	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := r.CreateExclusive(ProfileContainment, "n"); err == nil || err.Kind != ErrUnsupportedCapability {
		t.Fatalf("create: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "n")); !os.IsNotExist(serr) {
		t.Fatalf("refused create left an entry: %v", serr)
	}
}
