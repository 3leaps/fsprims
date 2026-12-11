// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/3leaps/fsprims/root"
)

// shortScratch is a short temporary root: Unix socket paths are limited to
// about 104 bytes on macOS.
func shortScratch(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "fsprims-u-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func openTestRoot(t *testing.T, dir string) *root.Root {
	t.Helper()
	r, err := root.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func wantKind(t *testing.T, what string, err *root.Error, kind root.ErrorKind, reason root.PolicyReason) {
	t.Helper()
	if err == nil || err.Kind != kind || err.Reason != reason {
		t.Fatalf("%s: got %v, want %s %s", what, err, kind, reason)
	}
}

// pathIdentity is the identity of p from an lstat that does not go through
// fsprims.
func pathIdentity(t *testing.T, p string) root.ObjectId {
	t.Helper()
	id, _, err := independentIdentity(p)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSocketLeafAndIntermediateAreSpecialFile(t *testing.T) {
	dir := shortScratch(t)
	l, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r := openTestRoot(t, dir)
	_, rerr := r.OpenRead(root.ProfileContainment, "sock", 16)
	wantKind(t, "leaf", rerr, root.ErrPolicyDenied, root.ReasonSpecialFile)
	_, rerr = r.OpenRead(root.ProfileContainment, "sock/x", 16)
	wantKind(t, "intermediate", rerr, root.ErrPolicyDenied, root.ReasonSpecialFile)
}

func TestRootPathValidationPrecedesCapabilitySelection(t *testing.T) {
	noXdev := root.RootOptions{Capabilities: root.RequestCapabilities{NoXdev: true}}
	for _, bad := range []string{"", "a/..", "a/.", "..", "a\x00b"} {
		_, err := root.OpenRootWith(bad, noXdev)
		wantKind(t, fmt.Sprintf("%q", bad), err, root.ErrInvalidName, "")
	}
	_, err := root.OpenRootWith(shortScratch(t), noXdev)
	wantKind(t, "valid path", err, root.ErrUnsupportedCapability, "")
}

func TestCreatePostFstatFailureIsUnknownMutationOutcome(t *testing.T) {
	dir := shortScratch(t)
	r := openTestRoot(t, dir)
	disarm := root.ArmCreateFault(root.CreateFaultPostCreateFstat, 0)
	_, err := r.CreateExclusive(root.ProfileContainment, "f")
	disarm()
	wantKind(t, "post-create fstat", err, root.ErrUnknownMutationOutcome, "")
	if _, serr := os.Lstat(filepath.Join(dir, "f")); serr != nil {
		t.Fatalf("the file was not created: %v", serr)
	}
}

func TestCreateNondefiniteErrnoAfterCreateIsUnknownMutationOutcome(t *testing.T) {
	dir := shortScratch(t)
	r := openTestRoot(t, dir)
	for i, errno := range []unix.Errno{unix.EIO, unix.EINTR, unix.ETIMEDOUT, unix.ESTALE} {
		name := fmt.Sprintf("f%d", i)
		disarm := root.ArmCreateFault(root.CreateFaultErrnoAfterCreate, errno)
		_, err := r.CreateExclusive(root.ProfileContainment, name)
		disarm()
		wantKind(t, errno.Error(), err, root.ErrUnknownMutationOutcome, "")
		if _, serr := os.Lstat(filepath.Join(dir, name)); serr != nil {
			t.Fatalf("%v: the file was not created: %v", errno, serr)
		}
	}
}

func TestCreateNondefiniteErrnoWithoutCreateIsIoError(t *testing.T) {
	dir := shortScratch(t)
	r := openTestRoot(t, dir)
	disarm := root.ArmCreateFault(root.CreateFaultErrnoWithoutCreate, unix.EIO)
	_, err := r.CreateExclusive(root.ProfileContainment, "f")
	disarm()
	wantKind(t, "EIO without create", err, root.ErrIo, "")
	if _, serr := os.Lstat(filepath.Join(dir, "f")); !os.IsNotExist(serr) {
		t.Fatalf("an entry exists: %v", serr)
	}
}

func TestCreateDefiniteErrnoKeepsItsCategory(t *testing.T) {
	dir := shortScratch(t)
	r := openTestRoot(t, dir)
	// Definite errnos are not re-inspected even if the entry is present.
	for _, tc := range []struct {
		errno unix.Errno
		want  root.ErrorKind
	}{
		{unix.EEXIST, root.ErrAlreadyExists},
		{unix.ENOSPC, root.ErrIo},
		{unix.EACCES, root.ErrIo},
		{unix.ENOENT, root.ErrNotFound},
	} {
		disarm := root.ArmCreateFault(root.CreateFaultErrnoAfterCreate, tc.errno)
		_, err := r.CreateExclusive(root.ProfileContainment, fmt.Sprintf("d%d", int(tc.errno)))
		disarm()
		wantKind(t, tc.errno.Error(), err, tc.want, "")
	}
}

// openReadWithin runs OpenRead and fails the test if it does not return
// promptly; unblock is called to release an operation that blocked.
func openReadWithin(t *testing.T, r *root.Root, name string, unblock func()) *root.Error {
	t.Helper()
	done := make(chan *root.Error, 1)
	go func() {
		_, err := r.OpenRead(root.ProfileContainment, name, 16)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		unblock()
		<-done
		t.Fatalf("open_read %q blocked", name)
		return nil
	}
}

// A FIFO at the leaf or at an intermediate position is refused promptly: the
// leaf open is non-blocking and the directory open is directory-only.
func TestFIFOIsRefusedWithoutBlocking(t *testing.T) {
	dir := shortScratch(t)
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	r := openTestRoot(t, dir)
	unblock := func() {
		if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = unix.Close(fd)
		}
	}
	err := openReadWithin(t, r, "fifo", unblock)
	wantKind(t, "fifo leaf", err, root.ErrPolicyDenied, root.ReasonSpecialFile)
	err = openReadWithin(t, r, "fifo/x", unblock)
	wantKind(t, "fifo intermediate", err, root.ErrPolicyDenied, root.ReasonSpecialFile)
}

// linkFixture is root/a/real/file, root/a/link -> real, root/a/leaflink ->
// real/file and root/a/out -> ../../outside, with outside/file beside root.
func linkFixture(t *testing.T) (string, *root.Root) {
	t.Helper()
	work := shortScratch(t)
	dir := filepath.Join(work, "root")
	for _, d := range []string{filepath.Join(dir, "a", "real"), filepath.Join(work, "outside")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, data := range map[string]string{
		filepath.Join(dir, "a", "real", "file"): "in",
		filepath.Join(work, "outside", "file"):  "out",
	} {
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"link":     "real",
		"leaflink": "real/file",
		"out":      "../../outside",
	} {
		if err := os.Symlink(target, filepath.Join(dir, "a", link)); err != nil {
			t.Fatal(err)
		}
	}
	return dir, openTestRoot(t, dir)
}

// Under no-links/v0 a link at any position is refused at its own open; it is
// never followed, including for a create below it.
func TestNoLinksRefusesLinksWithoutFollowing(t *testing.T) {
	dir, r := linkFixture(t)
	all := root.AllContractProfiles
	for _, name := range []string{"a/link/file", "a/leaflink", "a/out/file"} {
		_, held, err := root.OpenReadWithEnabled(r, root.ProfileNoLinks, name, root.ReadOptions{MaxBytes: 16}, all)
		if held != nil {
			_ = held.Close()
		}
		wantKind(t, "no-links open_read "+name, err, root.ErrPolicyDenied, root.ReasonLinkRefused)
	}
	_, err := root.ReadDirWithEnabled(r, root.ProfileNoLinks, "a/link", root.ReadDirOptions{MaxEntries: 16}, all)
	wantKind(t, "no-links read_dir", err, root.ErrPolicyDenied, root.ReasonLinkRefused)
	held, err := root.CreateExclusiveWithEnabled(r, root.ProfileNoLinks, "a/link/new", root.CreateOptions{}, all)
	if held != nil {
		_ = held.Close()
	}
	wantKind(t, "no-links create", err, root.ErrPolicyDenied, root.ReasonLinkRefused)
	if _, serr := os.Lstat(filepath.Join(dir, "a", "real", "new")); !os.IsNotExist(serr) {
		t.Fatalf("create under no-links followed the link: %v", serr)
	}

	// The same names under containment/v0 follow the in-root links and refuse
	// the escaping one.
	for name, want := range map[string]string{"a/link/file": "in", "a/leaflink": "in"} {
		data, err := r.OpenRead(root.ProfileContainment, name, 16)
		if err != nil || string(data) != want {
			t.Fatalf("containment %s: %q, %v", name, data, err)
		}
	}
	_, err = r.OpenRead(root.ProfileContainment, "a/out/file", 16)
	wantKind(t, "containment escape", err, root.ErrPolicyDenied, root.ReasonEscape)
}

// An intermediate directory with search permission only (0111) is traversed.
func TestSearchOnlyIntermediateTraverses(t *testing.T) {
	dir := shortScratch(t)
	a := filepath.Join(dir, "a")
	if err := os.MkdirAll(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a, "f"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(a, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(a, 0o755) })
	r := openTestRoot(t, dir)
	for _, prof := range root.AllContractProfiles {
		data, _, err := root.OpenReadWithEnabled(r, prof, "a/f", root.ReadOptions{MaxBytes: 16}, root.AllContractProfiles)
		if err != nil || string(data) != "data" {
			t.Fatalf("%s: open_read through a search-only directory: %q, %v", prof, data, err)
		}
	}
}

// fsTypeFixture is root/a/sub/file.
func fsTypeFixture(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(shortScratch(t), "root")
	if err := os.MkdirAll(filepath.Join(dir, "a", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "sub", "file"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func wantFilesystemRefusal(t *testing.T, what string, err *root.Error, fs string) {
	t.Helper()
	wantKind(t, what, err, root.ErrUnsupportedCapability, "")
	if got := err.Filesystem(); got != fs {
		t.Fatalf("%s: refusal names filesystem %q, want %q", what, got, fs)
	}
	if !strings.Contains(err.Error(), "(filesystem type "+fs+")") {
		t.Fatalf("%s: error text %q does not name the type", what, err.Error())
	}
}

// A traversed directory on a refused filesystem type is refused before
// anything is looked up in it, for every path operation and both profiles.
func TestTraversedDirectoryOfARefusedTypeIsRefused(t *testing.T) {
	dir := fsTypeFixture(t)
	r := openTestRoot(t, dir)
	unmark := root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "a", "sub")), "unknown")
	defer unmark()
	for _, prof := range root.AllContractProfiles {
		_, _, err := root.OpenReadWithEnabled(r, prof, "a/sub/file", root.ReadOptions{MaxBytes: 16}, root.AllContractProfiles)
		wantFilesystemRefusal(t, string(prof)+" open_read", err, "unknown")
		_, err = root.ReadDirWithEnabled(r, prof, "a/sub", root.ReadDirOptions{MaxEntries: 16}, root.AllContractProfiles)
		wantFilesystemRefusal(t, string(prof)+" read_dir", err, "unknown")
		_, err = root.CreateExclusiveWithEnabled(r, prof, "a/sub/new", root.CreateOptions{}, root.AllContractProfiles)
		wantFilesystemRefusal(t, string(prof)+" create_exclusive", err, "unknown")
		if _, serr := os.Lstat(filepath.Join(dir, "a", "sub", "new")); !os.IsNotExist(serr) {
			t.Fatalf("%s: create on a refused type mutated the tree: %v", prof, serr)
		}
	}
	// Listing the parent observes the directory without opening it.
	if entries, err := r.ReadDir(root.ProfileContainment, "a", 16); err != nil || len(entries) != 1 {
		t.Fatalf("read_dir a: %v, %v", entries, err)
	}
	unmark()
	if data, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16); err != nil || string(data) != "data" {
		t.Fatalf("unmarked open_read: %q, %v", data, err)
	}
}

// A traversed directory whose type refuses create_exclusive only refuses
// creates in it.
func TestTraversedReadOnlyMediaRefusesCreateOnly(t *testing.T) {
	dir := fsTypeFixture(t)
	r := openTestRoot(t, dir)
	defer root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "a", "sub")), "squashfs")()
	if _, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16); err != nil {
		t.Fatalf("open_read on squashfs: %v", err)
	}
	_, err := r.CreateExclusive(root.ProfileContainment, "a/sub/new")
	wantFilesystemRefusal(t, "create on squashfs", err, "squashfs")
	held, err := r.CreateExclusive(root.ProfileContainment, "a/new")
	if err != nil {
		t.Fatalf("create beside squashfs: %v", err)
	}
	_ = held.Close()
}

// The leaf's own filesystem type is checked before it is read.
func TestLeafOfARefusedTypeIsNotRead(t *testing.T) {
	dir := fsTypeFixture(t)
	r := openTestRoot(t, dir)
	defer root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "a", "sub", "file")), "nfs")()
	_, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16)
	wantFilesystemRefusal(t, "leaf on nfs", err, "nfs")
}

// A root on a refused type still opens; every operation on it is refused,
// and so is an expected-identity open.
func TestRootOfARefusedType(t *testing.T) {
	dir := fsTypeFixture(t)
	id := pathIdentity(t, dir)
	defer root.MarkFilesystemType(id, "unknown")()
	r := openTestRoot(t, dir)
	_, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16)
	wantFilesystemRefusal(t, "open_read", err, "unknown")
	_, err = r.ReadDir(root.ProfileContainment, ".", 16)
	wantFilesystemRefusal(t, "read_dir", err, "unknown")
	_, err = r.CreateExclusive(root.ProfileContainment, "new")
	wantFilesystemRefusal(t, "create_exclusive", err, "unknown")
	_, err = r.Stat()
	wantFilesystemRefusal(t, "stat", err, "unknown")
	_, err = root.OpenRootWith(dir, root.RootOptions{ExpectedIdentity: &id})
	wantFilesystemRefusal(t, "expected-identity open_root", err, "unknown")
}

// A type that allows resolution and creation but not identity refuses only
// stat, same_object and expected-identity open_root.
func TestIdentityRefusedType(t *testing.T) {
	dir := fsTypeFixture(t)
	id := pathIdentity(t, dir)
	unmark := root.MarkFilesystemType(id, "overlayfs")
	r := openTestRoot(t, dir)
	if _, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16); err != nil {
		t.Fatalf("open_read on overlayfs: %v", err)
	}
	held, err := r.CreateExclusive(root.ProfileContainment, "new")
	if err != nil {
		t.Fatalf("create on overlayfs: %v", err)
	}
	defer held.Close()
	_, err = r.Stat()
	wantFilesystemRefusal(t, "root stat", err, "overlayfs")
	_, err = r.Identity()
	wantFilesystemRefusal(t, "root identity", err, "overlayfs")
	_, err = held.Identity()
	wantFilesystemRefusal(t, "created held identity", err, "overlayfs")
	_, err = root.OpenRootWith(dir, root.RootOptions{ExpectedIdentity: &id})
	wantFilesystemRefusal(t, "expected-identity open_root", err, "overlayfs")
	unmark()

	// A held file's stat classifies the file's own live handle.
	defer root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "new")), "overlayfs")()
	_, err = held.Stat()
	wantFilesystemRefusal(t, "held stat", err, "overlayfs")
	_, err = root.SameObject(held, held)
	wantFilesystemRefusal(t, "same_object", err, "overlayfs")
}

// virtiofs allows contained reads and listings only.
func TestVirtiofsAllowsReadsAndListingsOnly(t *testing.T) {
	dir := fsTypeFixture(t)
	defer root.MarkFilesystemType(pathIdentity(t, dir), "virtiofs")()
	r := openTestRoot(t, dir)
	if _, err := r.OpenRead(root.ProfileContainment, "a/sub/file", 16); err != nil {
		t.Fatalf("open_read: %v", err)
	}
	if _, err := r.ReadDir(root.ProfileContainment, "a", 16); err != nil {
		t.Fatalf("read_dir: %v", err)
	}
	_, err := r.CreateExclusive(root.ProfileContainment, "new")
	wantFilesystemRefusal(t, "create", err, "virtiofs")
	_, err = r.Stat()
	wantFilesystemRefusal(t, "stat", err, "virtiofs")
}

// Negative control: inspecting a component with Lstat and then opening it
// through os.Root (the approach this engine replaces) follows a link swapped
// in between the two steps. The engine opens the component itself no-follow,
// so the same link is refused under no-links/v0.
func TestLstatThenOsRootFollowsSwappedLink(t *testing.T) {
	dir := shortScratch(t)
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	osr, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer osr.Close()
	fi, err := osr.Lstat("a")
	if err != nil || !fi.IsDir() {
		t.Fatalf("lstat a: %v, %v", fi, err)
	}
	// Swap a for a link between the inspection and the open.
	if err := os.Remove(filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b", filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	child, err := osr.OpenRoot("a")
	if err != nil {
		t.Fatalf("os.Root refused the swapped link (control premise changed): %v", err)
	}
	childFi, err := child.Stat(".")
	_ = child.Close()
	bFi, berr := os.Lstat(filepath.Join(dir, "b"))
	if err != nil || berr != nil || !os.SameFile(childFi, bFi) {
		t.Fatalf("os.Root did not reach the link target: %v %v", err, berr)
	}

	r := openTestRoot(t, dir)
	_, rerr := root.ReadDirWithEnabled(r, root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 16}, root.AllContractProfiles)
	wantKind(t, "engine read_dir of the swapped link", rerr, root.ErrPolicyDenied, root.ReasonLinkRefused)
}
