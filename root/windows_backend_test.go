// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/3leaps/fsprims/root"
)

// Native controls for the Windows NtCreateFile engine.

type winWorkspace struct {
	top, root string
}

func newWinWorkspace(t *testing.T) winWorkspace {
	t.Helper()
	top := t.TempDir()
	ws := winWorkspace{top: top, root: filepath.Join(top, "root")}
	if err := os.MkdirAll(ws.root, 0o755); err != nil {
		t.Fatal(err)
	}
	return ws
}

func (ws winWorkspace) mkdir(t *testing.T, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(ws.root, filepath.FromSlash(rel)), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (ws winWorkspace) write(t *testing.T, rel string, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(ws.root, filepath.FromSlash(rel)), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// symlinkAt makes a symbolic link at link to target (stored with `\`
// separators), directory-flagged or file-flagged as asked, whatever the
// target is. The test is skipped where links cannot be created.
func symlinkAt(t *testing.T, target, link string, dir bool) {
	t.Helper()
	flags := uint32(0x2) // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
	if dir {
		flags |= windows.SYMBOLIC_LINK_FLAG_DIRECTORY
	}
	l, err := windows.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := windows.UTF16PtrFromString(strings.ReplaceAll(target, "/", `\`))
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateSymbolicLink(l, tg, flags); err != nil {
		// CI runners can create links; a lost privilege must not turn the
		// native suite into skips.
		if os.Getenv("CI") != "" {
			t.Fatalf("symbolic link: %v", err)
		}
		t.Skipf("symbolic links unavailable: %v", err)
	}
}

func (ws winWorkspace) symlinkFile(t *testing.T, target, rel string) {
	symlinkAt(t, target, filepath.Join(ws.root, filepath.FromSlash(rel)), false)
}

func (ws winWorkspace) symlinkDir(t *testing.T, target, rel string) {
	symlinkAt(t, target, filepath.Join(ws.root, filepath.FromSlash(rel)), true)
}

// junction makes a directory junction at link to target. mklink reads a `/`
// inside an argument as a switch, so both paths carry backslashes only.
func junction(t *testing.T, target, link string) {
	t.Helper()
	out, err := exec.Command("cmd", "/C", "mklink", "/J", filepath.Clean(link), filepath.Clean(target)).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

func wantDenied(t *testing.T, what string, err *root.Error, reason root.PolicyReason) {
	t.Helper()
	if err == nil || err.Kind != root.ErrPolicyDenied || err.Reason != reason {
		t.Fatalf("%s: got %v, want policy_denied %s", what, err, reason)
	}
}

func wantKindOf(t *testing.T, what string, err *root.Error, kind root.ErrorKind) {
	t.Helper()
	if err == nil || err.Kind != kind {
		t.Fatalf("%s: got %v, want %s", what, err, kind)
	}
}

func openWinRoot(t *testing.T, dir string) *root.Root {
	t.Helper()
	r, err := root.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func entryNames(entries []root.DirEntry) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name)
	}
	return names
}

const winC = root.ProfileContainment

func TestWindowsUpwardRelativeSiblingLinkIsReadable(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a")
	ws.mkdir(t, "b")
	ws.write(t, "b/file.txt", "sibling")
	ws.symlinkFile(t, "../b/file.txt", "a/link")
	r := openWinRoot(t, ws.root)

	for _, name := range []string{"a/link", "a/../b/file.txt", "a/./../b/./file.txt"} {
		data, err := r.OpenRead(winC, name, 64)
		if err != nil || string(data) != "sibling" {
			t.Fatalf("%s: %q %v", name, data, err)
		}
	}
	f, err := r.CreateExclusive(winC, "a/../b/new.txt")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if fi, serr := os.Stat(filepath.Join(ws.root, "b", "new.txt")); serr != nil || !fi.Mode().IsRegular() {
		t.Fatalf("created file: %v", serr)
	}
	entries, err := r.ReadDir(winC, "a/..", 16)
	if err != nil || !reflect.DeepEqual(entryNames(entries), []string{"a", "b"}) {
		t.Fatalf("read_dir a/..: %v %v", entries, err)
	}
}

func TestWindowsDotDotAfterDirectoryLinkIsTheTargetsPhysicalParent(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a")
	ws.mkdir(t, "sub/dir")
	ws.write(t, "sub/marker.txt", "m")
	// Directory-flagged and file-flagged links take different open paths.
	ws.symlinkDir(t, "../sub/dir", "a/dirlink")
	ws.symlinkFile(t, "../sub/dir", "a/filelink")
	r := openWinRoot(t, ws.root)

	for _, link := range []string{"dirlink", "filelink"} {
		entries, err := r.ReadDir(winC, "a/"+link+"/..", 16)
		if err != nil || !reflect.DeepEqual(entryNames(entries), []string{"dir", "marker.txt"}) {
			t.Fatalf("%s: %v %v", link, entries, err)
		}
		data, err := r.OpenRead(winC, "a/"+link+"/../marker.txt", 8)
		if err != nil || string(data) != "m" {
			t.Fatalf("%s marker: %q %v", link, data, err)
		}
	}
}

func TestWindowsDotDotAboveTheRootIsAnEscape(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a/b")
	ws.write(t, "a/b/file", "x")
	if err := os.WriteFile(filepath.Join(ws.top, "outside.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws.symlinkDir(t, "../..", "a/up")
	ws.symlinkFile(t, "../../outside.txt", "a/out")
	r := openWinRoot(t, ws.root)

	for _, name := range []string{"..", "../outside.txt", "a/../..", "a/../../outside.txt",
		"a/b/../../..", "a/../../root/a/b/file", "a/up", "a/out"} {
		_, err := r.OpenRead(winC, name, 64)
		wantDenied(t, "open_read "+name, err, root.ReasonEscape)
	}
	for _, name := range []string{"..", "a/../..", "a/up"} {
		_, err := r.ReadDir(winC, name, 16)
		wantDenied(t, "read_dir "+name, err, root.ReasonEscape)
	}
	_, err := r.CreateExclusive(winC, "a/../../new.txt")
	wantDenied(t, "create", err, root.ReasonEscape)
	if _, serr := os.Lstat(filepath.Join(ws.top, "new.txt")); !os.IsNotExist(serr) {
		t.Fatalf("escaping create left an entry: %v", serr)
	}
}

func TestWindowsRegularFileInADirectoryPositionIsWrongType(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a")
	ws.write(t, "a/file", "data")
	r := openWinRoot(t, ws.root)

	_, err := r.OpenRead(winC, "a/file/x", 64)
	wantKindOf(t, "open_read a/file/x", err, root.ErrWrongType)
	// F3: file/.. cannot skip opening the non-directory.
	_, err = r.OpenRead(winC, "a/file/../file", 64)
	wantKindOf(t, "open_read a/file/../file", err, root.ErrWrongType)
	_, err = r.ReadDir(winC, "a/file", 16)
	wantKindOf(t, "read_dir a/file", err, root.ErrWrongType)
	_, err = r.CreateExclusive(winC, "a/file/x")
	wantKindOf(t, "create a/file/x", err, root.ErrWrongType)
}

func TestWindowsNonDirectoryInADirectoryPositionGetsNoDataAccessOpen(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a")
	ws.write(t, "a/locked", "data")
	// Deny every share mode: a data-access open of the intermediate would fail
	// with a sharing violation (io_error); the directory-only open and the
	// attribute-only classification open do not request data access.
	p, err := windows.UTF16PtrFromString(filepath.Join(ws.root, "a", "locked"))
	if err != nil {
		t.Fatal(err)
	}
	hold, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(hold) }()
	r := openWinRoot(t, ws.root)

	_, rerr := r.OpenRead(winC, "a/locked/x", 64)
	wantKindOf(t, "open_read a/locked/x", rerr, root.ErrWrongType)
	_, rerr = r.ReadDir(winC, "a/locked", 16)
	wantKindOf(t, "read_dir a/locked", rerr, root.ErrWrongType)
}

func TestWindowsNoLinksRefusesSymlinksAndJunctionsAsReparsePoints(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a/sub")
	ws.write(t, "a/sub/file.txt", "data")
	ws.write(t, "a/file.txt", "data")
	ws.symlinkDir(t, "sub", "a/dir_link")
	ws.symlinkFile(t, "file.txt", "a/file_link")
	junction(t, filepath.Join(ws.root, "a", "sub"), filepath.Join(ws.root, "a", "junction"))
	r := openWinRoot(t, ws.root)
	nl := root.ProfileNoLinks
	all := root.AllContractProfiles
	read := func(p root.Profile, name string) ([]byte, *root.Error) {
		data, held, err := root.OpenReadWithEnabled(r, p, name, root.ReadOptions{MaxBytes: 16}, all)
		if held != nil {
			_ = held.Close()
		}
		return data, err
	}
	list := func(p root.Profile, name string) ([]root.DirEntry, *root.Error) {
		l, err := root.ReadDirWithEnabled(r, p, name, root.ReadDirOptions{MaxEntries: 16}, all)
		return l.Entries, err
	}
	create := func(p root.Profile, name string) *root.Error {
		held, err := root.CreateExclusiveWithEnabled(r, p, name, root.CreateOptions{}, all)
		if held != nil {
			_ = held.Close()
		}
		return err
	}

	// The link-free names resolve.
	if data, err := read(nl, "a/sub/file.txt"); err != nil || string(data) != "data" {
		t.Fatalf("link-free read: %q %v", data, err)
	}
	if entries, err := list(nl, "a/sub"); err != nil || len(entries) != 1 {
		t.Fatalf("link-free list: %v %v", entries, err)
	}

	// A leaf symlink, an intermediate directory symlink and an intermediate junction.
	for _, name := range []string{"a/file_link", "a/dir_link/file.txt", "a/junction/file.txt"} {
		_, err := read(nl, name)
		wantDenied(t, "no-links open_read "+name, err, root.ReasonReparseRefused)
	}
	for _, name := range []string{"a/dir_link", "a/junction"} {
		_, err := list(nl, name)
		wantDenied(t, "no-links read_dir "+name, err, root.ReasonReparseRefused)
	}
	for _, name := range []string{"a/dir_link/new.txt", "a/junction/new.txt"} {
		wantDenied(t, "no-links create "+name, create(nl, name), root.ReasonReparseRefused)
	}
	if _, err := os.Lstat(filepath.Join(ws.root, "a", "sub", "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("refused create left an entry: %v", err)
	}

	// Exclusive create's existing-final-entry rule takes precedence (F4), under
	// both profiles and whatever the entry's type.
	for _, p := range []root.Profile{nl, winC} {
		for _, name := range []string{"a/sub", "a/file_link", "a/dir_link", "a/junction"} {
			wantKindOf(t, fmt.Sprintf("%s create %s", p, name), create(p, name), root.ErrAlreadyExists)
		}
	}

	// containment/v0 still follows the relative symlink; the junction stays refused.
	if data, err := read(winC, "a/dir_link/file.txt"); err != nil || string(data) != "data" {
		t.Fatalf("containment through the link: %q %v", data, err)
	}
	_, err := read(winC, "a/junction/file.txt")
	wantDenied(t, "containment junction", err, root.ReasonReparseRefused)
}

func TestWindowsRootLeafLinksReparsePointsAndFilesAreRefused(t *testing.T) {
	top := t.TempDir()
	realDir := filepath.Join(top, "realDir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "plain"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkAt(t, "realDir", filepath.Join(top, "link_dir"), true)
	symlinkAt(t, "realDir", filepath.Join(top, "link_file"), false)
	junction(t, realDir, filepath.Join(top, "junction"))

	r, err := root.OpenRoot(realDir)
	if err != nil {
		t.Fatalf("realDir: %v", err)
	}
	_ = r.Close()
	for leaf, reason := range map[string]root.PolicyReason{
		"link_dir":    root.ReasonLinkRefused,
		`link_dir\`:   root.ReasonLinkRefused,
		"link_file":   root.ReasonLinkRefused,
		"junction":    root.ReasonReparseRefused,
		`junction\`:   root.ReasonReparseRefused,
		`junction\\/`: root.ReasonReparseRefused,
	} {
		_, err := root.OpenRoot(top + `\` + leaf)
		wantDenied(t, leaf, err, reason)
	}
	_, err = root.OpenRoot(filepath.Join(top, "plain"))
	wantKindOf(t, "plain", err, root.ErrWrongType)
	_, err = root.OpenRoot(filepath.Join(top, "missing"))
	wantKindOf(t, "missing", err, root.ErrNotFound)
}

func TestWindowsVerbatimRootSpellingOpensTheSameDirectory(t *testing.T) {
	ws := newWinWorkspace(t)
	abs, aerr := filepath.Abs(ws.root)
	if aerr != nil {
		t.Fatal(aerr)
	}
	verbatim := `\\?\` + abs
	plain := openWinRoot(t, ws.root)
	for _, spelling := range []string{verbatim, verbatim + `\`} {
		v := openWinRoot(t, spelling)
		got, gerr := v.Identity()
		want, werr := plain.Identity()
		if gerr != nil || werr != nil || got != want || got == (root.ObjectId{}) {
			t.Fatalf("%s: identity %+v (%v), want %+v (%v)", spelling, got, gerr, want, werr)
		}
	}
}

func TestWindowsReservedDeviceNamesAreRefusedAsRoots(t *testing.T) {
	for _, name := range []string{"NUL", "CON", "nul", "COM1", `\\.\NUL`, `\\.\C:\`, `\??\C:\`, `\\?\GLOBALROOT\Device\Null`} {
		_, err := root.OpenRoot(name)
		wantDenied(t, name, err, root.ReasonSpecialFile)
	}
}

func TestWindowsPipeRootIsRefusedWithoutConnecting(t *testing.T) {
	pipeName := fmt.Sprintf("fsprims-root-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	local := `\\.\pipe\` + pipeName
	p, err := windows.UTF16PtrFromString(local)
	if err != nil {
		t.Fatal(err)
	}
	// A single-instance server; the instance listens at once.
	server, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(server) }()

	for _, spelling := range []string{
		local,
		"//./pipe/" + pipeName,
		`\\?\pipe\` + pipeName,
		`\\?\GLOBALROOT\Device\NamedPipe\` + pipeName,
		`\\localhost\pipe\` + pipeName,
		`\\127.0.0.1\PIPE\` + pipeName,
		`\\?\UNC\localhost\pipe\` + pipeName,
	} {
		_, err := root.OpenRoot(spelling)
		wantDenied(t, spelling, err, root.ReasonSpecialFile)
	}

	// The single listening instance is still free only if no open above connected.
	client, cerr := os.OpenFile(local, os.O_RDWR, 0)
	if cerr != nil {
		t.Fatalf("a root open connected to the pipe server: %v", cerr)
	}
	_ = client.Close()
}

func TestWindowsRootSpellingValidationPrecedesCapabilitySelection(t *testing.T) {
	for _, caps := range []root.RequestCapabilities{
		{NoXdev: true, Adversary: root.AdversaryStableTree},
		{Adversary: root.AdversaryConcurrentRenameResistant},
	} {
		opts := root.RootOptions{Capabilities: caps}
		for _, bad := range []string{"", "dir.", "dir ", "a\x00b"} {
			_, err := root.OpenRootWith(bad, opts)
			wantKindOf(t, fmt.Sprintf("%q", bad), err, root.ErrInvalidName)
		}
		_, err := root.OpenRootWith(t.TempDir(), opts)
		wantKindOf(t, "workspace", err, root.ErrUnsupportedCapability)
		// Capability selection precedes root admission.
		_, err = root.OpenRootWith(`\\.\pipe\fsprims-unused`, opts)
		wantKindOf(t, "pipe", err, root.ErrUnsupportedCapability)
	}
}

func TestWindowsReadDirKindsComeFromTheListingAndTheBoundIsEnforced(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "d/sub")
	ws.write(t, "d/file", "x")
	ws.symlinkFile(t, "file", "d/file_link")
	ws.symlinkDir(t, "sub", "d/dir_link")
	ws.symlinkFile(t, "../../../outside", "d/escaping_link")
	junction(t, filepath.Join(ws.root, "d", "sub"), filepath.Join(ws.root, "d", "junction"))
	r := openWinRoot(t, ws.root)

	entries, err := r.ReadDir(winC, "d", 6)
	if err != nil {
		t.Fatal(err)
	}
	want := []root.DirEntry{
		{Name: "dir_link", Kind: root.KindSymlink},
		{Name: "escaping_link", Kind: root.KindSymlink},
		{Name: "file", Kind: root.KindRegularFile},
		{Name: "file_link", Kind: root.KindSymlink},
		{Name: "junction", Kind: root.KindReparsePoint},
		{Name: "sub", Kind: root.KindDirectory},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries %v, want %v", entries, want)
	}
	for _, max := range []int{0, 1, 5} {
		_, err := r.ReadDir(winC, "d", max)
		wantKindOf(t, fmt.Sprintf("max %d", max), err, root.ErrBoundExceeded)
	}

	// Several enumeration batches.
	ws.mkdir(t, "many")
	for i := 0; i < 400; i++ {
		ws.write(t, fmt.Sprintf("many/entry-with-a-longer-name-%04d", i), "")
	}
	if entries, err := r.ReadDir(winC, "many", 400); err != nil || len(entries) != 400 {
		t.Fatalf("many: %d %v", len(entries), err)
	}
	for _, max := range []int{399, 10} {
		_, err := r.ReadDir(winC, "many", max)
		wantKindOf(t, fmt.Sprintf("many max %d", max), err, root.ErrBoundExceeded)
	}
}
