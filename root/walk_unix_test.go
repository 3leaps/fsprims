// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// Under containment, a link whose target spells the directory in another case
// still reports the stored spelling.
func TestWalkStartThroughLinkReportsStoredCase(t *testing.T) {
	dir := t.TempDir()
	spellingFixture(t, dir, "StartFolder/Inner")
	insensitive := aliases(t, dir, "StartFolder", "startfolder")
	if err := os.Symlink("startfolder/inner", filepath.Join(dir, "via")); err != nil {
		t.Fatal(err)
	}
	r := openTestRoot(t, dir)
	w, err := r.Walk(root.ProfileContainment, "via", 8, 1)
	if !insensitive {
		if err == nil || err.Kind != root.ErrNotFound {
			t.Fatalf("case-sensitive host: %+v, %v", w, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.ResolvedPath, []string{"StartFolder", "Inner"}) {
		t.Fatalf("resolved_path %q", w.ResolvedPath)
	}
	for _, e := range w.Entries {
		if len(e.ObservedPath) < 2 || e.ObservedPath[0] != "StartFolder" || e.ObservedPath[1] != "Inner" {
			t.Fatalf("entry %q does not carry the stored start", e.ObservedPath)
		}
	}
}

// refusedSpelling walks requested under both profiles and checks that it is
// refused before enumeration with unsupported_capability and no observed path.
func refusedSpelling(t *testing.T, rootDir, requested string) {
	t.Helper()
	r := openTestRoot(t, rootDir)
	for _, prof := range walkProfiles {
		_, err := r.Walk(prof, requested, 8, 2)
		if err == nil || err.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("%s %s: got %v, want unsupported_capability", prof, requested, err)
		}
		if err.ObservedPath() != nil {
			t.Fatalf("%s %s: unsupported_capability carries observed_path %q", prof, requested, err.ObservedPath())
		}
	}
}

// Start resolution needs only search permission on an ancestor; reporting
// stored spellings must not add a read requirement. Where the platform cannot
// read a stored spelling without listing (Unix other than macOS), a start
// component below an ancestor that cannot be listed is kept only when lookups
// prove it exact (an ASCII name in a case-exact directory); otherwise the walk
// is refused with unsupported_capability, even for a correctly spelled
// non-ASCII name. The same names below a listable ancestor resolve. Skipped as
// root, which bypasses directory permissions.
func TestWalkStartBelowASearchOnlyAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions are bypassed as root")
	}
	dir := t.TempDir()
	nfc := "Caf\u00e9"
	for _, start := range []string{"Locked/StartFolder", "Locked/2026", "Locked/" + nfc, "Open/StartFolder", "Open/" + nfc} {
		spellingFixture(t, dir, start)
	}
	locked := filepath.Join(dir, "Locked")
	insensitive := aliases(t, locked, "StartFolder", "startfolder")
	if err := os.Chmod(locked, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Fatal("the ancestor must not be listable")
	}

	// ASCII controls: proven exact by lookups, on every Unix.
	checkSpelling(t, dir, "Locked/2026", "Locked/2026", true)
	if runtime.GOOS == "darwin" {
		// F_GETPATH reads the stored spelling with search permission only.
		checkSpelling(t, dir, "Locked/StartFolder", "Locked/StartFolder", true)
		checkSpelling(t, dir, "Locked/"+nfc, "Locked/"+nfc, true)
		checkSpelling(t, dir, "Locked/startfolder", "Locked/StartFolder", insensitive)
	} else {
		// Lookups prove an ASCII name exact only in a case-exact directory; no
		// other spelling of a non-ASCII name can be ruled out.
		if insensitive {
			refusedSpelling(t, dir, "Locked/StartFolder")
			refusedSpelling(t, dir, "Locked/startfolder")
		} else {
			checkSpelling(t, dir, "Locked/StartFolder", "Locked/StartFolder", true)
			checkSpelling(t, dir, "Locked/startfolder", "Locked/StartFolder", false)
		}
		refusedSpelling(t, dir, "Locked/"+nfc)
	}
	// Listable-ancestor controls: the listing supplies the stored spelling.
	checkSpelling(t, dir, "Open/StartFolder", "Open/StartFolder", true)
	checkSpelling(t, dir, "Open/"+nfc, "Open/"+nfc, true)
}

// walkFixture is root/a/sub/file.txt and root/a/top.txt, with outside/sentinel
// beside the root.
func walkFixture(t *testing.T) (string, string, *root.Root) {
	t.Helper()
	work := shortScratch(t)
	dir := filepath.Join(work, "root")
	if err := os.MkdirAll(filepath.Join(dir, "a", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, data := range map[string]string{
		filepath.Join(dir, "a", "sub", "file.txt"): "in",
		filepath.Join(dir, "a", "top.txt"):         "top",
		filepath.Join(work, "outside", "sentinel"): "out",
	} {
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return work, dir, openTestRoot(t, dir)
}

// A directory swapped for a link, a file or a FIFO after the listing of its
// parent observed it, just before its descent open, refuses the walk and names
// it.
func TestWalkDescentIntoReplacedDirectoryIsRefused(t *testing.T) {
	cases := []struct {
		replacement string
		kind        root.ErrorKind
		reason      root.PolicyReason
	}{
		{"symlink", root.ErrPolicyDenied, root.ReasonLinkRefused},
		{"file", root.ErrWrongType, ""},
		{"fifo", root.ErrPolicyDenied, root.ReasonSpecialFile},
	}
	for _, prof := range walkProfiles {
		for _, tc := range cases {
			work, dir, r := walkFixture(t)
			sub := filepath.Join(dir, "a", "sub")
			disarm := root.ArmWalkDescentHook(func(name string) {
				if fi, err := os.Lstat(sub); name != "sub" || err != nil || !fi.IsDir() {
					return
				}
				if err := os.RemoveAll(sub); err != nil {
					t.Error(err)
					return
				}
				var err error
				switch tc.replacement {
				case "symlink":
					err = os.Symlink(filepath.Join(work, "outside"), sub)
				case "file":
					err = os.WriteFile(sub, []byte("f"), 0o600)
				default:
					_, err = makeTestFIFO(sub)
				}
				if err != nil {
					t.Error(err)
				}
			})
			_, err := r.Walk(prof, "a", 16, 3)
			disarm()
			wantKind(t, string(prof)+" "+tc.replacement, err, tc.kind, tc.reason)
			if got := err.ObservedPath(); !reflect.DeepEqual(got, []string{"a", "sub"}) {
				t.Fatalf("%s %s: observed_path %q", prof, tc.replacement, got)
			}
		}
	}
}

// A descended directory of a refused filesystem type refuses the walk with
// unsupported_capability, naming the type and no path; at max_depth it is
// reported and never opened.
func TestWalkRefusesATraversedDirectoryOfARefusedType(t *testing.T) {
	_, dir, r := walkFixture(t)
	unmark := root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "a", "sub")), "unknown")
	_, refused := r.Walk(root.ProfileNoLinks, "a", 16, 3)
	pruned, perr := r.Walk(root.ProfileNoLinks, "a", 16, 1)
	unmark()
	wantFilesystemRefusal(t, "walk", refused, "unknown")
	if refused.ObservedPath() != nil {
		t.Fatalf("unsupported_capability names a path: %q", refused.ObservedPath())
	}
	if perr != nil || !pruned.DepthPruned || len(pruned.Entries) != 2 {
		t.Fatalf("pruned walk: %+v, %v", pruned, perr)
	}
	// The unmarked tree walks completely.
	if all, err := r.Walk(root.ProfileNoLinks, "a", 16, 3); err != nil || len(all.Entries) != 3 {
		t.Fatalf("unmarked walk: %+v, %v", all, err)
	}
}

// A start directory of a type that refuses walk, but allows resolution
// (virtiofs), is refused before enumeration.
func TestWalkStartOfATypeThatRefusesWalk(t *testing.T) {
	_, dir, r := walkFixture(t)
	defer root.MarkFilesystemType(pathIdentity(t, filepath.Join(dir, "a")), "virtiofs")()
	if _, err := r.ReadDir(root.ProfileNoLinks, "a", 16); err != nil {
		t.Fatalf("read_dir on virtiofs: %v", err)
	}
	_, err := r.Walk(root.ProfileNoLinks, "a", 16, 3)
	wantFilesystemRefusal(t, "walk on virtiofs", err, "virtiofs")
	if !strings.Contains(err.Error(), "walk") {
		t.Fatalf("refusal text %q", err.Error())
	}
}
