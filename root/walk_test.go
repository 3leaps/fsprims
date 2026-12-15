// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin || windows

package root_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/3leaps/fsprims/root"
)

// Walk reports stored spellings, never the caller's. The start name is
// resolved under the profile, and on a case- or normalization-insensitive
// directory it can reach a directory whose stored name is spelled
// differently. The result's ResolvedPath and every entry's ObservedPath prefix
// carry the stored spelling. Where the host directory is case-sensitive, the
// other spelling is simply not found.

var walkProfiles = []root.Profile{root.ProfileContainment, root.ProfileNoLinks}

// aliases reports whether alias reaches the same directory as stored under
// dir without being listed there.
func aliases(t *testing.T, dir, stored, alias string) bool {
	t.Helper()
	fi, err := os.Lstat(filepath.Join(dir, alias))
	if err != nil || !fi.IsDir() {
		return false
	}
	listing, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range listing {
		if de.Name() == alias {
			return false
		}
	}
	_, err = os.Lstat(filepath.Join(dir, stored))
	return err == nil
}

// spellingFixture makes start/Sub/Leaf.txt and start/Child.txt under dir.
func spellingFixture(t *testing.T, dir, start string) {
	t.Helper()
	base := filepath.Join(dir, filepath.FromSlash(start))
	if err := os.MkdirAll(filepath.Join(base, "Sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, data := range map[string]string{"Child.txt": "child", "Sub/Leaf.txt": "leaf"} {
		if err := os.WriteFile(filepath.Join(base, filepath.FromSlash(p)), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

type spellingRow struct {
	path    string
	depth   int
	descent root.WalkDescent
}

// checkSpelling walks requested under both profiles and checks that the
// result uses stored for the start, or that requested is not found when the
// host directory does not alias it.
func checkSpelling(t *testing.T, rootDir, requested, stored string, insensitive bool) {
	t.Helper()
	r, err := root.OpenRoot(rootDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer r.Close()
	for _, prof := range walkProfiles {
		w, err := r.Walk(prof, requested, 8, 2)
		if !insensitive {
			if err == nil || err.Kind != root.ErrNotFound {
				t.Fatalf("%s %s: a case-sensitive host must not alias the spelling: %+v, %v", prof, requested, w, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s %s: %v", prof, requested, err)
		}
		if got := strings.Join(w.ResolvedPath, "/"); got != stored {
			t.Fatalf("%s %s: resolved_path %q, want %q", prof, requested, got, stored)
		}
		var got []spellingRow
		for _, e := range w.Entries {
			got = append(got, spellingRow{strings.Join(e.ObservedPath, "/"), e.Depth, e.Descent})
		}
		want := []spellingRow{
			{stored + "/Child.txt", 1, root.DescentNotApplicable},
			{stored + "/Sub", 1, root.DescentDescended},
			{stored + "/Sub/Leaf.txt", 2, root.DescentNotApplicable},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s %s: entries %+v, want %+v", prof, requested, got, want)
		}
	}
}

func TestWalkStartReportsStoredCase(t *testing.T) {
	dir := t.TempDir()
	spellingFixture(t, dir, "StartFolder/Inner")
	insensitive := aliases(t, dir, "StartFolder", "startfolder")
	t.Logf("case-insensitive host directory: %v", insensitive)
	// The exact spelling is reported as is.
	checkSpelling(t, dir, "StartFolder/Inner", "StartFolder/Inner", true)
	// Another case reports the stored one, on every component.
	checkSpelling(t, dir, "startfolder/inner", "StartFolder/Inner", insensitive)
	checkSpelling(t, dir, "STARTFOLDER/Inner", "StartFolder/Inner", insensitive)
}

// On a normalization-insensitive directory (APFS), a name stored precomposed
// and requested decomposed reports the precomposed bytes.
func TestWalkStartReportsStoredNormalization(t *testing.T) {
	dir := t.TempDir()
	nfc, nfd := "Caf\u00e9", "Cafe\u0301"
	spellingFixture(t, dir, nfc)
	insensitive := aliases(t, dir, nfc, nfd)
	t.Logf("normalization-insensitive host directory: %v", insensitive)
	checkSpelling(t, dir, nfc, nfc, true)
	checkSpelling(t, dir, nfd, nfc, insensitive)
}

// The walk is sorted by observed path, carries depths and descents, reports
// links and prunes at max_depth.
func TestWalkReportsSortedEntriesAndPrunes(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a/b1/deep", "a/b2"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "b1", "deep", "omitted.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "top.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := root.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w, werr := r.Walk(root.ProfileNoLinks, "a", 16, 2)
	if werr != nil {
		t.Fatal(werr)
	}
	want := root.Walk{
		ResolvedPath: []string{"a"},
		Entries: []root.WalkEntry{
			{ObservedPath: []string{"a", "b1"}, Kind: root.KindDirectory, Depth: 1, Descent: root.DescentDescended},
			{ObservedPath: []string{"a", "b1", "deep"}, Kind: root.KindDirectory, Depth: 2, Descent: root.DescentNotDescendedDepthLimit},
			{ObservedPath: []string{"a", "b2"}, Kind: root.KindDirectory, Depth: 1, Descent: root.DescentDescended},
			{ObservedPath: []string{"a", "top.txt"}, Kind: root.KindRegularFile, Depth: 1, Descent: root.DescentNotApplicable},
		},
		DepthPruned: true,
	}
	if !reflect.DeepEqual(w, want) {
		t.Fatalf("walk = %+v, want %+v", w, want)
	}
	// Exactly max_entries fits; one fewer refuses the whole walk without a path.
	if _, err := r.Walk(root.ProfileNoLinks, "a", 4, 2); err != nil {
		t.Fatalf("exact fit: %v", err)
	}
	_, err = r.Walk(root.ProfileNoLinks, "a", 3, 2)
	if err == nil || err.Kind != root.ErrBoundExceeded || err.ObservedPath() != nil {
		t.Fatalf("over the bound: %v (observed %q)", err, err.ObservedPath())
	}
	// The root itself under containment/v0 has an empty resolved path.
	all, err := r.Walk(root.ProfileContainment, ".", 16, 1)
	if err != nil || len(all.ResolvedPath) != 0 || all.ResolvedPath == nil || len(all.Entries) != 1 {
		t.Fatalf("walk of the root: %+v, %v", all, err)
	}
	// An empty directory walks to no entries, not nil.
	empty, err := r.Walk(root.ProfileNoLinks, "a/b2", 16, 1)
	if err != nil || empty.Entries == nil || len(empty.Entries) != 0 {
		t.Fatalf("walk of an empty directory: %+v, %v", empty, err)
	}
}

// ObservedPath is a copy and Error text never carries it.
func TestWalkErrorObservedPathIsACopyAndNotInText(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a", "CON"), 0o755); err != nil {
		if os.IsNotExist(err) || strings.Contains(err.Error(), "CON") {
			t.Skip("reserved device names cannot be created on this host")
		}
		t.Fatal(err)
	}
	r, err := root.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, werr := r.Walk(root.ProfileNoLinks, "a", 16, 2)
	if werr == nil || werr.Kind != root.ErrInvalidName {
		t.Fatalf("got %v, want invalid_name", werr)
	}
	got := werr.ObservedPath()
	if !reflect.DeepEqual(got, []string{"a", "CON"}) {
		t.Fatalf("observed_path %q", got)
	}
	got[0] = "tampered"
	if again := werr.ObservedPath(); again[0] != "a" {
		t.Fatal("ObservedPath returned shared storage")
	}
	if strings.Contains(werr.Error(), "CON") || !utf8.ValidString(werr.Error()) {
		t.Fatalf("error text carries the observed path: %q", werr.Error())
	}
}
