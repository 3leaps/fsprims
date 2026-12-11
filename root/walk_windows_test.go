// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// A directory swapped for a file or a directory symbolic link after the
// listing of its parent observed it, just before its descent open, refuses
// the walk and names it.
func TestWindowsWalkDescentIntoReplacedDirectoryIsRefused(t *testing.T) {
	cases := []struct {
		replacement string
		profile     root.Profile
		kind        root.ErrorKind
		reason      root.PolicyReason
	}{
		{"file", root.ProfileContainment, root.ErrWrongType, ""},
		{"file", root.ProfileNoLinks, root.ErrWrongType, ""},
		{"symlink", root.ProfileContainment, root.ErrPolicyDenied, root.ReasonLinkRefused},
		{"symlink", root.ProfileNoLinks, root.ErrPolicyDenied, root.ReasonReparseRefused},
	}
	for _, tc := range cases {
		ws := newWinWorkspace(t)
		ws.mkdir(t, "a/sub")
		ws.write(t, "a/sub/file.txt", "in")
		ws.write(t, "a/top.txt", "top")
		outside := filepath.Join(ws.top, "outside")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		sub := filepath.Join(ws.root, "a", "sub")
		r := openWinRoot(t, ws.root)
		replaced := false
		disarm := root.ArmWalkDescentHook(func(name string) {
			if name != "sub" || replaced {
				return
			}
			replaced = true
			if err := os.RemoveAll(sub); err != nil {
				t.Error(err)
				return
			}
			if tc.replacement == "file" {
				if err := os.WriteFile(sub, []byte("f"), 0o600); err != nil {
					t.Error(err)
				}
				return
			}
			symlinkAt(t, outside, sub, true)
		})
		_, err := r.Walk(tc.profile, "a", 16, 3)
		disarm()
		what := string(tc.profile) + " " + tc.replacement
		if err == nil || err.Kind != tc.kind || err.Reason != tc.reason {
			t.Fatalf("%s: got %v, want %s %s", what, err, tc.kind, tc.reason)
		}
		if got := err.ObservedPath(); !reflect.DeepEqual(got, []string{"a", "sub"}) {
			t.Fatalf("%s: observed_path %q", what, got)
		}
	}
}

// Links and junctions below the start directory are reported and never
// descended.
func TestWindowsWalkReportsReparsePointsWithoutDescent(t *testing.T) {
	ws := newWinWorkspace(t)
	ws.mkdir(t, "a")
	if err := os.MkdirAll(filepath.Join(ws.top, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	ws.symlinkDir(t, filepath.Join(ws.top, "outside"), "a/link")
	junction(t, filepath.Join(ws.top, "outside"), filepath.Join(ws.root, "a", "junction"))
	r := openWinRoot(t, ws.root)
	for _, prof := range []root.Profile{root.ProfileContainment, root.ProfileNoLinks} {
		w, err := r.Walk(prof, "a", 16, 4)
		if err != nil {
			t.Fatalf("%s: %v", prof, err)
		}
		if len(w.Entries) != 2 {
			t.Fatalf("%s: entries %+v", prof, w.Entries)
		}
		for _, e := range w.Entries {
			if e.Descent != root.DescentNotApplicable || e.Kind == root.KindDirectory {
				t.Fatalf("%s: %+v descended or reported as a directory", prof, e)
			}
		}
	}
}
