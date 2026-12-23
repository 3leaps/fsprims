// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin && !windows

package root_test

import (
	"path/filepath"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// TestOsRootEngineRefusesNewOperations: the portable os.Root engine offers
// no open_regular, lookup or identity-bearing read_dir.
func TestOsRootEngineRefusesNewOperations(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "a", "f"), "data")
	r := mustOpenRoot(t, dir)
	id, ierr := r.Identity()
	if ierr != nil {
		t.Fatal(ierr)
	}
	check := func(what string, err *root.Error) {
		t.Helper()
		if err == nil || err.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("%s: %v, want unsupported_capability", what, err)
		}
	}
	_, _, err := r.OpenRegular(root.ProfileNoLinks, "a/f")
	check("open_regular", err)
	_, err = r.Lookup(root.ProfileNoLinks, "a/f")
	check("lookup", err)
	_, err = r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, Metadata: true})
	check("read_dir metadata", err)
	_, err = r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, ExpectedDirectoryIdentity: &id})
	check("read_dir expected identity", err)
	if _, err := r.ReadDir(root.ProfileNoLinks, "a", 8); err != nil {
		t.Fatalf("plain read_dir: %v", err)
	}
}
