// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// max_entries outside 0..=65536 is refused before resolution.
func TestReadDirRefusesOutOfRangeMaxEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(filepath.Join(dir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, rerr := root.OpenRoot(dir)
	if rerr != nil {
		t.Fatalf("open root: %v", rerr)
	}
	defer func() { _ = r.Close() }()

	for _, n := range []int{-1, root.MaxReadDirEntries + 1} {
		_, err := r.ReadDir(root.ProfileContainment, "missing", n)
		if err == nil || err.Kind != root.ErrInvalidName {
			t.Fatalf("max_entries=%d: got %v, want invalid_name before resolution", n, err)
		}
	}
	if _, err := r.ReadDir(root.ProfileContainment, "a", root.MaxReadDirEntries); err != nil {
		t.Fatalf("max_entries=%d: %v", root.MaxReadDirEntries, err)
	}
}
