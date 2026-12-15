// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root_test

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// openDescriptors counts open descriptors by probing each one with fstat.
// Listing /dev/fd would open a descriptor of its own, and on macOS that
// listing can fail on the descriptor it just closed.
func openDescriptors(t *testing.T) int {
	t.Helper()
	open := 0
	var st syscall.Stat_t
	for fd := 0; fd < 4096; fd++ {
		if err := syscall.Fstat(fd, &st); err == nil {
			open++
		} else if err != syscall.EBADF {
			t.Fatalf("fstat %d: %v", fd, err)
		}
	}
	return open
}

// Every directory handle acquired while walking is closed when the operation
// returns, on success and on refusal. GC is off so finalizers cannot hide a leak.
func TestWalkClosesIntermediateHandles(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	dir := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(filepath.Join(dir, "a", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "sub", "marker"), []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, rerr := root.OpenRoot(dir)
	if rerr != nil {
		t.Fatalf("open root: %v", rerr)
	}
	defer func() { _ = r.Close() }()

	before := openDescriptors(t)
	for i := 0; i < 50; i++ {
		if _, err := r.OpenRead(root.ProfileContainment, "a/sub/marker", 16); err != nil {
			t.Fatalf("open_read: %v", err)
		}
		if _, err := r.ReadDir(root.ProfileContainment, "a/sub", 16); err != nil {
			t.Fatalf("read_dir: %v", err)
		}
		if _, err := r.OpenRead(root.ProfileContainment, "a/sub/missing", 16); err == nil {
			t.Fatal("open_read of a missing name succeeded")
		}
		if _, err := r.CreateExclusive(root.ProfileContainment, "a/sub/marker"); err == nil {
			t.Fatal("create_exclusive over an existing name succeeded")
		}
		if w, err := r.Walk(root.ProfileNoLinks, "a", 16, 3); err != nil || len(w.Entries) != 2 {
			t.Fatalf("walk: %+v, %v", w, err)
		}
		if _, err := r.Walk(root.ProfileNoLinks, "a", 1, 3); err == nil || err.Kind != root.ErrBoundExceeded {
			t.Fatalf("walk over its bound: %v", err)
		}
		if _, err := r.Walk(root.ProfileNoLinks, "a/sub/marker", 16, 3); err == nil {
			t.Fatal("walk of a file succeeded")
		}
	}
	if after := openDescriptors(t); after > before {
		t.Fatalf("open descriptors grew from %d to %d", before, after)
	}
}
