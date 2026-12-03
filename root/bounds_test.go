// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"math"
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

// max_bytes above 2^53-1 is refused before resolution; the bound itself reads
// the whole file (the read limit never wraps).
func TestOpenReadMaxBytesBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, rerr := root.OpenRoot(dir)
	if rerr != nil {
		t.Fatalf("open root: %v", rerr)
	}
	defer func() { _ = r.Close() }()
	for _, n := range []uint64{root.DefaultMaxBytes + 1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		if _, err := r.OpenRead(root.ProfileContainment, "missing", n); err == nil || err.Kind != root.ErrInvalidName {
			t.Fatalf("max_bytes=%d: got %v, want invalid_name before resolution", n, err)
		}
	}
	data, err := r.OpenRead(root.ProfileContainment, "f", root.DefaultMaxBytes)
	if err != nil || string(data) != "hello" {
		t.Fatalf("max_bytes=2^53-1: got %q, %v; want the whole file", data, err)
	}
	if _, err := r.OpenRead(root.ProfileContainment, "f", 4); err == nil || err.Kind != root.ErrBoundExceeded {
		t.Fatalf("max_bytes=4: got %v, want bound_exceeded", err)
	}
}

// same_object reads identities from live handles: a closed handle fails, and
// open_root validates its path before capability selection.
func TestSameObjectRefusesClosedHandleAndRootOrder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, rerr := root.OpenRoot(dir)
	if rerr != nil {
		t.Fatalf("open root: %v", rerr)
	}
	defer func() { _ = r.Close() }()
	_, a, err := r.OpenReadWith(root.ProfileContainment, "f", root.ReadOptions{MaxBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := r.OpenReadWith(root.ProfileContainment, "f", root.ReadOptions{MaxBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if same, err := root.SameObject(a, b); err != nil || !same {
		t.Fatalf("live handles: got %v, %v; want true", same, err)
	}
	_ = a.Close()
	if _, err := root.SameObject(a, b); err == nil || err.Kind != root.ErrIo {
		t.Fatalf("closed handle: got %v, want io_error", err)
	}
	if _, err := root.OpenRootWith("", root.RootOptions{Capabilities: root.RequestCapabilities{NoXdev: true}}); err == nil || err.Kind != root.ErrInvalidName {
		t.Fatalf("empty root path with no_xdev: got %v, want invalid_name", err)
	}
}
