// SPDX-License-Identifier: MIT OR Apache-2.0

package root_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/3leaps/fsprims/root"
)

func mustOpenRoot(t *testing.T, dir string) *root.Root {
	t.Helper()
	r, err := root.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func mustWrite(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLookupDetectsParentSwap holds an open_regular handle on d/leaf, then
// replaces d by a new directory holding a hard link to the same leaf. A fresh
// lookup reports the same leaf under a different parent; the leaf-only
// comparison (same_object against a reopened handle) cannot tell.
func TestLookupDetectsParentSwap(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "d", "leaf"), "leaf")
	r := mustOpenRoot(t, dir)

	held, st, err := r.OpenRegular(root.ProfileNoLinks, "d/leaf")
	if err != nil {
		t.Fatalf("OpenRegular: %v", err)
	}
	defer held.Close()
	openParent, ok := held.ParentIdentity()
	if !ok {
		t.Fatal("OpenRegular handle reports no parent identity")
	}
	before, err := r.Lookup(root.ProfileNoLinks, "d")
	if err != nil {
		t.Fatalf("Lookup d: %v", err)
	}
	if before.Identity != openParent {
		t.Fatalf("lookup of d = %+v, open-time parent %+v", before.Identity, openParent)
	}

	stillHeld := releaseForWindowsRename(t, held, dir, "d", "old")
	if err := os.Rename(filepath.Join(dir, "d"), filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "old", "leaf"), filepath.Join(dir, "d", "leaf")); err != nil {
		t.Fatal(err)
	}

	got, err := r.Lookup(root.ProfileNoLinks, "d/leaf")
	if err != nil {
		t.Fatalf("Lookup after swap: %v", err)
	}
	if got.Identity != st.Identity {
		t.Fatalf("leaf identity %+v, held %+v: the hard link is the same file", got.Identity, st.Identity)
	}
	if got.ParentIdentity == openParent {
		t.Fatal("lookup reported the replaced parent: a parent swap went undetected")
	}
	newParent, err := r.Lookup(root.ProfileNoLinks, "d")
	if err != nil {
		t.Fatalf("Lookup new d: %v", err)
	}
	if got.ParentIdentity != newParent.Identity {
		t.Fatalf("lookup parent %+v is not the new d %+v", got.ParentIdentity, newParent.Identity)
	}
	oldParent, err := r.Lookup(root.ProfileNoLinks, "old")
	if err != nil {
		t.Fatalf("Lookup old: %v", err)
	}
	if oldParent.Identity != openParent {
		t.Fatalf("the renamed parent %+v is not the open-time parent %+v", oldParent.Identity, openParent)
	}

	// Control: comparing leaves alone reports the same object.
	reopened, _, err := r.OpenRegular(root.ProfileNoLinks, "d/leaf")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	reopenedID, ierr := reopened.Identity()
	if ierr != nil || reopenedID != st.Identity {
		t.Fatalf("reopened identity %+v (%v), held %+v", reopenedID, ierr, st.Identity)
	}
	if stillHeld {
		same, serr := root.SameObject(held, reopened)
		if serr != nil || !same {
			t.Fatalf("SameObject = %v, %v; want true across the parent swap", same, serr)
		}
	}
}

// releaseForWindowsRename returns whether held stays open across renaming
// dir/from. Windows refuses to rename a directory while a file under it is
// open, whatever the share mode, so there the test confirms the refusal and
// closes held; the identities recorded at open still carry the comparison.
func releaseForWindowsRename(t *testing.T, held *root.HeldFile, dir, from, to string) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return true
	}
	err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to))
	if err == nil {
		t.Fatal("Windows renamed a directory with a file under it held open; hold the handle across the rename here too")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("held-descendant rename refused for another reason: %v", err)
	}
	_ = held.Close()
	return false
}

// TestLookupAfterParentRename renames the parent of a held leaf: the old name
// is gone, and the new name reports the same leaf and parent.
func TestLookupAfterParentRename(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "a", "leaf"), "leaf")
	r := mustOpenRoot(t, dir)
	held, st, err := r.OpenRegular(root.ProfileNoLinks, "a/leaf")
	if err != nil {
		t.Fatalf("OpenRegular: %v", err)
	}
	defer held.Close()
	openParent, _ := held.ParentIdentity()
	releaseForWindowsRename(t, held, dir, "a", "z")
	if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "z")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Lookup(root.ProfileNoLinks, "a/leaf"); err == nil || err.Kind != root.ErrNotFound {
		t.Fatalf("old name: %v, want not_found", err)
	}
	got, err := r.Lookup(root.ProfileNoLinks, "z/leaf")
	if err != nil {
		t.Fatalf("new name: %v", err)
	}
	if got.Identity != st.Identity || got.ParentIdentity != openParent {
		t.Fatalf("new name reports %+v under %+v; held %+v under %+v", got.Identity, got.ParentIdentity, st.Identity, openParent)
	}
}

// TestReadDirMaxEntriesBoundary lists 100000 entries at max_entries=100000,
// and refuses the whole listing with bound_exceeded at 100001, in plain and
// metadata mode.
func TestReadDirMaxEntriesBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("creates 100001 files")
	}
	const n = 100000
	if n > root.MaxReadDirEntries {
		t.Fatalf("MaxReadDirEntries %d is below the boundary under test", root.MaxReadDirEntries)
	}
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	if err := os.Mkdir(big, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		f, err := os.OpenFile(filepath.Join(big, fmt.Sprintf("e%06d", i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	r := mustOpenRoot(t, dir)
	for _, metadata := range []bool{false, true} {
		l, err := r.ReadDirListing(root.ProfileNoLinks, "big", root.ReadDirOptions{MaxEntries: n, Metadata: metadata})
		if err != nil {
			t.Fatalf("metadata=%v: %d entries at max_entries=%d: %v", metadata, n, n, err)
		}
		if len(l.Entries) != n {
			t.Fatalf("metadata=%v: listed %d entries, want %d", metadata, len(l.Entries), n)
		}
	}
	f, err := os.Create(filepath.Join(big, "e100000"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	for _, metadata := range []bool{false, true} {
		l, err := r.ReadDirListing(root.ProfileNoLinks, "big", root.ReadDirOptions{MaxEntries: n, Metadata: metadata})
		if err == nil || err.Kind != root.ErrBoundExceeded {
			t.Fatalf("metadata=%v: %d entries at max_entries=%d: %v, want bound_exceeded", metadata, n+1, n, err)
		}
		if l.Entries != nil || l.DirectoryIdentity != nil {
			t.Fatalf("metadata=%v: a refused listing returned %d entries", metadata, len(l.Entries))
		}
	}
	if _, err := r.ReadDir(root.ProfileNoLinks, "big", root.MaxReadDirEntries+1); err == nil || err.Kind != root.ErrInvalidName {
		t.Fatalf("max_entries above the ceiling: %v, want invalid_name", err)
	}
}

// TestReadDirMetadataVanishedEntryIsIoError: an entry removed between
// enumeration and its metadata read refuses the whole listing with io_error,
// not not_found (the listed directory is still there).
func TestReadDirMetadataVanishedEntryIsIoError(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "d", "a"), "a")
	mustWrite(t, filepath.Join(dir, "d", "b"), "b")
	r := mustOpenRoot(t, dir)
	removed := false
	defer root.ArmReadDirMetadataHook(func(name string) {
		if !removed {
			removed = true
			if err := os.Remove(filepath.Join(dir, "d", name)); err != nil {
				t.Errorf("remove %s: %v", name, err)
			}
		}
	})()
	l, err := r.ReadDirListing(root.ProfileNoLinks, "d", root.ReadDirOptions{MaxEntries: 8, Metadata: true})
	if !removed {
		t.Fatal("the metadata hook never ran")
	}
	if err == nil || err.Kind != root.ErrIo {
		t.Fatalf("listing with a vanished entry: %+v, %v; want io_error", l, err)
	}
	if l.Entries != nil || l.DirectoryIdentity != nil {
		t.Fatalf("a refused listing returned %d entries", len(l.Entries))
	}
}

// TestByteLengthSerializesForRegularFilesOnly: lookup, stat and metadata
// read_dir results serialize byte_length for a regular file, zero included,
// and for no other kind.
func TestByteLengthSerializesForRegularFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "d", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "d", "empty"), "")
	mustWrite(t, filepath.Join(dir, "d", "five"), "12345")
	r := mustOpenRoot(t, dir)
	field := func(what string, v interface{}) (json.RawMessage, bool) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: marshal: %v", what, err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: %s: %v", what, raw, err)
		}
		b, ok := m["byte_length"]
		return b, ok
	}
	want := map[string]string{"empty": "0", "five": "5", "sub": ""}
	check := func(what, name string, v interface{}) {
		t.Helper()
		b, ok := field(what, v)
		if w := want[name]; w == "" && ok {
			t.Fatalf("%s %s: serialized byte_length %s for a non-regular entry", what, name, b)
		} else if w != "" && (!ok || string(b) != w) {
			t.Fatalf("%s %s: serialized byte_length %q (present %v), want %s", what, name, b, ok, w)
		}
	}
	for name := range want {
		res, err := r.Lookup(root.ProfileNoLinks, "d/"+name)
		if err != nil {
			t.Fatalf("Lookup %s: %v", name, err)
		}
		check("lookup", name, res)
		if raw, _ := json.Marshal(res); !strings.Contains(string(raw), `"parent_identity"`) {
			t.Fatalf("lookup %s: no parent_identity in %s", name, raw)
		}
	}
	for _, name := range []string{"empty", "five"} {
		held, st, err := r.OpenRegular(root.ProfileNoLinks, "d/"+name)
		if err != nil {
			t.Fatalf("OpenRegular %s: %v", name, err)
		}
		check("open_regular stat", name, st)
		hst, serr := held.Stat()
		_ = held.Close()
		if serr != nil {
			t.Fatalf("Stat %s: %v", name, serr)
		}
		check("stat", name, hst)
	}
	// The root is a directory: its stat carries no byte_length.
	dst, serr := r.Stat()
	if serr != nil {
		t.Fatalf("root Stat: %v", serr)
	}
	check("stat", "sub", dst)
	l, lerr := r.ReadDirListing(root.ProfileNoLinks, "d", root.ReadDirOptions{MaxEntries: 10, Metadata: true})
	if lerr != nil {
		t.Fatalf("ReadDirListing: %v", lerr)
	}
	for _, e := range l.Entries {
		check("read_dir entry", e.Name, e)
	}
}

// TestBoundedReaderOverflowIsSticky: once a read past the bound fails with
// bound_exceeded, every later read fails the same way, never with io.EOF or
// data, even though the source is drained.
func TestBoundedReaderOverflowIsSticky(t *testing.T) {
	br := root.NewBoundedReader(strings.NewReader("abcde"), 4)
	buf := make([]byte, 4)
	if n, err := br.Read(buf); n != 4 || err != nil || string(buf) != "abcd" {
		t.Fatalf("read 1: %d %q %v", n, buf[:n], err)
	}
	for i := 2; i <= 4; i++ {
		n, err := br.Read(buf)
		var fe *root.Error
		if n != 0 || !errors.As(err, &fe) || fe.Kind != root.ErrBoundExceeded {
			t.Fatalf("read %d: %d, %v; want 0, bound_exceeded", i, n, err)
		}
	}
}

// overReporting reports more bytes than the buffer it was given.
type overReporting struct{}

func (overReporting) Read(p []byte) (int, error) { return len(p) + 4, nil }

// TestBoundedReaderRefusesAnOverReportingReader: an underlying reader that
// reports more bytes than requested fails the read with io_error, and every
// later read fails the same way.
func TestBoundedReaderRefusesAnOverReportingReader(t *testing.T) {
	br := root.NewBoundedReader(overReporting{}, 4)
	buf := make([]byte, 4)
	for i := 1; i <= 3; i++ {
		n, err := br.Read(buf)
		var fe *root.Error
		if n != 0 || !errors.As(err, &fe) || fe.Kind != root.ErrIo {
			t.Fatalf("read %d: %d, %v; want 0, io_error", i, n, err)
		}
	}
}

// TestBoundedReaderRefusesOverflow: a stream at the bound reads to a clean
// EOF; one byte more fails with bound_exceeded and never with EOF.
func TestBoundedReaderRefusesOverflow(t *testing.T) {
	read := func(data string, bound uint64, chunk int) (string, error) {
		br := root.NewBoundedReader(strings.NewReader(data), bound)
		var out []byte
		buf := make([]byte, chunk)
		for {
			n, err := br.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				return string(out), err
			}
		}
	}
	for _, chunk := range []int{1, 3, 64} {
		got, err := read("abcdef", 6, chunk)
		if err != io.EOF || got != "abcdef" {
			t.Fatalf("chunk %d: at the bound: %q, %v", chunk, got, err)
		}
		got, err = read("abcdefg", 6, chunk)
		var fe *root.Error
		if !errors.As(err, &fe) || fe.Kind != root.ErrBoundExceeded {
			t.Fatalf("chunk %d: over the bound: %q, %v; want bound_exceeded", chunk, got, err)
		}
		if len(got) > 6 {
			t.Fatalf("chunk %d: delivered %d bytes past a bound of 6", chunk, len(got))
		}
		got, err = read("", 0, chunk)
		if err != io.EOF || got != "" {
			t.Fatalf("chunk %d: empty at bound 0: %q, %v", chunk, got, err)
		}
		if _, err = read("x", 0, chunk); !errors.As(err, &fe) || fe.Kind != root.ErrBoundExceeded {
			t.Fatalf("chunk %d: one byte at bound 0: %v", chunk, err)
		}
	}

	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "f"), "0123456789")
	r := mustOpenRoot(t, dir)
	held, st, err := r.OpenRegular(root.ProfileNoLinks, "f")
	if err != nil {
		t.Fatalf("OpenRegular: %v", err)
	}
	defer held.Close()
	if st.ByteLength != 10 {
		t.Fatalf("byte_length %d", st.ByteLength)
	}
	if _, rerr := io.ReadAll(held.BoundedReader(9)); rerr == nil {
		t.Fatal("a 10-byte file read under a 9-byte bound reached EOF")
	}
}

// TestMtimeFromWindowsTicks converts 100 ns ticks since 1601 exactly, flooring
// seconds before 1970.
func TestMtimeFromWindowsTicks(t *testing.T) {
	const epoch = 116444736000000000 // 1970-01-01T00:00:00Z in ticks
	for _, c := range []struct {
		ticks int64
		sec   int64
		nsec  uint32
	}{
		{epoch, 0, 0},
		{epoch - 1, -1, 999999900},
		{epoch + 1, 0, 100},
		{epoch + 17660500001234567, 1766050000, 123456700},
		{0, -11644473600, 0},
		{-1, -11644473601, 999999900},
		{9223372036854775807, 910692730085, 477580700},
		{-9223372036854775808, -933981677286, 522419200},
	} {
		got := root.MtimeFromWindowsTicks(c.ticks)
		if got.Seconds != c.sec || got.Nanoseconds != c.nsec {
			t.Errorf("ticks %d: %+v, want {%d %d}", c.ticks, got, c.sec, c.nsec)
		}
	}
}
