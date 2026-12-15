// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func openDirFd(t *testing.T, p string) int {
	t.Helper()
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func statOf(t *testing.T, p string) *unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return &st
}

// The search-only spelling rule: an ASCII name with letters is accepted only
// where no other-case variant reaches the same object; an ASCII name without
// letters unless it has a "~"; never a non-ASCII name.
func TestLookupIsExactNeedsCaseExactASCIILookup(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"StartFolder", "2026-12", "abc~1", "12~1", "Caf\u00e9"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, lerr := os.Lstat(filepath.Join(dir, "startfolder"))
	insensitive := lerr == nil
	parent := openDirFd(t, dir)
	stat := func(name string) *unix.Stat_t { return statOf(t, filepath.Join(dir, name)) }
	if got := lookupIsExact(parent, "StartFolder", stat("StartFolder")); got != !insensitive {
		t.Fatalf("StartFolder: %v; a case-insensitive directory must not verify a name with letters", got)
	}
	if !lookupIsExact(parent, "2026-12", stat("2026-12")) {
		t.Fatal("2026-12 not verified")
	}
	// A FAT short name has a "~": with letters, the case check decides;
	// without, it is refused.
	if got := lookupIsExact(parent, "abc~1", stat("abc~1")); got != !insensitive {
		t.Fatalf("abc~1: %v", got)
	}
	if lookupIsExact(parent, "12~1", stat("12~1")) {
		t.Fatal("12~1 verified")
	}
	if lookupIsExact(parent, "Caf\u00e9", stat("Caf\u00e9")) {
		t.Fatal("a non-ASCII name verified")
	}
	// Another object under the other-case name does not alias this one.
	if !insensitive {
		if err := os.Mkdir(filepath.Join(dir, "startfolder"), 0o755); err != nil {
			t.Fatal(err)
		}
		if !lookupIsExact(parent, "StartFolder", stat("StartFolder")) {
			t.Fatal("a distinct other-case directory refused the name")
		}
	}
}

// A spelling is accepted only when it names the child in parent now: a
// directory moved under another parent after it was opened is refused, not
// reported by its new name.
func TestStoredSpellingRefusesAChildMovedAway(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "p", "A"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "q"), 0o755); err != nil {
		t.Fatal(err)
	}
	parent := openDirFd(t, filepath.Join(dir, "p"))
	child := openDirFd(t, filepath.Join(dir, "p", "A"))
	if got, err := storedSpelling(parent, child, "A"); err != nil || got != "A" {
		t.Fatalf("stored spelling: %q, %v", got, err)
	}
	if err := os.Rename(filepath.Join(dir, "p", "A"), filepath.Join(dir, "q", "B")); err != nil {
		t.Fatal(err)
	}
	if _, err := storedSpelling(parent, child, "A"); err == nil || err.Kind != ErrIo {
		t.Fatalf("moved child: %v, want io_error", err)
	}
}

// An entry gone between the listing and the fallback type lookup is
// not_found, never skipped.
func TestEntryTypeOfAVanishedEntryIsNotFound(t *testing.T) {
	dir := openDirFd(t, t.TempDir())
	if _, err := entryType(dir, "gone", typeUnknown); err == nil || err.Kind != ErrNotFound {
		t.Fatalf("got %v, want not_found", err)
	}
	if ft, err := entryType(dir, "gone", typeRegular); err != nil || ft != typeRegular {
		t.Fatalf("a reported type is used as is: %v, %v", ft, err)
	}
}

// The listing reports every entry once with the directory's type, skipping
// "." and "..".
func TestForEachDirentListsEveryEntry(t *testing.T) {
	base := t.TempDir()
	want := map[string]fileType{"d": typeDirectory, "f": typeRegular, "l": typeSymlink}
	if err := os.Mkdir(filepath.Join(base, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(base, "l")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 600; i++ {
		name := filepath.Base(filepath.Join(base, "many-"+string(rune('a'+i%26))+"-"+itoa(i)))
		if err := os.WriteFile(filepath.Join(base, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want[name] = typeRegular
	}
	dir := openDirFd(t, base)
	got := map[string]fileType{}
	err := forEachDirent(dir, func(raw []byte, ft fileType) *Error {
		ft, terr := entryType(dir, string(raw), ft)
		if terr != nil {
			return terr
		}
		if _, dup := got[string(raw)]; dup {
			t.Errorf("%s listed twice", raw)
		}
		got[string(raw)] = ft
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("listed %d entries, want %d", len(got), len(want))
	}
	for name, ft := range want {
		if got[name] != ft {
			t.Fatalf("%s: type %v, want %v", name, got[name], ft)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
