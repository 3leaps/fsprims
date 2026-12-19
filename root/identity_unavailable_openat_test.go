// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root_test

import (
	"path/filepath"
	"testing"

	"github.com/3leaps/fsprims/root"
)

// TestIdentityUnavailableIsNotAMismatch marks one object's filesystem as a
// type that allows reading but refuses identity (virtiofs). Every operation
// that reports or checks that object's identity is refused whole with
// unsupported_capability, never identity_mismatch, even with an expected
// identity that does not match; operations that need no identity still work.
func TestIdentityUnavailableIsNotAMismatch(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "a", "f"), "data")
	r := mustOpenRoot(t, dir)
	idOf := func(name string) root.ObjectId {
		t.Helper()
		res, err := r.Lookup(root.ProfileNoLinks, name)
		if err != nil {
			t.Fatalf("Lookup %s: %v", name, err)
		}
		return res.Identity
	}
	aID, fID := idOf("a"), idOf("a/f")
	wrong := aID
	wrong.Inode += "1"

	unsupported := func(what string, err *root.Error) {
		t.Helper()
		if err == nil || err.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("%s: %v, want unsupported_capability", what, err)
		}
	}

	t.Run("directory", func(t *testing.T) {
		defer root.MarkFilesystemType(aID, "virtiofs")()
		_, err := root.OpenRootWith(filepath.Join(dir, "a"), root.RootOptions{ExpectedIdentity: &wrong})
		unsupported("open_root expected identity", err)
		_, err = r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, ExpectedDirectoryIdentity: &wrong})
		unsupported("read_dir expected identity", err)
		_, err = r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, Metadata: true})
		unsupported("read_dir metadata", err)
		_, _, err = r.OpenRegular(root.ProfileNoLinks, "a/f")
		unsupported("open_regular under the directory", err)
		_, _, err = r.OpenRegular(root.ProfileNoLinks, "a/missing")
		unsupported("open_regular of a missing leaf (refused before the leaf probe)", err)
		_, err = r.Lookup(root.ProfileNoLinks, "a/f")
		unsupported("lookup under the directory", err)
		_, err = r.Lookup(root.ProfileNoLinks, "a")
		unsupported("lookup of the directory", err)
		// Plain listing and reading need no identity.
		if _, err := r.ReadDir(root.ProfileNoLinks, "a", 8); err != nil {
			t.Fatalf("plain read_dir: %v", err)
		}
		if _, err := r.OpenRead(root.ProfileNoLinks, "a/f", 16); err != nil {
			t.Fatalf("open_read: %v", err)
		}
	})

	t.Run("entry", func(t *testing.T) {
		defer root.MarkFilesystemType(fID, "virtiofs")()
		_, err := r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, Metadata: true})
		unsupported("read_dir metadata with one identity-refused entry", err)
		_, err = r.Lookup(root.ProfileNoLinks, "a/f")
		unsupported("lookup of the entry", err)
		_, _, err = r.OpenRegular(root.ProfileNoLinks, "a/f")
		unsupported("open_regular of the entry", err)
		if l, err := r.ReadDirListing(root.ProfileNoLinks, "a", root.ReadDirOptions{MaxEntries: 8, ExpectedDirectoryIdentity: &aID}); err != nil || len(l.Entries) != 1 {
			t.Fatalf("expected-identity listing of a: %+v, %v", l, err)
		}
	})

	// With identity available, a mismatch is policy_denied / identity_mismatch.
	_, err := root.OpenRootWith(filepath.Join(dir, "a"), root.RootOptions{ExpectedIdentity: &wrong})
	if err == nil || err.Kind != root.ErrPolicyDenied || err.Reason != root.ReasonIdentityMismatch {
		t.Fatalf("open_root mismatch: %v", err)
	}
}
