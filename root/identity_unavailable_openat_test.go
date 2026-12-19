// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root_test

import (
	"os"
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

// identitySplitFixture builds a tree where o and r are marked as a type that
// refuses identity (overlayfs) and t and o/m as one that allows it (ext4),
// with o/ln -> ../t/f and o/bad -> ../r/g. The returned function removes the
// marks.
func identitySplitFixture(t *testing.T) (*root.Root, string, func()) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"o/m", "r", "t"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(dir, "t", "f"), "target")
	mustWrite(t, filepath.Join(dir, "r", "g"), "refused")
	mustWrite(t, filepath.Join(dir, "o", "plain"), "plain")
	for link, target := range map[string]string{"o/ln": "../t/f", "o/bad": "../r/g"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	r := mustOpenRoot(t, dir)
	idOf := func(name string) root.ObjectId {
		t.Helper()
		res, err := r.Lookup(root.ProfileNoLinks, name)
		if err != nil {
			t.Fatalf("Lookup %s: %v", name, err)
		}
		return res.Identity
	}
	types := map[string]string{"o": "overlayfs", "r": "overlayfs", "t": "ext4", "o/m": "ext4"}
	ids := map[string]root.ObjectId{}
	for name := range types {
		ids[name] = idOf(name)
	}
	var unmarks []func()
	for name, typ := range types {
		unmarks = append(unmarks, root.MarkFilesystemType(ids[name], typ))
	}
	return r, dir, func() {
		for i := len(unmarks) - 1; i >= 0; i-- {
			unmarks[i]()
		}
	}
}

// TestOpenRegularIdentityFollowsAFinalLink: under containment/v0 a final link
// in an identity-refused parent is followed first, and the identity
// requirement applies to the target's parent and leaf.
func TestOpenRegularIdentityFollowsAFinalLink(t *testing.T) {
	r, dir, unmark := identitySplitFixture(t)
	defer unmark()
	held, _, err := r.OpenRegular(root.ProfileContainment, "o/ln")
	if err != nil {
		t.Fatalf("link into an identity-capable directory: %v", err)
	}
	pid, ok := held.ParentIdentity()
	_ = held.Close()
	if want, _, ierr := independentIdentity(filepath.Join(dir, "t")); ierr != nil || !ok || pid != want {
		t.Fatalf("parent_identity %+v (%v), want the target directory's %+v", pid, ok, want)
	}
	if _, _, err := r.OpenRegular(root.ProfileContainment, "o/bad"); err == nil || err.Kind != root.ErrUnsupportedCapability {
		t.Fatalf("link into an identity-refused directory: %v, want unsupported_capability", err)
	}
	for _, name := range []string{"o/plain", "o/missing"} {
		if _, _, err := r.OpenRegular(root.ProfileContainment, name); err == nil || err.Kind != root.ErrUnsupportedCapability {
			t.Fatalf("%s: %v, want unsupported_capability", name, err)
		}
	}
	if _, err := r.Lookup(root.ProfileContainment, "o/ln"); err == nil || err.Kind != root.ErrUnsupportedCapability {
		t.Fatalf("lookup of the link: %v, want unsupported_capability", err)
	}
}

// TestOpenRegularRechecksTheParentAfterALinkIsSwapped: a final link in an
// identity-refused parent is replaced by a regular file after it was seen as
// a link and before the leaf open. The opened leaf is a regular file directly
// in the refused parent, so the result is refused.
func TestOpenRegularRechecksTheParentAfterALinkIsSwapped(t *testing.T) {
	r, dir, unmark := identitySplitFixture(t)
	defer unmark()
	swapped := false
	defer root.ArmLeafOpenHook(func(name string) {
		if name != "ln" || swapped {
			return
		}
		swapped = true
		link := filepath.Join(dir, "o", "ln")
		if err := os.Remove(link); err != nil {
			t.Errorf("remove link: %v", err)
			return
		}
		if err := os.WriteFile(link, []byte("swapped"), 0o644); err != nil {
			t.Errorf("write file: %v", err)
		}
	})()
	held, _, err := r.OpenRegular(root.ProfileContainment, "o/ln")
	if held != nil {
		_ = held.Close()
	}
	if !swapped {
		t.Fatal("the leaf-open hook never ran")
	}
	if err == nil || err.Kind != root.ErrUnsupportedCapability || err.Filesystem() != "overlayfs" {
		t.Fatalf("swapped leaf in a refused parent: %v, want unsupported_capability naming overlayfs", err)
	}
}

// TestLookupRefusesAnIdentityRefusedParentOverACapableMount: o/m is marked
// identity-capable, as a mount point would be, but its parent o is not, so
// the lookup is refused on the parent.
func TestLookupRefusesAnIdentityRefusedParentOverACapableMount(t *testing.T) {
	r, _, unmark := identitySplitFixture(t)
	defer unmark()
	for _, profile := range []root.Profile{root.ProfileNoLinks, root.ProfileContainment} {
		_, err := r.Lookup(profile, "o/m")
		if err == nil || err.Kind != root.ErrUnsupportedCapability || err.Filesystem() != "overlayfs" {
			t.Fatalf("%s: %v, want unsupported_capability naming overlayfs", profile, err)
		}
	}
	if _, err := r.Lookup(root.ProfileNoLinks, "t/f"); err != nil {
		t.Fatalf("lookup under a capable parent: %v", err)
	}
}
