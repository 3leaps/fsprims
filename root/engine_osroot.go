// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin && !windows

package root

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// On Unix systems other than Linux and macOS, names are resolved component by
// component through os.Root: each component is inspected with Lstat on the
// held parent, then opened through os.Root, and the opened object's identity
// is compared with the inspected one. The filesystem-type policy is not
// applied here.

// rootSys is the held root directory.
type rootSys struct {
	root *os.Root
}

func (s rootSys) close() error { return s.root.Close() }

// unpolicedFsType allows every guarantee: the filesystem-type policy is not
// applied on these hosts.
var unpolicedFsType = fsType{allows: allowsAll}

// identityType is the filesystem type that decides whether the root's
// identity is reported.
func (s rootSys) identityType() fsType { return unpolicedFsType }

// readDirBatch bounds each directory read, so a huge directory is never
// loaded whole before the max_entries bound applies.
const readDirBatch = 256

// walk is not offered on these hosts.
func (s rootSys) walk(Profile, []string, int, int, int) (Walk, *Error) {
	return Walk{}, newError(ErrUnsupportedCapability, "walk is not supported on this host")
}

// sanitizeRootPath trims trailing separators, so a symlinked root leaf spelled
// "link/" is checked as the link itself and refused, and refuses a root path
// whose last segment is "." or "..".
func sanitizeRootPath(path string) (string, *Error) {
	vol := filepath.VolumeName(path)
	trimmed := path
	for len(trimmed) > len(vol)+1 && os.IsPathSeparator(trimmed[len(trimmed)-1]) {
		trimmed = trimmed[:len(trimmed)-1]
	}
	last := trimmed[len(vol):]
	for i := len(last) - 1; i >= 0; i-- {
		if os.IsPathSeparator(last[i]) {
			last = last[i+1:]
			break
		}
	}
	if last == ".." || (last == "." && trimmed != ".") {
		return "", newError(ErrInvalidName, "root path must not end with dot or dot-dot segments")
	}
	return trimmed, nil
}

func openRootSys(path string, opts RootOptions) (rootSys, ObjectId, *Error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return rootSys{}, ObjectId{}, newError(ErrInvalidName, "root path must not be empty or contain NUL")
	}
	path, perr := sanitizeRootPath(path)
	if perr != nil {
		return rootSys{}, ObjectId{}, perr
	}
	if opts.Capabilities.NoXdev || opts.Capabilities.Adversary == AdversaryConcurrentRenameResistant {
		return rootSys{}, ObjectId{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for open_root")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return rootSys{}, ObjectId{}, newError(ErrNotFound, "root directory not found")
		}
		return rootSys{}, ObjectId{}, newError(ErrIo, "lstat on root path failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return rootSys{}, ObjectId{}, newPolicyError(ReasonLinkRefused, "root leaf is a symbolic link")
	}
	if isSpecialMode(fi.Mode()) {
		return rootSys{}, ObjectId{}, newPolicyError(ReasonSpecialFile, "root leaf is a special file")
	}
	if !fi.IsDir() {
		return rootSys{}, ObjectId{}, newError(ErrWrongType, "root leaf is not a directory")
	}

	r, err := os.OpenRoot(path)
	if err != nil {
		if os.IsNotExist(err) {
			return rootSys{}, ObjectId{}, newError(ErrNotFound, "root directory not found")
		}
		return rootSys{}, ObjectId{}, newError(ErrIo, "failed to open root directory")
	}
	openedFi, err := r.Stat(".")
	if err != nil {
		_ = r.Close()
		return rootSys{}, ObjectId{}, newError(ErrIo, "failed to stat opened root handle")
	}
	if !os.SameFile(fi, openedFi) {
		_ = r.Close()
		return rootSys{}, ObjectId{}, newError(ErrIo, "root directory changed during open")
	}
	id, idErr := objectIDFromRoot(r, openedFi)
	if idErr != nil {
		_ = r.Close()
		return rootSys{}, ObjectId{}, idErr
	}
	if err := checkIdentityMatch(opts.ExpectedIdentity, id); err != nil {
		_ = r.Close()
		return rootSys{}, ObjectId{}, err
	}
	return rootSys{root: r}, id, nil
}

// stat inspects the held root directory handle.
func (s rootSys) stat() (statInfo, *Error) {
	fi, err := s.root.Stat(".")
	if err != nil {
		return statInfo{}, newError(ErrIo, "fstat on held root handle failed")
	}
	id, idErr := objectIDFromRoot(s.root, fi)
	if idErr != nil {
		return statInfo{}, idErr
	}
	return statInfo{id: id, mtime: mtimeFromTime(fi.ModTime())}, nil
}

// heldStat reads the identity, size and mtime of a held file from its live handle.
func heldStat(f *os.File) (statInfo, *Error) {
	fi, err := f.Stat()
	if err != nil {
		return statInfo{}, newError(ErrIo, "fstat on held handle failed")
	}
	id, idErr := objectIDFromFile(f, fi)
	if idErr != nil {
		return statInfo{}, idErr
	}
	var size uint64
	if fi.Size() > 0 {
		size = uint64(fi.Size())
	}
	return statInfo{id: id, size: size, mtime: mtimeFromTime(fi.ModTime())}, nil
}

// mtimeFromTime is t as an Mtime: time.Time keeps the stat nanoseconds, and
// Unix and Nanosecond are already floor-divided.
func mtimeFromTime(t time.Time) Mtime {
	return Mtime{Seconds: t.Unix(), Nanoseconds: uint32(t.Nanosecond())}
}

// open_regular, lookup and identity-bearing read_dir are not offered on these
// hosts: os.Root opens no handle-relative no-follow leaf it can report a
// parent identity for.
func (s rootSys) openRegular(Profile, string, []string, int) (*os.File, statInfo, ObjectId, fsType, *Error) {
	return nil, statInfo{}, ObjectId{}, fsType{}, newError(ErrUnsupportedCapability, "open_regular is not supported on this host")
}

func (s rootSys) lookup(Profile, []string, int) (LookupResult, *Error) {
	return LookupResult{}, newError(ErrUnsupportedCapability, "lookup is not supported on this host")
}

type dirFrame struct {
	handle *os.Root
	owned  bool
}

func closeStack(stack []dirFrame) {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].owned {
			_ = stack[i].handle.Close()
		}
	}
}

func isSpecialMode(mode os.FileMode) bool {
	return mode&(os.ModeNamedPipe|os.ModeSocket|os.ModeDevice|os.ModeCharDevice|os.ModeIrregular) != 0
}

func stepDirectory(
	stack *[]dirFrame,
	pending *[]string,
	component string,
	profile Profile,
	hops *int,
	maxHops int,
) *Error {
	if component == "." {
		return nil
	}
	if component == ".." {
		if len(*stack) <= 1 {
			return newPolicyError(ReasonEscape, "dot-dot step escapes held root")
		}
		last := (*stack)[len(*stack)-1]
		if last.owned {
			_ = last.handle.Close()
		}
		*stack = (*stack)[:len(*stack)-1]
		return nil
	}

	current := (*stack)[len(*stack)-1].handle
	fi, err := current.Lstat(component)
	if err != nil {
		if os.IsNotExist(err) {
			return newError(ErrNotFound, "component not found")
		}
		return newError(ErrIo, "lstat on component failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if profile == ProfileNoLinks {
			return newPolicyError(ReasonLinkRefused, "symbolic link refused under no-links/v0")
		}
		if *hops >= maxHops {
			return newPolicyError(ReasonHopLimit, "symlink hop limit exceeded")
		}
		*hops++
		target, err := current.Readlink(component)
		if err != nil {
			return newError(ErrIo, "readlink failed")
		}
		targetParts, admErr := AdmittedComponents(normalizePlatformLinkTarget(target), profile, true)
		if admErr != nil {
			return admErr
		}
		*pending = append(targetParts, *pending...)
		return nil
	}
	if isSpecialMode(fi.Mode()) {
		return newPolicyError(ReasonSpecialFile, "special file refused")
	}
	if !fi.IsDir() {
		return newError(ErrWrongType, "expected directory, found non-directory")
	}

	child, err := current.OpenRoot(component)
	if err != nil {
		if os.IsNotExist(err) {
			return newError(ErrNotFound, "directory not found")
		}
		return newError(ErrIo, "failed to open child directory handle")
	}
	childFi, err := child.Stat(".")
	if err != nil || !os.SameFile(fi, childFi) {
		_ = child.Close()
		return newError(ErrIo, "directory identity changed during step")
	}
	if _, idErr := objectIDFromRoot(child, childFi); idErr != nil {
		_ = child.Close()
		return idErr
	}
	*stack = append(*stack, dirFrame{handle: child, owned: true})
	return nil
}

func (s rootSys) openRead(profile Profile, _ string, components []string, maxHops int, maxBytes uint64) ([]byte, *os.File, ObjectId, fsType, *Error) {
	stack := []dirFrame{{handle: s.root, owned: false}}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeStack(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]

		if len(pending) > 0 || component == "." || component == ".." {
			if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
				return nil, nil, ObjectId{}, fsType{}, err
			}
			if len(pending) == 0 {
				return nil, nil, ObjectId{}, fsType{}, newError(ErrWrongType, "resolved object is a directory, not a regular file")
			}
			continue
		}

		current := stack[len(stack)-1].handle
		fi, err := current.Lstat(component)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil, ObjectId{}, fsType{}, newError(ErrNotFound, "file not found")
			}
			return nil, nil, ObjectId{}, fsType{}, newError(ErrIo, "lstat on leaf failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if profile == ProfileNoLinks {
				return nil, nil, ObjectId{}, fsType{}, newPolicyError(ReasonLinkRefused, "symbolic link refused under no-links/v0")
			}
			if hops >= maxHops {
				return nil, nil, ObjectId{}, fsType{}, newPolicyError(ReasonHopLimit, "symlink hop limit exceeded")
			}
			hops++
			target, err := current.Readlink(component)
			if err != nil {
				return nil, nil, ObjectId{}, fsType{}, newError(ErrIo, "readlink failed")
			}
			targetParts, admErr := AdmittedComponents(normalizePlatformLinkTarget(target), profile, true)
			if admErr != nil {
				return nil, nil, ObjectId{}, fsType{}, admErr
			}
			pending = append(targetParts, pending...)
			continue
		}
		if isSpecialMode(fi.Mode()) {
			return nil, nil, ObjectId{}, fsType{}, newPolicyError(ReasonSpecialFile, "special file refused")
		}
		if fi.IsDir() {
			return nil, nil, ObjectId{}, fsType{}, newError(ErrWrongType, "expected regular file, found directory")
		}
		if !fi.Mode().IsRegular() {
			return nil, nil, ObjectId{}, fsType{}, newPolicyError(ReasonSpecialFile, "non-regular file refused")
		}

		f, err := current.OpenFile(component, os.O_RDONLY|platformNoFollowFlag, 0)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil, ObjectId{}, fsType{}, newError(ErrNotFound, "file not found")
			}
			return nil, nil, ObjectId{}, fsType{}, newError(ErrIo, "failed to open regular file")
		}
		openedFi, err := f.Stat()
		if err != nil || !os.SameFile(fi, openedFi) || !openedFi.Mode().IsRegular() {
			_ = f.Close()
			return nil, nil, ObjectId{}, fsType{}, newError(ErrIo, "leaf identity or type changed during open")
		}
		id, idErr := objectIDFromFile(f, openedFi)
		if idErr != nil {
			_ = f.Close()
			return nil, nil, ObjectId{}, fsType{}, idErr
		}
		data, rerr := readBounded(f, maxBytes)
		if rerr != nil {
			_ = f.Close()
			return nil, nil, ObjectId{}, fsType{}, rerr
		}
		return data, f, id, unpolicedFsType, nil
	}

	return nil, nil, ObjectId{}, fsType{}, newError(ErrWrongType, "resolved object is a directory, not a regular file")
}

func (s rootSys) createExclusive(profile Profile, _ string, components []string, maxHops int) (*os.File, ObjectId, fsType, *Error) {
	parentParts := components[:len(components)-1]
	leaf := components[len(components)-1]

	stack := []dirFrame{{handle: s.root, owned: false}}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeStack(stack) }()
	pending := append([]string(nil), parentParts...)
	hops := 0

	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, comp, profile, &hops, maxHops); err != nil {
			return nil, ObjectId{}, fsType{}, err
		}
	}

	if leaf == "." || leaf == ".." {
		return nil, ObjectId{}, fsType{}, newError(ErrAlreadyExists, "dot or dot-dot entry already exists")
	}

	parent := stack[len(stack)-1].handle
	if _, err := parent.Lstat(leaf); err == nil {
		return nil, ObjectId{}, fsType{}, newError(ErrAlreadyExists, "target entry already exists")
	}

	f, err := parent.OpenFile(leaf, os.O_WRONLY|os.O_CREATE|os.O_EXCL|platformNoFollowFlag, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, ObjectId{}, fsType{}, newError(ErrAlreadyExists, "target entry already exists")
		}
		return nil, ObjectId{}, fsType{}, newError(ErrIo, "failed to create file exclusively")
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, ObjectId{}, fsType{}, newError(ErrUnknownMutationOutcome, "file was created but post-create stat failed")
	}
	id, idErr := objectIDFromFile(f, fi)
	if idErr != nil {
		_ = f.Close()
		return nil, ObjectId{}, fsType{}, newError(ErrUnknownMutationOutcome, "file was created but post-create identity query failed")
	}
	return f, id, unpolicedFsType, nil
}

func (s rootSys) readDir(profile Profile, components []string, maxHops int, req readDirRequest) ([]DirEntry, *ObjectId, *Error) {
	if req.wantsIdentity() {
		return nil, nil, newError(ErrUnsupportedCapability, "read_dir entry metadata and directory identity are not supported on this host")
	}
	entries, err := s.readDirPlain(profile, components, maxHops, req.maxEntries)
	return entries, nil, err
}

func (s rootSys) readDirPlain(profile Profile, components []string, maxHops int, maxEntries int) ([]DirEntry, *Error) {
	stack := []dirFrame{{handle: s.root, owned: false}}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeStack(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, comp, profile, &hops, maxHops); err != nil {
			return nil, err
		}
	}

	target := stack[len(stack)-1].handle
	dirFile, err := target.Open(".")
	if err != nil {
		return nil, newError(ErrIo, "failed to open target directory for reading")
	}
	defer func() { _ = dirFile.Close() }()

	entries := make([]DirEntry, 0)
	for {
		batch, err := dirFile.ReadDir(readDirBatch)
		for _, de := range batch {
			entryName := de.Name()
			if entryName == "." || entryName == ".." {
				continue
			}
			if obsErr := ValidateObservedEntryName(entryName); obsErr != nil {
				return nil, obsErr
			}
			typ := de.Type()
			if typ == os.ModeIrregular {
				if fi, lerr := target.Lstat(entryName); lerr == nil {
					typ = fi.Mode().Type()
				}
			}
			var kind FileKind
			switch {
			case typ&os.ModeSymlink != 0:
				kind = KindSymlink
			case typ.IsDir():
				kind = KindDirectory
			case typ.IsRegular():
				kind = KindRegularFile
			default:
				kind = KindOther
			}
			entries = append(entries, DirEntry{Name: entryName, Kind: kind})
			if len(entries) > maxEntries {
				return nil, newError(ErrBoundExceeded, "directory entry count exceeds max_entries")
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, newError(ErrIo, "failed reading directory entries")
		}
	}
	return entries, nil
}
