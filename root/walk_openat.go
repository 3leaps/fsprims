// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Walk on the openat engine. The start name is resolved like any other
// directory name; below the start directory every directory is opened
// directory-only and no-follow relative to its parent's held descriptor, and
// whatever it is by then decides a refusal. Links are reported and never
// descended.

// walkDir is a directory the walk will enumerate: the start directory
// (already held) or a child to open relative to its parent's held descriptor.
type walkDir struct {
	parent *heldDir
	held   *heldDir
	path   []string
	depth  int
}

// heldDir is a held directory descriptor shared by the enumeration of the
// directory and by the descent opens of its children. It is closed when the
// last of them releases it, so open descriptors stay bounded by depth, not by
// width.
type heldDir struct {
	frame
	refs int
}

// walkHandles tracks every held directory so that a refusal closes them all.
type walkHandles map[*heldDir]struct{}

func (hs walkHandles) hold(f frame) *heldDir {
	d := &heldDir{frame: f, refs: 1}
	hs[d] = struct{}{}
	return d
}

func (hs walkHandles) release(d *heldDir) {
	d.refs--
	if d.refs == 0 {
		_ = unix.Close(d.fd)
		delete(hs, d)
	}
}

func (hs walkHandles) closeAll() {
	for d := range hs {
		_ = unix.Close(d.fd)
		delete(hs, d)
	}
}

func (s rootSys) walk(profile Profile, components []string, maxHops, maxEntries, maxDepth int) (Walk, *Error) {
	if err := s.fstype.require(guaranteeResolve); err != nil {
		return Walk{}, err
	}
	if err := s.fstype.require(guaranteeWalk); err != nil {
		return Walk{}, err
	}
	stack, serr := s.rootStack()
	if serr != nil {
		return Walk{}, serr
	}
	defer func() { closeFrames(stack) }()
	// Physical names of the directories on the stack above the root: pushed
	// and popped with the stack, never taken from link targets.
	resolved := []string{}
	pending := append([]string(nil), components...)
	hops := 0
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		before := len(stack)
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return Walk{}, err
		}
		switch n := len(stack); {
		case n > before:
			// Report the stored spelling, not the requested one: on a case- or
			// normalization-insensitive directory they differ.
			name, err := storedSpelling(stack[n-2].fd, stack[n-1].fd, component)
			if err != nil {
				return Walk{}, err
			}
			resolved = append(resolved, name)
		case n < before:
			resolved = resolved[:len(resolved)-1]
		}
	}
	start := stack[len(stack)-1]
	stack = stack[:len(stack)-1]
	// The walk enumerates the start directory: its own type must allow it.
	if err := start.fstype.require(guaranteeWalk); err != nil {
		_ = unix.Close(start.fd)
		return Walk{}, err
	}

	handles := walkHandles{}
	defer handles.closeAll()
	entries := []WalkEntry{}
	depthPruned := false
	work := []walkDir{{held: handles.hold(start), path: resolved}}
	for len(work) > 0 {
		item := work[len(work)-1]
		work = work[:len(work)-1]
		dir := item.held
		if dir == nil {
			leaf := item.path[len(item.path)-1]
			f, err := openWalkChild(item.parent.frame, leaf)
			handles.release(item.parent)
			if err != nil {
				return Walk{}, err.withObservedPath(item.path)
			}
			dir = handles.hold(f)
		}
		depth := item.depth + 1
		err := forEachDirent(dir.fd, func(raw []byte, ft fileType) *Error {
			// A name that cannot be reported faithfully fails the walk; the
			// directory being enumerated is the verified observation.
			if !utf8.Valid(raw) {
				return newError(ErrInvalidName, "non-UTF-8 directory entry encountered during walk").withObservedPath(item.path)
			}
			name := string(raw)
			if err := ValidateObservedEntryName(name); err != nil {
				return err.withObservedPath(item.path)
			}
			if len(entries) >= maxEntries {
				return newError(ErrBoundExceeded, "walk entry count exceeds max_entries")
			}
			ft, err := entryType(dir.fd, name, ft)
			if err != nil {
				return err.withObservedPath(item.path)
			}
			kind := entryKindOf(ft)
			path := childPath(item.path, name)
			descent := walkDescentFor(kind, depth, maxDepth)
			switch descent {
			case DescentDescended:
				if err := descendable(name, path); err != nil {
					return err
				}
				dir.refs++
				work = append(work, walkDir{parent: dir, path: path, depth: depth})
			case DescentNotDescendedDepthLimit:
				depthPruned = true
			}
			entries = append(entries, WalkEntry{ObservedPath: path, Kind: kind, Depth: depth, Descent: descent})
			return nil
		})
		if err != nil {
			if err.observedPath == nil {
				err.withObservedPath(item.path)
			}
			return Walk{}, err
		}
		handles.release(dir)
	}
	return Walk{ResolvedPath: resolved, Entries: entries, DepthPruned: depthPruned}, nil
}

// openWalkChild opens a directory observed during a walk for descent:
// directory-only and no-follow relative to its parent's held descriptor.
// Whatever it is by now decides the refusal: a link, a special file, or
// another non-directory. A descended directory's filesystem type is checked
// before anything in it is listed.
func openWalkChild(parent frame, name string) (frame, *Error) {
	if walkDescentHook != nil {
		walkDescentHook(name)
	}
	fd, err := openat(parent.fd, name, traverseDirFlags, 0)
	if err != nil {
		if errnoOf(err) == unix.ENOENT {
			return frame{}, newError(ErrNotFound, "directory not found")
		}
		var st unix.Stat_t
		if serr := fstatat(parent.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
			if errnoOf(serr) == unix.ENOENT {
				return frame{}, newError(ErrNotFound, "directory not found")
			}
			return frame{}, mapErrno(err)
		}
		if ft := fileTypeOf(&st); ft != typeDirectory {
			return frame{}, refusalForType(ft)
		}
		return frame{}, mapErrno(err)
	}
	var st unix.Stat_t
	if err := fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return frame{}, mapErrno(err)
	}
	if ft := fileTypeOf(&st); ft != typeDirectory {
		_ = unix.Close(fd)
		return frame{}, refusalForType(ft)
	}
	id := statObjectID(&st)
	childType := fsTypeBelow(parent.id, parent.fstype, id, fd)
	if err := childType.require(guaranteeWalk); err != nil {
		_ = unix.Close(fd)
		return frame{}, err
	}
	return frame{fd: fd, id: id, fstype: childType}, nil
}

// refusalForType is the refusal for a walk descent that met a non-directory.
func refusalForType(ft fileType) *Error {
	switch {
	case ft == typeSymlink:
		return newPolicyError(ReasonLinkRefused, "symbolic link refused")
	case ft.isSpecial():
		return newPolicyError(ReasonSpecialFile, "special file refused")
	default:
		return newError(ErrWrongType, "expected directory")
	}
}

// storedSpelling is the stored spelling of the directory child, just opened
// from parent by requested. On a case- or normalization-insensitive directory
// the two can differ, and a walk reports observed spellings only. Only search
// permission on parent is assumed, as for resolution itself:
//
//   - macOS: the leaf of the held descriptor's path (F_GETPATH), which
//     carries the stored name, accepted when a no-follow fstatat of it from
//     parent is the child.
//   - Otherwise, where parent can be listed: the entry that is the child
//     (no-follow fstatat device and inode), preferring the requested name.
//   - Where it cannot be listed: the requested spelling, only when lookup in
//     parent is shown to be exact for it (lookupIsExact); otherwise the walk
//     is refused with unsupported_capability.
func storedSpelling(parent, child int, requested string) (string, *Error) {
	var want unix.Stat_t
	if err := fstat(child, &want); err != nil {
		return "", mapErrno(err)
	}
	isChild := func(name string) bool {
		var st unix.Stat_t
		return fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			st.Dev == want.Dev && st.Ino == want.Ino
	}
	accept := func(raw string) (string, *Error) {
		if !utf8.ValidString(raw) {
			return "", newError(ErrInvalidName, "non-UTF-8 stored name for a resolved directory")
		}
		if err := ValidateObservedEntryName(raw); err != nil {
			return "", err
		}
		return raw, nil
	}

	if leaf, ok := heldPathLeaf(child); ok && len(leaf) > 0 && strings.IndexByte(string(leaf), 0) < 0 && isChild(string(leaf)) {
		return accept(string(leaf))
	}

	streamFd, err := openDirStream(parent)
	if err != nil {
		if errno := errnoOf(err); errno == unix.EACCES || errno == unix.EPERM {
			if lookupIsExact(parent, requested, &want) {
				return requested, nil
			}
			return "", newError(ErrUnsupportedCapability, "the stored spelling of a resolved directory cannot be verified: its parent cannot be listed and may not compare names exactly")
		}
		return "", mapErrno(err)
	}
	defer func() { _ = unix.Close(streamFd) }()
	var names []string
	exact := false
	stop := newError(ErrIo, "listing stopped")
	lerr := readDirents(streamFd, func(raw []byte, _ fileType) *Error {
		name := string(raw)
		if name == requested && isChild(name) {
			exact = true
			return stop
		}
		names = append(names, name)
		return nil
	})
	if exact {
		return requested, nil
	}
	if lerr != nil {
		return "", lerr
	}
	for _, name := range names {
		if isChild(name) {
			return accept(name)
		}
	}
	return "", newError(ErrIo, "a resolved directory is not in its parent's listing")
}

// lookupIsExact reports whether a successful lookup of requested in parent
// shows that requested is the stored spelling, using lookups only (search
// permission). Case-insensitive and normalizing directories (casefold, FAT
// short names, normalization-insensitive datasets) can alias a name; they are
// ruled out only for ASCII names:
//
//   - with letters: no other-case variant reaches the same object, so the
//     directory compares this name's case exactly, and an ASCII name has no
//     other normalization form;
//   - without letters: no casefold or normalization maps another name onto
//     it; a "~" is still refused, since a FAT short name can alias a long one.
func lookupIsExact(parent int, requested string, want *unix.Stat_t) bool {
	letters := false
	for i := 0; i < len(requested); i++ {
		c := requested[i]
		if c >= 0x80 {
			return false
		}
		if isASCIIAlpha(c) {
			letters = true
		}
	}
	if !letters {
		return !strings.Contains(requested, "~")
	}
	for _, v := range []string{strings.ToLower(requested), asciiUpper(requested)} {
		if v == requested {
			continue
		}
		var st unix.Stat_t
		if fstatat(parent, v, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Dev == want.Dev && st.Ino == want.Ino {
			return false
		}
	}
	return true
}
