// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"golang.org/x/sys/windows"
)

// Walk on the Windows engine. The root volume's type covers the walk:
// another volume is reached only through a mount-point reparse point, which
// is reported and never traversed.

// heldDir is a held directory handle shared by the enumeration of the
// directory and by the descent opens of its children. It is closed when the
// last of them releases it, so open handles stay bounded by depth, not by
// width.
type heldDir struct {
	h    windows.Handle
	refs int
}

// walkDir is a directory the walk will enumerate: the start directory
// (already held) or a child to open relative to its parent's held handle.
type walkDir struct {
	parent *heldDir
	held   *heldDir
	path   []string
	depth  int
}

// walkHandles tracks every held directory so that a refusal closes them all.
type walkHandles map[*heldDir]struct{}

func (hs walkHandles) hold(h windows.Handle) *heldDir {
	d := &heldDir{h: h, refs: 1}
	hs[d] = struct{}{}
	return d
}

func (hs walkHandles) release(d *heldDir) {
	d.refs--
	if d.refs == 0 {
		closeHandle(d.h)
		delete(hs, d)
	}
}

func (hs walkHandles) closeAll() {
	for d := range hs {
		closeHandle(d.h)
		delete(hs, d)
	}
}

func (s rootSys) walk(profile Profile, components []string, maxHops, maxEntries, maxDepth int) (Walk, *Error) {
	stack, serr := s.rootStack()
	if serr != nil {
		return Walk{}, serr
	}
	defer func() { closeHandles(stack) }()
	if err := s.fstype.require(guaranteeWalk); err != nil {
		return Walk{}, err
	}
	// Physical names of the directories on the stack above the root.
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
			// Report the stored spelling, not the requested one: on a
			// case-insensitive directory, or through a short name, they
			// differ.
			name, err := storedSpelling(stack[n-2], stack[n-1], component)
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
			h, err := openWalkChild(item.parent.h, item.path[len(item.path)-1], profile)
			handles.release(item.parent)
			if err != nil {
				return Walk{}, err.withObservedPath(item.path)
			}
			dir = handles.hold(h)
		}
		scan, st := ntOpen(dir.h, "", dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
		if st != 0 {
			return Walk{}, mapNtstatus(st).withObservedPath(item.path)
		}
		depth := item.depth + 1
		err := forEachDirEntry(scan, func(name string, kind FileKind, _ uint64) *Error {
			if len(entries) >= maxEntries {
				return newError(ErrBoundExceeded, "walk entry count exceeds max_entries")
			}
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
		closeHandle(scan)
		if err != nil {
			// An enumeration fault names the directory being listed; a descent
			// refusal above already names its entry.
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
// directory-only and without following a reparse point, relative to its
// parent's held handle. Whatever it is by now decides the refusal.
func openWalkChild(parent windows.Handle, name string, profile Profile) (windows.Handle, *Error) {
	if walkDescentHook != nil {
		walkDescentHook(name)
	}
	var obs observed
	h, st := ntOpen(parent, name, dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
	switch st {
	case 0:
		o, err := observe(h)
		if err != nil {
			return 0, err
		}
		obs = o
	case statusNotADirectory:
		ah, err := classifyOpen(parent, name)
		if err != nil {
			return 0, err
		}
		o, err := observe(ah)
		if err != nil {
			return 0, err
		}
		if o.kind == observedDirectory {
			o.close()
			return 0, newError(ErrWrongType, "directory changed type during walk")
		}
		obs = o
	default:
		return 0, mapNtstatus(st)
	}
	switch obs.kind {
	case observedDirectory:
		if obs.h == 0 {
			return 0, newError(ErrIo, "directory observed without a traversal handle")
		}
		return obs.h, nil
	case observedSymlink:
		obs.close()
		// Under no-links/v0 every reparse point is refused as reparse_refused.
		if profile == ProfileNoLinks {
			return 0, reparseRefused()
		}
		return 0, newPolicyError(ReasonLinkRefused, "symbolic link refused")
	case observedOtherReparse:
		return 0, reparseRefused()
	case observedSpecial:
		return 0, specialFileRefused()
	default:
		obs.close()
		return 0, newError(ErrWrongType, "expected directory")
	}
}

// storedSpelling is the stored spelling of the directory child, just opened
// from parent by requested: the leaf of the held handle's normalized name
// (long name, stored case), accepted when that name, opened from parent
// without following a reparse point, is the child (FileIdInfo); a name that
// is another object, or is absent, gives io_error. Where the filesystem does
// not report a normalized name, or the check cannot read both identities,
// the parent's listing supplies the entry whose file id is the child's,
// preferring the requested name; with no usable file id, the requested
// spelling is kept only when the listing holds exactly that name. A parent
// that cannot be listed, or a listing that cannot verify the name, refuses
// the walk with unsupported_capability; a child missing from its parent's
// listing gives io_error.
func storedSpelling(parent, child windows.Handle, requested string) (string, *Error) {
	notInParent := newError(ErrIo, "a resolved directory is not in its parent's listing")
	if leaf, err := queryNormalizedNameLeaf(child); err == nil {
		name, ok := decodeUTF16(leaf)
		if !ok {
			return "", newError(ErrInvalidName, "ill-formed UTF-16 stored name for a resolved directory")
		}
		if err := ValidateObservedEntryName(name); err != nil {
			return "", err
		}
		switch leafNamesChild(parent, child, name) {
		case leafIsChild:
			return name, nil
		case leafIsNotChild:
			return "", notInParent
		}
	}
	unverifiable := newError(ErrUnsupportedCapability, "the stored spelling of a resolved directory cannot be verified")
	scan, st := ntOpen(parent, "", dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
	switch st {
	case 0:
	case statusAccessDenied:
		return "", unverifiable
	default:
		return "", mapNtstatus(st)
	}
	defer closeHandle(scan)
	// The listing's 64-bit file id names the child only where the held
	// handle's 128-bit id is a zero-extended 64-bit one.
	var want uint64
	haveWant := false
	if info, err := fileIDInfoOf(child); err == nil {
		want, haveWant = shortFileID(info.FileID)
	}
	exact := false
	matched := ""
	haveMatch := false
	err := forEachDirEntry(scan, func(name string, _ FileKind, fileID uint64) *Error {
		switch {
		case haveWant && fileID == want:
			if name == requested {
				exact = true
			} else if !haveMatch {
				matched, haveMatch = name, true
			}
		case !haveWant:
			exact = exact || name == requested
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	switch {
	case exact:
		return requested, nil
	case haveWant && haveMatch:
		return matched, nil
	case haveWant:
		return "", notInParent
	default:
		return "", unverifiable
	}
}

// leafCheck is whether a stored name, looked up in a parent, is a child.
type leafCheck int

const (
	// leafUnverified: the name could not be opened, or an identity could not
	// be read.
	leafUnverified leafCheck = iota
	leafIsChild
	leafIsNotChild
)

// leafNamesChild opens name from parent with an attribute-only,
// FILE_OPEN_REPARSE_POINT open and compares its FileIdInfo with child's. A
// name that is absent from parent is not the child.
func leafNamesChild(parent, child windows.Handle, name string) leafCheck {
	h, st := ntOpen(parent, name, readAttributesAccess, dispOpen, optOpenReparsePoint)
	switch st {
	case 0:
	case statusObjectNameNotFound, statusObjectPathNotFound:
		return leafIsNotChild
	default:
		return leafUnverified
	}
	defer closeHandle(h)
	got, gerr := fileIDInfoOf(h)
	want, werr := fileIDInfoOf(child)
	switch {
	case gerr != nil || werr != nil:
		return leafUnverified
	case got == want:
		return leafIsChild
	default:
		return leafIsNotChild
	}
}
