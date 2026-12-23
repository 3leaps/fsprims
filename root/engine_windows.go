// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

import (
	"os"

	"golang.org/x/sys/windows"
)

// The Windows engine resolves every name from the held root handle, one
// component at a time, with NtCreateFile relative to the directory handle that
// holds it (OBJECT_ATTRIBUTES.RootDirectory) and FILE_OPEN_REPARSE_POINT, so a
// reparse point is opened as itself and never followed by the kernel.
//
//   - Root acquisition. The root spelling is sanitized first (invalid_name),
//     then capability selection runs. Before any open, Win32 device-namespace
//     spellings (`\\.\...`, `\??\...`, and `\\?\...` other than a drive or UNC
//     form), UNC pipe, mailslot and IPC$ shares, and names that Win32 maps into
//     the device namespace (for example NUL) are refused. An admitted spelling
//     is made absolute with GetFullPathNameW and converted to a `\??\` NT path,
//     which is opened with NtCreateFile(FILE_DIRECTORY_FILE |
//     FILE_OPEN_REPARSE_POINT), least directory access, a non-inheritable
//     handle and a SecurityIdentification quality of service. On
//     STATUS_NOT_A_DIRECTORY the leaf is classified with an attribute-only
//     FILE_OPEN_REPARSE_POINT open. GetFileType and FileAttributeTagInfo are
//     checked before the handle is used.
//   - Intermediate components. Each is opened relative to the held parent with
//     NtCreateFile(FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT). On
//     STATUS_NOT_A_DIRECTORY the component is classified with an attribute-only
//     (FILE_READ_ATTRIBUTES | SYNCHRONIZE) FILE_OPEN_REPARSE_POINT open, so a
//     non-directory never receives a data-access open.
//   - ".." steps pop the held handle stack and never open ".." by name (NT
//     relative opens do not interpret "." or ".."). Under stable_tree every
//     pushed handle was opened relative to the handle below it, including
//     after a followed symlink, so the stack is the physical ancestry. ".." at
//     the held root is an escape.
//   - Read leaf. NtCreateFile(FILE_NON_DIRECTORY_FILE |
//     FILE_OPEN_REPARSE_POINT); on STATUS_FILE_IS_A_DIRECTORY the leaf is
//     classified with an attribute-only open, so a directory symlink at the
//     leaf is still followed under containment before its target type is
//     checked.
//   - Exclusive create. NtCreateFile(FILE_CREATE | FILE_NON_DIRECTORY_FILE |
//     FILE_OPEN_REPARSE_POINT) in the held parent; see classifyNtCreateFailure.
//   - Directory listing. GetFileInformationByHandleEx(FileIdBothDirectoryInfo);
//     the max_entries bound is applied while enumerating, and entries are never
//     opened.
//   - Walk. The start name is resolved like any other directory name, and its
//     stored spelling is read from each resolved directory handle (see
//     storedSpelling). Below the start directory every directory is listed
//     with FileIdBothDirectoryInfo and descended with NtCreateFile(
//     FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT) relative to its held
//     parent; whatever it is by then decides a refusal. Reparse points are
//     reported and never descended.
//
// Mappings:
//
//   - A root leaf that is an IO_REPARSE_TAG_SYMLINK reparse point is
//     link_refused; any other reparse point (junction, cloud file, ...) is
//     reparse_refused.
//   - A root in the device namespace, a pipe, mailslot or IPC$ share, a
//     non-disk handle or FILE_ATTRIBUTE_DEVICE is special_file.
//   - A non-directory at the root or an intermediate position is wrong_type.
//   - A non-symlink reparse point during resolution is reparse_refused; under
//     no-links/v0 every reparse point, symbolic links included, is
//     reparse_refused.
//   - A non-disk handle or FILE_ATTRIBUTE_DEVICE during resolution is
//     special_file.
//   - A symlink target without SYMLINK_FLAG_RELATIVE, rooted, or
//     drive-qualified is an escape.
//   - A listed entry with FILE_ATTRIBUTE_REPARSE_POINT is symlink when EaSize
//     (the reparse tag) is IO_REPARSE_TAG_SYMLINK, otherwise reparse_point; a
//     listed entry with FILE_ATTRIBUTE_DEVICE is other.
//
// The filesystem type is read from the root handle and governs every
// operation: resolution cannot leave the root volume, because containment
// refuses mount-point reparse points and no-links/v0 refuses every reparse
// point. A held file's type is read again from its live handle when it is
// inspected.

// rootSys is the held root directory handle and the filesystem type of its
// volume.
type rootSys struct {
	dir    *os.File
	fstype fsType
}

func (s rootSys) close() error { return s.dir.Close() }

// identityType is the filesystem type that decides whether the root's
// identity is reported.
func (s rootSys) identityType() fsType { return s.fstype }

func closeHandles(stack []windows.Handle) {
	for i := len(stack) - 1; i >= 0; i-- {
		closeHandle(stack[i])
	}
}

// Test seams. All are nil outside tests.
var (
	// fsTypeHook, when set, replaces the filesystem type classified from a
	// handle.
	fsTypeHook func(h windows.Handle) (fsType, bool)
	// createLeafHook, when set, replaces the exclusive-create open; handled
	// reports whether it did.
	createLeafHook func(parent windows.Handle, leaf string) (h windows.Handle, status uint32, handled bool)
	// postCreateIdentityHook, when set, can fail the post-create identity read.
	postCreateIdentityHook func() *Error
)

// classifyFsType is the filesystem type of the volume holding h, with
// locality, read from the handle. A failed query is refused as unknown.
func classifyFsType(h windows.Handle) fsType {
	if fsTypeHook != nil {
		if t, ok := fsTypeHook(h); ok {
			return t
		}
	}
	name, nerr := fsName(h)
	remote, rerr := isRemoteVolume(h)
	if nerr != nil || rerr != nil {
		return unknownFsType()
	}
	return fsTypeFromWindows(name, remote)
}

func openRootSys(path string, opts RootOptions) (rootSys, ObjectId, *Error) {
	// F7: lexical validation of the root spelling precedes capability selection.
	// The conversion fails only on NUL; nil then reaches the sanitizer as an
	// empty spelling and is refused with the same invalid_name.
	var wide []uint16
	if w, err := windows.UTF16FromString(path); err == nil {
		wide = w[:len(w)-1]
	}
	trimmed, perr := sanitizeWindowsRootWide(wide)
	if perr != nil {
		return rootSys{}, ObjectId{}, perr
	}
	if opts.Capabilities.NoXdev || opts.Capabilities.Adversary == AdversaryConcurrentRenameResistant {
		return rootSys{}, ObjectId{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for open_root")
	}

	// Device-namespace and pipe spellings are refused here, before any open.
	ntPath, nerr := rootNtPath(trimmed)
	if nerr != nil {
		return rootSys{}, ObjectId{}, nerr
	}
	h, herr := openRootHandle(ntPath)
	if herr != nil {
		return rootSys{}, ObjectId{}, herr
	}
	kept := false
	defer func() {
		if !kept {
			closeHandle(h)
		}
	}()

	fstype := classifyFsType(h)
	if opts.ExpectedIdentity != nil {
		// An expected-identity open is refused where identity is.
		if err := fstype.require(guaranteeIdentity); err != nil {
			return rootSys{}, ObjectId{}, err
		}
	}
	// Identity is read only where the type allows it: FileIdInfo may be
	// unavailable on a type that refuses it.
	var id ObjectId
	if fstype.allowed(guaranteeIdentity) {
		got, err := fileID(h)
		if err != nil {
			return rootSys{}, ObjectId{}, err
		}
		id = got
		if err := checkIdentityMatch(opts.ExpectedIdentity, id); err != nil {
			return rootSys{}, ObjectId{}, err
		}
	}
	kept = true
	return rootSys{dir: os.NewFile(uintptr(h), path), fstype: fstype}, id, nil
}

// rootNtPath maps a sanitized Win32 root spelling to an NT path, refusing
// device-namespace and IPC spellings before anything is opened.
func rootNtPath(trimmed []uint16) ([]uint16, *Error) {
	nt, err := verbatimNtPath(trimmed)
	if err != nil {
		return nil, err
	}
	if nt != nil {
		return nt, nil
	}
	full, ferr := fullPathName(append(append([]uint16(nil), trimmed...), 0))
	if ferr != nil {
		return nil, ferr
	}
	// The normalised form can land in the device namespace (NUL -> \\.\NUL).
	nt, err = verbatimNtPath(full)
	if err != nil {
		return nil, err
	}
	if nt != nil {
		return nil, rootNamespaceRefused()
	}
	return ntPathFromFull(full)
}

// openRootHandle opens the root directory itself (F2) and classifies a
// refused open.
func openRootHandle(ntPath []uint16) (windows.Handle, *Error) {
	mapRootStatus := func(st uint32) *Error {
		if st == statusObjectNameNotFound || st == statusObjectPathNotFound {
			return newError(ErrNotFound, "root directory not found")
		}
		return mapNtstatus(st)
	}
	var obs observed
	h, st := ntCreate(0, ntPath, dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
	switch st {
	case 0:
		o, err := observe(h)
		if err != nil {
			return 0, err
		}
		obs = o
	case statusNotADirectory:
		ah, ast := ntCreate(0, ntPath, readAttributesAccess, dispOpen, optOpenReparsePoint)
		if ast != 0 {
			return 0, mapRootStatus(ast)
		}
		o, err := observe(ah)
		if err != nil {
			return 0, err
		}
		if o.kind == observedDirectory {
			o.close()
			return 0, newError(ErrWrongType, "root path changed type during admission")
		}
		obs = o
	default:
		return 0, mapRootStatus(st)
	}
	switch obs.kind {
	case observedDirectory:
		if obs.h == 0 {
			return 0, newError(ErrIo, "root directory observed without a handle")
		}
		return obs.h, nil
	case observedSymlink:
		obs.close()
		return 0, newPolicyError(ReasonLinkRefused, "root path is a symbolic link")
	case observedOtherReparse:
		return 0, newPolicyError(ReasonReparseRefused, "root path is a reparse point")
	case observedSpecial:
		return 0, newPolicyError(ReasonSpecialFile, "root path does not name a disk directory")
	default:
		obs.close()
		return 0, newError(ErrWrongType, "root path is not a directory")
	}
}

// stat inspects the held root handle.
func (s rootSys) stat() (statInfo, *Error) {
	if err := s.fstype.require(guaranteeIdentity); err != nil {
		return statInfo{}, err
	}
	var info statInfo
	err := withHandle(s.dir, func(h windows.Handle) *Error {
		got, err := handleInfo(h, false)
		info = got
		return err
	})
	return info, err
}

// heldStat reads the identity, size and mtime of a held file from its live
// handle. The type is classified from that handle, not reused from
// acquisition.
func heldStat(f *os.File) (statInfo, *Error) {
	var info statInfo
	err := withHandle(f, func(h windows.Handle) *Error {
		if err := classifyFsType(h).require(guaranteeIdentity); err != nil {
			return err
		}
		got, err := handleInfo(h, true)
		info = got
		return err
	})
	return info, err
}

// handleInfo is the FileIdInfo identity, FileBasicInfo LastWriteTime and,
// when withSize is set, FileStandardInfo end-of-file of h.
func handleInfo(h windows.Handle, withSize bool) (statInfo, *Error) {
	id, err := fileID(h)
	if err != nil {
		return statInfo{}, err
	}
	mtime, err := lastWriteTime(h)
	if err != nil {
		return statInfo{}, err
	}
	info := statInfo{id: id, mtime: mtime}
	if withSize {
		n, err := fileSize(h)
		if err != nil {
			return statInfo{}, err
		}
		info.size = n
	}
	return info, nil
}

// identityOf is the identity of a handle on the root volume, read only where
// the type allows identity (otherwise the zero ObjectId).
func (s rootSys) identityOf(h windows.Handle) (ObjectId, *Error) {
	if !s.fstype.allowed(guaranteeIdentity) {
		return ObjectId{}, nil
	}
	return fileID(h)
}

// rootStack starts a resolution stack with a duplicate of the root handle, so
// the walk owns every handle it holds. Resolution requires the root type to
// allow it.
func (s rootSys) rootStack() ([]windows.Handle, *Error) {
	if err := s.fstype.require(guaranteeResolve); err != nil {
		return nil, err
	}
	var stack []windows.Handle
	err := withHandle(s.dir, func(h windows.Handle) *Error {
		dup, err := duplicateHandle(h)
		if err != nil {
			return err
		}
		stack = []windows.Handle{dup}
		return nil
	})
	return stack, err
}

func (s rootSys) openRead(profile Profile, name string, components []string, maxHops int, maxBytes uint64) ([]byte, *os.File, ObjectId, fsType, *Error) {
	h, _, err := s.openLeaf(profile, components, maxHops, false)
	if err != nil {
		return nil, nil, ObjectId{}, fsType{}, err
	}
	id, err := s.identityOf(h)
	if err != nil {
		closeHandle(h)
		return nil, nil, ObjectId{}, fsType{}, err
	}
	f := os.NewFile(uintptr(h), name)
	data, rerr := readBounded(f, maxBytes)
	if rerr != nil {
		_ = f.Close()
		return nil, nil, ObjectId{}, fsType{}, rerr
	}
	return data, f, id, s.fstype, nil
}

// openRegular is open_regular: the open_read leaf sequence with no read. The
// root volume's type must allow identity (parent and leaf are on it).
func (s rootSys) openRegular(profile Profile, name string, components []string, maxHops int) (*os.File, statInfo, ObjectId, fsType, *Error) {
	h, parentID, err := s.openLeaf(profile, components, maxHops, true)
	if err != nil {
		return nil, statInfo{}, ObjectId{}, fsType{}, err
	}
	info, err := handleInfo(h, true)
	if err != nil {
		closeHandle(h)
		return nil, statInfo{}, ObjectId{}, fsType{}, err
	}
	return os.NewFile(uintptr(h), name), info, parentID, s.fstype, nil
}

// openLeaf resolves components to a regular file under profile and opens it
// with read access relative to the held directory that holds it. It returns
// the owned handle and, with identity set, the identity of the held parent it
// was opened from; identity must then be allowed on the root volume before
// the leaf is opened.
func (s rootSys) openLeaf(profile Profile, components []string, maxHops int, identity bool) (windows.Handle, ObjectId, *Error) {
	stack, serr := s.rootStack()
	if serr != nil {
		return 0, ObjectId{}, serr
	}
	// The closure reads stack at return, so handles pushed during the walk are closed too.
	defer func() { closeHandles(stack) }()
	if identity {
		if err := s.fstype.require(guaranteeIdentity); err != nil {
			return 0, ObjectId{}, err
		}
	}
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]

		if len(pending) > 0 || component == "." || component == ".." {
			if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
				return 0, ObjectId{}, err
			}
			if len(pending) == 0 {
				return 0, ObjectId{}, newError(ErrWrongType, "resolved object is a directory, not a regular file")
			}
			continue
		}

		current := stack[len(stack)-1]
		var obs observed
		h, st := ntOpen(current, component, readAccess, dispOpen, optNonDirectory|optOpenReparsePoint)
		switch st {
		case 0:
			o, err := observe(h)
			if err != nil {
				return 0, ObjectId{}, err
			}
			obs = o
		case statusFileIsADirectory:
			// A directory, or a directory-flagged reparse point (a directory
			// symlink is followed before its target type is checked).
			ah, err := classifyOpen(current, component)
			if err != nil {
				return 0, ObjectId{}, err
			}
			o, err := observe(ah)
			if err != nil {
				return 0, ObjectId{}, err
			}
			if o.kind == observedNonDirectory {
				o.close()
				o = observed{kind: observedDirectory}
			}
			obs = o
		default:
			return 0, ObjectId{}, mapNtstatus(st)
		}

		switch obs.kind {
		case observedNonDirectory:
			var parentID ObjectId
			if identity {
				id, err := fileID(current)
				if err != nil {
					obs.close()
					return 0, ObjectId{}, err
				}
				parentID = id
			}
			return obs.h, parentID, nil
		case observedSymlink:
			err := followSymlink(obs.h, profile, &pending, &hops, maxHops)
			obs.close()
			if err != nil {
				return 0, ObjectId{}, err
			}
		case observedDirectory:
			obs.close()
			return 0, ObjectId{}, newError(ErrWrongType, "expected regular file, found directory")
		case observedOtherReparse:
			return 0, ObjectId{}, reparseRefused()
		default:
			return 0, ObjectId{}, specialFileRefused()
		}
	}
	return 0, ObjectId{}, newError(ErrWrongType, "resolved object is a directory, not a regular file")
}

func (s rootSys) createExclusive(profile Profile, name string, components []string, maxHops int) (*os.File, ObjectId, fsType, *Error) {
	parentParts := components[:len(components)-1]
	leaf := components[len(components)-1]

	stack, serr := s.rootStack()
	if serr != nil {
		return nil, ObjectId{}, fsType{}, serr
	}
	defer func() { closeHandles(stack) }()
	pending := append([]string(nil), parentParts...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return nil, ObjectId{}, fsType{}, err
		}
	}

	if leaf == "." || leaf == ".." {
		return nil, ObjectId{}, fsType{}, newError(ErrAlreadyExists, "dot or dot-dot entry already exists")
	}

	parent := stack[len(stack)-1]
	if err := s.fstype.require(guaranteeCreate); err != nil {
		return nil, ObjectId{}, fsType{}, err
	}
	h, st := createLeaf(parent, leaf)
	if st != 0 {
		return nil, ObjectId{}, fsType{}, classifyNtCreateFailure(st, func() leafState { return probeLeaf(parent, leaf) })
	}
	id, err := s.postCreateIdentity(h)
	if err != nil {
		closeHandle(h)
		return nil, ObjectId{}, fsType{}, newError(ErrUnknownMutationOutcome, "file was created but post-create FileIdInfo query failed")
	}
	return os.NewFile(uintptr(h), name), id, s.fstype, nil
}

// createLeaf is the exclusive-create open of leaf in parent. It is never
// retried: a retry could report already_exists for the entry the first call
// created.
func createLeaf(parent windows.Handle, leaf string) (windows.Handle, uint32) {
	if createLeafHook != nil {
		if h, st, handled := createLeafHook(parent, leaf); handled {
			return h, st
		}
	}
	return ntOpen(parent, leaf, writeAccess, dispCreate, optNonDirectory|optOpenReparsePoint)
}

// postCreateIdentity is the identity read of a handle create_exclusive created.
func (s rootSys) postCreateIdentity(h windows.Handle) (ObjectId, *Error) {
	if postCreateIdentityHook != nil {
		if err := postCreateIdentityHook(); err != nil {
			return ObjectId{}, err
		}
	}
	return s.identityOf(h)
}

// probeLeaf inspects the leaf after a failed create, without following or
// mutating it.
func probeLeaf(parent windows.Handle, leaf string) leafState {
	h, st := ntOpen(parent, leaf, readAttributesAccess, dispOpen, optOpenReparsePoint)
	switch st {
	case 0:
		closeHandle(h)
		return leafPresent
	case statusObjectNameNotFound:
		return leafAbsent
	default:
		return leafUnknown
	}
}

func (s rootSys) readDir(profile Profile, components []string, maxHops int, req readDirRequest) ([]DirEntry, *ObjectId, *Error) {
	stack, serr := s.rootStack()
	if serr != nil {
		return nil, nil, serr
	}
	defer func() { closeHandles(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return nil, nil, err
		}
	}

	target := stack[len(stack)-1]
	var dirID *ObjectId
	if req.wantsIdentity() {
		// The identity of the held directory handle, checked before anything
		// is enumerated; unobtainable identity is never a mismatch.
		if err := s.fstype.require(guaranteeIdentity); err != nil {
			return nil, nil, err
		}
		id, err := fileID(target)
		if err != nil {
			return nil, nil, err
		}
		if err := checkIdentityMatch(req.expected, id); err != nil {
			return nil, nil, err
		}
		dirID = &id
	}
	scan, st := ntOpen(target, "", dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
	if st != 0 {
		return nil, nil, mapNtstatus(st)
	}
	defer closeHandle(scan)

	entries := make([]DirEntry, 0)
	err := forEachDirEntry(scan, func(name string, kind FileKind, listedID uint64) *Error {
		if req.metadata {
			if len(entries) >= req.maxEntries {
				return newError(ErrBoundExceeded, "directory entry count exceeds max_entries")
			}
			if readDirMetadataHook != nil {
				readDirMetadataHook(name)
			}
			info, err := observeEntryHandle(target, name, listedID, kind == KindRegularFile)
			if err != nil {
				// The listing is refused whole: not_found would suggest the
				// listed directory is missing.
				if err.Kind == ErrNotFound {
					return newError(ErrIo, "a listed entry vanished before its metadata was read")
				}
				return err
			}
			e := DirEntry{Name: name, Kind: kind, Identity: &info.id, Mtime: &info.mtime}
			if kind == KindRegularFile {
				e.ByteLength = &info.size
			}
			entries = append(entries, e)
			return nil
		}
		entries = append(entries, DirEntry{Name: name, Kind: kind})
		if len(entries) > req.maxEntries {
			return newError(ErrBoundExceeded, "directory entry count exceeds max_entries")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return entries, dirID, nil
}

// observeEntryHandle reads an entry's identity and metadata from its own
// handle, as stat would: an attribute-only FILE_OPEN_REPARSE_POINT open of
// the enumerated name relative to the held directory (a reparse point is
// opened as itself, never followed), queried and closed. The open omits
// OBJ_CASE_INSENSITIVE, but that does not guarantee an exact-name match: on a
// default Windows host the object manager folds case regardless. The identity
// is FileIdInfo of that handle; the listing's file id is only compared with
// it (enumeratedIDConsistent), and a mismatch is io_error: that comparison is
// what detects a different object. An entry gone by then is not_found.
func observeEntryHandle(dir windows.Handle, name string, listedID uint64, withSize bool) (statInfo, *Error) {
	h, st := ntOpenExact(dir, name, readAttributesAccess, dispOpen, optOpenReparsePoint)
	if st != 0 {
		return statInfo{}, mapNtstatus(st)
	}
	defer closeHandle(h)
	// The listing's file id is a consistency check, never the identity
	// reported: an opened object that is not the one listed refuses the
	// listing.
	idInfo, err := fileIDInfoOf(h)
	if err != nil {
		return statInfo{}, err
	}
	if !enumeratedIDConsistent(listedID, idInfo.FileID) {
		return statInfo{}, newError(ErrIo, "a listed entry changed before its metadata was read")
	}
	return handleInfo(h, withSize)
}

// lookup is the lookup operation: the parent of the final component is
// resolved like a read_dir directory, then the final component is opened
// attribute-only with FILE_OPEN_REPARSE_POINT relative to that held parent,
// classified, queried and closed.
func (s rootSys) lookup(profile Profile, components []string, maxHops int) (LookupResult, *Error) {
	stack, serr := s.rootStack()
	if serr != nil {
		return LookupResult{}, serr
	}
	defer func() { closeHandles(stack) }()
	pending := append([]string(nil), components[:len(components)-1]...)
	hops := 0
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return LookupResult{}, err
		}
	}
	// The parent identity is part of the result: refused before the leaf is
	// observed.
	if err := s.fstype.require(guaranteeIdentity); err != nil {
		return LookupResult{}, err
	}
	parent := stack[len(stack)-1]
	parentID, err := fileID(parent)
	if err != nil {
		return LookupResult{}, err
	}
	h, st := ntOpenExact(parent, components[len(components)-1], readAttributesAccess, dispOpen, optOpenReparsePoint)
	if st != 0 {
		return LookupResult{}, mapNtstatus(st)
	}
	defer closeHandle(h)
	kind := KindOther
	if isDiskHandle(h) {
		attrs, tag, err := tagInfo(h)
		if err != nil {
			return LookupResult{}, err
		}
		switch {
		case attrs&fileAttributeReparsePoint != 0:
			if profile == ProfileNoLinks {
				return LookupResult{}, reparseRefused()
			}
			kind = KindReparsePoint
			if tag == ioReparseTagSymlink {
				kind = KindSymlink
			}
		case attrs&fileAttributeDevice != 0:
			kind = KindOther
		case attrs&fileAttributeDirectory != 0:
			kind = KindDirectory
		default:
			kind = KindRegularFile
		}
	}
	info, err := handleInfo(h, kind == KindRegularFile)
	if err != nil {
		return LookupResult{}, err
	}
	res := LookupResult{Kind: kind, Identity: info.id, Mtime: info.mtime, ParentIdentity: parentID}
	if kind == KindRegularFile {
		res.ByteLength = info.size
	}
	return res, nil
}

// forEachDirEntry enumerates scan, calling visit with each entry's name, kind
// and 64-bit file id ("." and ".." excluded). The first error, from the query
// or from visit, stops it.
func forEachDirEntry(scan windows.Handle, visit func(name string, kind FileKind, fileID uint64) *Error) *Error {
	buf := newDirBuffer()
	restart := true
	for {
		more, err := queryDirectoryBatch(scan, buf, restart)
		if err != nil {
			return err
		}
		if !more {
			return nil
		}
		restart = false
		for offset := 0; offset >= 0; {
			rec, derr := decodeDirRecord(buf, offset)
			if derr != nil {
				return derr
			}
			offset = rec.nextOffset
			if isDotOrDotDot(rec.name) {
				continue
			}
			name, ok := decodeUTF16(rec.name)
			if !ok {
				return newError(ErrInvalidName, "ill-formed UTF-16 directory entry name")
			}
			if err := ValidateObservedEntryName(name); err != nil {
				return err
			}
			if err := visit(name, classifyDirEntry(rec.attributes, rec.eaSize), rec.fileID); err != nil {
				return err
			}
		}
	}
}

func reparseRefused() *Error {
	return newPolicyError(ReasonReparseRefused, "Windows reparse point refused")
}

func specialFileRefused() *Error {
	return newPolicyError(ReasonSpecialFile, "special file refused")
}

// observedKind is how an object opened with FILE_OPEN_REPARSE_POINT is classified.
type observedKind int

const (
	// observedDirectory: a directory. Without a handle when observed only
	// through an attribute-only open.
	observedDirectory observedKind = iota
	// observedNonDirectory: a non-directory, non-reparse disk object.
	observedNonDirectory
	// observedSymlink: an IO_REPARSE_TAG_SYMLINK reparse point (the link itself).
	observedSymlink
	// observedOtherReparse: any other reparse tag.
	observedOtherReparse
	// observedSpecial: a non-disk handle or a device.
	observedSpecial
)

// observed is a classified object and, for a directory, non-directory or
// symlink, the owned handle it was classified from (0 when there is none).
type observed struct {
	kind observedKind
	h    windows.Handle
}

func (o observed) close() {
	if o.h != 0 {
		closeHandle(o.h)
	}
}

// observe classifies an opened object by GetFileType and
// FileAttributeTagInfo, before use. It takes ownership of h: the handle is
// kept only in a directory, non-directory or symlink result.
func observe(h windows.Handle) (observed, *Error) {
	if !isDiskHandle(h) {
		closeHandle(h)
		return observed{kind: observedSpecial}, nil
	}
	attrs, tag, err := tagInfo(h)
	if err != nil {
		closeHandle(h)
		return observed{}, err
	}
	switch {
	case attrs&fileAttributeReparsePoint != 0:
		if tag == ioReparseTagSymlink {
			return observed{kind: observedSymlink, h: h}, nil
		}
		closeHandle(h)
		return observed{kind: observedOtherReparse}, nil
	case attrs&fileAttributeDevice != 0:
		closeHandle(h)
		return observed{kind: observedSpecial}, nil
	case attrs&fileAttributeDirectory != 0:
		return observed{kind: observedDirectory, h: h}, nil
	default:
		return observed{kind: observedNonDirectory, h: h}, nil
	}
}

// classifyOpen is the attribute-only, no-follow open used to classify an
// object a typed open refused.
func classifyOpen(parent windows.Handle, name string) (windows.Handle, *Error) {
	h, st := ntOpen(parent, name, readAttributesAccess, dispOpen, optOpenReparsePoint)
	if st != 0 {
		return 0, mapNtstatus(st)
	}
	return h, nil
}

// stepDirectory resolves one directory component from the top of stack: "."
// is skipped, ".." pops the held stack (never opening ".."), and any other
// name is opened directory-only with FILE_OPEN_REPARSE_POINT relative to the
// held directory. A symbolic link is expanded into pending or refused by
// profile.
func stepDirectory(stack *[]windows.Handle, pending *[]string, component string, profile Profile, hops *int, maxHops int) *Error {
	if component == "." {
		return nil
	}
	if component == ".." {
		// The held stack is the physical ancestry under stable_tree: every entry
		// was opened relative to the one below it.
		if len(*stack) <= 1 {
			return newPolicyError(ReasonEscape, "dot-dot step escapes held root")
		}
		closeHandle((*stack)[len(*stack)-1])
		*stack = (*stack)[:len(*stack)-1]
		return nil
	}

	current := (*stack)[len(*stack)-1]
	var obs observed
	h, st := ntOpen(current, component, dirAccess, dispOpen, optDirectory|optOpenReparsePoint)
	switch st {
	case 0:
		o, err := observe(h)
		if err != nil {
			return err
		}
		obs = o
	case statusNotADirectory:
		ah, err := classifyOpen(current, component)
		if err != nil {
			return err
		}
		o, err := observe(ah)
		if err != nil {
			return err
		}
		if o.kind == observedDirectory {
			// The directory-only open refused it; report conservatively.
			o.close()
			return newError(ErrWrongType, "component changed type during resolution")
		}
		obs = o
	default:
		return mapNtstatus(st)
	}

	switch obs.kind {
	case observedDirectory:
		if obs.h == 0 {
			return newError(ErrIo, "directory observed without a traversal handle")
		}
		*stack = append(*stack, obs.h)
		return nil
	case observedSymlink:
		err := followSymlink(obs.h, profile, pending, hops, maxHops)
		obs.close()
		return err
	case observedOtherReparse:
		return reparseRefused()
	case observedSpecial:
		return specialFileRefused()
	default:
		obs.close()
		return newError(ErrWrongType, "expected directory, found regular file")
	}
}

// followSymlink applies the profile to the symbolic link held by h:
// no-links/v0 refuses it as a reparse point; containment/v0 consumes one hop
// and pushes the admitted target components in front of pending.
func followSymlink(h windows.Handle, profile Profile, pending *[]string, hops *int, maxHops int) *Error {
	if profile == ProfileNoLinks {
		// Under no-links/v0 every reparse point is refused as reparse_refused,
		// symbolic links included.
		return reparseRefused()
	}
	if *hops >= maxHops {
		return newPolicyError(ReasonHopLimit, "symlink hop limit exceeded")
	}
	*hops++
	raw, err := getReparsePoint(h)
	if err != nil {
		return err
	}
	relative, target, err := decodeSymlinkReparseBuffer(raw)
	if err != nil {
		return err
	}
	parts, err := windowsLinkTargetComponents(relative, target, profile)
	if err != nil {
		return err
	}
	*pending = append(parts, *pending...)
	return nil
}
