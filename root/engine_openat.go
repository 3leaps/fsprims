// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package root

import (
	"errors"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// The Unix engine resolves every name from the held root descriptor, one
// component at a time, with openat(2) relative to the directory handle that
// holds it. Each directory is opened directory-only and no-follow (see
// traverseDirFlags), so the open itself is the check: a symbolic link, special
// file or other non-directory planted at a component is refused or classified
// from that open's failure, never by a separate path lookup followed by an
// open. The leaf is opened no-follow and non-blocking, then inspected with
// fstat on the returned descriptor before it is read.

// rootSys is the held root directory descriptor, its identity and the
// filesystem type it is on.
type rootSys struct {
	dir    *os.File
	id     ObjectId
	fstype fsType
}

func (s rootSys) close() error { return s.dir.Close() }

// identityType is the filesystem type that decides whether the root's
// identity is reported.
func (s rootSys) identityType() fsType { return s.fstype }

// frame is a directory handle on the resolution stack, with its identity and
// the filesystem type it is on.
type frame struct {
	fd     int
	id     ObjectId
	fstype fsType
}

func closeFrames(stack []frame) {
	for i := len(stack) - 1; i >= 0; i-- {
		_ = unix.Close(stack[i].fd)
	}
}

// Open flags. leafReadFlags never blocks on a FIFO or device and never
// acquires a controlling terminal; O_NONBLOCK is cleared once fstat shows a
// regular file.
const (
	rootOpenFlags  = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	leafReadFlags  = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	createFlags    = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	listOpenFlags  = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	createFileMode = 0o600
)

// withFd runs fn with f's descriptor, holding a reference so the descriptor
// stays open for the call. A closed file fails with io_error.
func withFd(f *os.File, fn func(fd int) *Error) *Error {
	rc, err := f.SyscallConn()
	if err != nil {
		return newError(ErrIo, "held handle is not usable")
	}
	var res *Error
	if cerr := rc.Control(func(fd uintptr) { res = fn(int(fd)) }); cerr != nil {
		return newError(ErrIo, "held handle is closed")
	}
	return res
}

// sanitizeRootPath refuses an empty path or one containing NUL, trims
// trailing slashes (so a symlinked root leaf spelled "link/" is opened as the
// link itself and refused), and refuses a path whose last segment is "." or
// "..".
func sanitizeRootPath(path string) (string, *Error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return "", newError(ErrInvalidName, "root path must not be empty or contain NUL")
	}
	trimmed := path
	for len(trimmed) > 1 && trimmed[len(trimmed)-1] == '/' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if trimmed == ".." || strings.HasSuffix(trimmed, "/.") || strings.HasSuffix(trimmed, "/..") {
		return "", newError(ErrInvalidName, "root path must not end with dot or dot-dot segments")
	}
	return trimmed, nil
}

func openRootSys(path string, opts RootOptions) (rootSys, ObjectId, *Error) {
	// F7: path validation precedes capability selection.
	sanitized, perr := sanitizeRootPath(path)
	if perr != nil {
		return rootSys{}, ObjectId{}, perr
	}
	if opts.Capabilities.NoXdev || opts.Capabilities.Adversary == AdversaryConcurrentRenameResistant {
		return rootSys{}, ObjectId{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for open_root")
	}

	fd, err := openat(unix.AT_FDCWD, sanitized, rootOpenFlags, 0)
	if err != nil {
		return rootSys{}, ObjectId{}, classifyRootOpenError(sanitized, err)
	}
	kept := false
	defer func() {
		if !kept {
			_ = unix.Close(fd)
		}
	}()

	var st unix.Stat_t
	if err := fstat(fd, &st); err != nil {
		return rootSys{}, ObjectId{}, mapErrno(err)
	}
	switch ft := fileTypeOf(&st); {
	case ft == typeDirectory:
	case ft == typeSymlink:
		return rootSys{}, ObjectId{}, newPolicyError(ReasonLinkRefused, "root path is a symbolic link")
	case ft.isSpecial():
		return rootSys{}, ObjectId{}, newPolicyError(ReasonSpecialFile, "root path is a special file")
	default:
		return rootSys{}, ObjectId{}, newError(ErrWrongType, "root path is not a directory")
	}
	_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_RDONLY)

	id := statObjectID(&st)
	fstype := detectFsTypeOf(fd, &id)
	if opts.ExpectedIdentity != nil {
		// An expected-identity open is refused where identity is.
		if err := fstype.require(guaranteeIdentity); err != nil {
			return rootSys{}, ObjectId{}, err
		}
		if err := checkIdentityMatch(opts.ExpectedIdentity, id); err != nil {
			return rootSys{}, ObjectId{}, err
		}
	}
	kept = true
	return rootSys{dir: os.NewFile(uintptr(fd), sanitized), id: id, fstype: fstype}, id, nil
}

// classifyRootOpenError maps a failed root open. A link-guard errno is
// explained by a no-follow stat of the path's leaf.
func classifyRootOpenError(path string, openErr error) *Error {
	errno := errnoOf(openErr)
	if errno == unix.ENOENT {
		return newError(ErrNotFound, "root directory not found")
	}
	if errno == unix.ELOOP || errno == unix.ENOTDIR || errno == unix.EMLINK {
		var st unix.Stat_t
		if fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			switch ft := fileTypeOf(&st); {
			case ft == typeSymlink:
				return newPolicyError(ReasonLinkRefused, "root leaf is a symbolic link")
			case ft.isSpecial():
				return newPolicyError(ReasonSpecialFile, "root leaf is a special file")
			case ft == typeRegular:
				return newError(ErrWrongType, "root leaf is a regular file")
			}
		}
	}
	return mapErrno(openErr)
}

// stat inspects the held root descriptor.
func (s rootSys) stat() (statInfo, *Error) {
	if err := s.fstype.require(guaranteeIdentity); err != nil {
		return statInfo{}, err
	}
	var info statInfo
	err := withFd(s.dir, func(fd int) *Error {
		var st unix.Stat_t
		if err := fstat(fd, &st); err != nil {
			return mapErrno(err)
		}
		got, err := statInfoOf(&st)
		info = got
		return err
	})
	return info, err
}

// heldStat reads the identity, size and mtime of a held file from its live
// descriptor, after classifying the filesystem type of that descriptor.
func heldStat(f *os.File) (statInfo, *Error) {
	var info statInfo
	err := withFd(f, func(fd int) *Error {
		if err := detectFsTypeOf(fd, nil).require(guaranteeIdentity); err != nil {
			return err
		}
		var st unix.Stat_t
		if err := fstat(fd, &st); err != nil {
			return mapErrno(err)
		}
		got, err := statInfoOf(&st)
		info = got
		return err
	})
	return info, err
}

// statInfoOf is the identity, size and mtime of a stat result.
func statInfoOf(st *unix.Stat_t) (statInfo, *Error) {
	if st.Size < 0 {
		return statInfo{}, newError(ErrIo, "negative file size from fstat")
	}
	return statInfo{id: statObjectID(st), size: uint64(st.Size), mtime: mtimeOf(st)}, nil
}

// rootStack starts a resolution stack with a duplicate of the root
// descriptor, so the walk owns every descriptor it holds.
func (s rootSys) rootStack() ([]frame, *Error) {
	var stack []frame
	err := withFd(s.dir, func(fd int) *Error {
		dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return mapErrno(err)
		}
		stack = []frame{{fd: dup, id: s.id, fstype: s.fstype}}
		return nil
	})
	return stack, err
}

func (s rootSys) openRead(profile Profile, name string, components []string, maxHops int, maxBytes uint64) ([]byte, *os.File, ObjectId, fsType, *Error) {
	fd, st, leafType, _, err := s.openLeaf(profile, components, maxHops, false)
	if err != nil {
		return nil, nil, ObjectId{}, fsType{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	data, rerr := readBounded(f, maxBytes)
	if rerr != nil {
		_ = f.Close()
		return nil, nil, ObjectId{}, fsType{}, rerr
	}
	return data, f, statObjectID(&st), leafType, nil
}

// openRegular is open_regular: the open_read leaf sequence with no read. The
// parent's and the leaf's filesystem types must both allow identity.
func (s rootSys) openRegular(profile Profile, name string, components []string, maxHops int) (*os.File, statInfo, ObjectId, fsType, *Error) {
	fd, st, leafType, parentID, err := s.openLeaf(profile, components, maxHops, true)
	if err != nil {
		return nil, statInfo{}, ObjectId{}, fsType{}, err
	}
	info, ierr := statInfoOf(&st)
	if ierr != nil {
		_ = unix.Close(fd)
		return nil, statInfo{}, ObjectId{}, fsType{}, ierr
	}
	return os.NewFile(uintptr(fd), name), info, parentID, leafType, nil
}

// openLeaf resolves components to a regular file under profile and opens it
// with leafReadFlags relative to the held directory that holds it, then
// admits the opened descriptor (admitOpenedLeaf). It returns the owned
// descriptor, its fstat, its filesystem type, and the identity of the held
// parent it was opened from. With identity set, the parent's type must allow
// identity before the leaf is opened, and the leaf's type after, except that
// a final symbolic link under containment/v0 is followed first: the
// requirement then applies to the parent and leaf of its target.
func (s rootSys) openLeaf(profile Profile, components []string, maxHops int, identity bool) (int, unix.Stat_t, fsType, ObjectId, *Error) {
	fail := func(err *Error) (int, unix.Stat_t, fsType, ObjectId, *Error) {
		return -1, unix.Stat_t{}, fsType{}, ObjectId{}, err
	}
	if err := s.fstype.require(guaranteeResolve); err != nil {
		return fail(err)
	}
	stack, serr := s.rootStack()
	if serr != nil {
		return fail(serr)
	}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeFrames(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]

		if len(pending) > 0 || component == "." || component == ".." {
			if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
				return fail(err)
			}
			if len(pending) == 0 {
				return fail(newError(ErrWrongType, "resolved object is a directory, not a regular file"))
			}
			continue
		}

		parent := stack[len(stack)-1]
		if identity && !parent.fstype.allowed(guaranteeIdentity) {
			// The parent identity is part of the result: refused before the
			// leaf is opened, unless the leaf is a link containment/v0
			// follows elsewhere.
			var lst unix.Stat_t
			isLink := profile == ProfileContainment &&
				fstatat(parent.fd, component, &lst, unix.AT_SYMLINK_NOFOLLOW) == nil &&
				fileTypeOf(&lst) == typeSymlink
			if !isLink {
				return fail(parent.fstype.require(guaranteeIdentity))
			}
		}
		if leafOpenHook != nil {
			leafOpenHook(parent.fd, component)
		}
		fd, err := openat(parent.fd, component, leafReadFlags, 0)
		if err == nil {
			st, leafType, aerr := admitOpenedLeaf(fd, identity)
			if aerr != nil {
				return fail(aerr)
			}
			if identity {
				// The entry may have been replaced by a regular file since it
				// was seen as a link.
				if perr := parent.fstype.require(guaranteeIdentity); perr != nil {
					_ = unix.Close(fd)
					return fail(perr)
				}
			}
			return fd, st, leafType, parent.id, nil
		}
		if errnoOf(err) == unix.ENOENT {
			return fail(newError(ErrNotFound, "file not found"))
		}
		// Any other leaf-open failure is classified by a no-follow stat of the
		// entry: a socket gives ENXIO (Linux) or EOPNOTSUPP (macOS), not a
		// type-specific errno.
		if cerr := classifyOpenFailure(parent.fd, component, err, profile, &pending, &hops, maxHops, false); cerr != nil {
			return fail(cerr)
		}
	}
	return fail(newError(ErrWrongType, "resolved object is a directory, not a regular file"))
}

// admitOpenedLeaf inspects a leaf opened by openLeaf: it must be a regular
// file on a filesystem type that allows reading (and identity, when asked),
// and its O_NONBLOCK is then cleared. The descriptor is closed on refusal.
func admitOpenedLeaf(fd int, identity bool) (unix.Stat_t, fsType, *Error) {
	fail := func(err *Error) (unix.Stat_t, fsType, *Error) {
		_ = unix.Close(fd)
		return unix.Stat_t{}, fsType{}, err
	}
	var st unix.Stat_t
	if err := fstat(fd, &st); err != nil {
		return fail(mapErrno(err))
	}
	switch ft := fileTypeOf(&st); {
	case ft == typeRegular:
	case ft == typeDirectory:
		return fail(newError(ErrWrongType, "expected regular file, found directory"))
	case ft == typeSymlink:
		return fail(newPolicyError(ReasonLinkRefused, "symbolic link refused"))
	default:
		return fail(newPolicyError(ReasonSpecialFile, "special file refused"))
	}
	// The leaf can be a file mount from another filesystem, and an overlayfs
	// file can report its layer's device: read the type from the leaf's own
	// handle before reading.
	id := statObjectID(&st)
	leafType := detectFsTypeOf(fd, &id)
	if err := leafType.require(guaranteeResolve); err != nil {
		return fail(err)
	}
	if identity {
		if err := leafType.require(guaranteeIdentity); err != nil {
			return fail(err)
		}
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_RDONLY); err != nil {
		return fail(newError(ErrIo, "failed to clear O_NONBLOCK on regular file"))
	}
	return st, leafType, nil
}

func (s rootSys) createExclusive(profile Profile, name string, components []string, maxHops int) (*os.File, ObjectId, fsType, *Error) {
	parentParts := components[:len(components)-1]
	leaf := components[len(components)-1]

	if err := s.fstype.require(guaranteeResolve); err != nil {
		return nil, ObjectId{}, fsType{}, err
	}
	stack, serr := s.rootStack()
	if serr != nil {
		return nil, ObjectId{}, fsType{}, serr
	}
	defer func() { closeFrames(stack) }()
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
	if err := parent.fstype.require(guaranteeCreate); err != nil {
		return nil, ObjectId{}, fsType{}, err
	}
	fd, err := createLeaf(parent.fd, leaf, createFlags)
	if err != nil {
		return nil, ObjectId{}, fsType{}, classifyCreateFailure(parent.fd, leaf, err)
	}
	var st unix.Stat_t
	if err := postCreateFstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, ObjectId{}, fsType{}, newError(ErrUnknownMutationOutcome, "file was created but post-create fstat failed")
	}
	return os.NewFile(uintptr(fd), name), statObjectID(&st), parent.fstype, nil
}

// Test seams for create_exclusive. Both are nil outside tests.
var (
	// createLeafHook, when set, replaces the exclusive-create open; handled
	// reports whether it did.
	createLeafHook func(parentFd int, leaf string, flags int) (fd int, err error, handled bool)
	// postCreateFstatHook, when set, can fail the post-create fstat.
	postCreateFstatHook func() error
)

// createLeaf is the exclusive-create open. Like every mutating call here it is
// not retried on EINTR: a retry could report already_exists for the entry the
// interrupted call created.
func createLeaf(parentFd int, leaf string, flags int) (int, error) {
	if createLeafHook != nil {
		if fd, err, handled := createLeafHook(parentFd, leaf, flags); handled {
			return fd, err
		}
	}
	return unix.Openat(parentFd, leaf, flags, createFileMode)
}

// postCreateFstat is the fstat of a descriptor that create_exclusive created.
func postCreateFstat(fd int, st *unix.Stat_t) error {
	if postCreateFstatHook != nil {
		if err := postCreateFstatHook(); err != nil {
			return err
		}
	}
	return fstat(fd, st)
}

// classifyCreateFailure maps a failed openat(O_CREAT|O_EXCL|O_NOFOLLOW) to a
// result category (F4).
//
// unknown_mutation_outcome is reserved for failures that cannot establish
// whether the entry was created. Errnos the kernel returns before creating
// anything (existence, lookup, permission, read-only, space, quota and
// descriptor-limit failures) keep their definite category. Any other errno
// (EIO, EINTR, ETIMEDOUT, ESTALE, ...) can follow a create that happened,
// notably on network filesystems, so the leaf is inspected without following
// links: absent means nothing was created (io_error); present, or not
// inspectable, means the outcome is unknown. Blind retry is forbidden.
func classifyCreateFailure(parentFd int, leaf string, err error) *Error {
	switch errnoOf(err) {
	case unix.EEXIST:
		return newError(ErrAlreadyExists, "target entry already exists")
	case unix.ENOENT, unix.ENOTDIR, unix.ELOOP, unix.EISDIR, unix.ENAMETOOLONG,
		unix.EACCES, unix.EPERM, unix.EROFS, unix.EINVAL, unix.ENOSPC, unix.EDQUOT,
		unix.EMFILE, unix.ENFILE:
		return mapErrno(err)
	}
	var st unix.Stat_t
	if errnoOf(fstatat(parentFd, leaf, &st, unix.AT_SYMLINK_NOFOLLOW)) == unix.ENOENT {
		return newError(ErrIo, "exclusive create failed and no entry was created")
	}
	return newError(ErrUnknownMutationOutcome, "exclusive create failed and the entry may have been created")
}

func (s rootSys) readDir(profile Profile, components []string, maxHops int, req readDirRequest) ([]DirEntry, *ObjectId, *Error) {
	if err := s.fstype.require(guaranteeResolve); err != nil {
		return nil, nil, err
	}
	stack, serr := s.rootStack()
	if serr != nil {
		return nil, nil, serr
	}
	defer func() { closeFrames(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return nil, nil, err
		}
	}

	held := stack[len(stack)-1]
	var dirID *ObjectId
	if req.wantsIdentity() {
		// The identity of the held directory handle, checked before anything
		// is enumerated; unobtainable identity is never a mismatch.
		if err := held.fstype.require(guaranteeIdentity); err != nil {
			return nil, nil, err
		}
		if err := checkIdentityMatch(req.expected, held.id); err != nil {
			return nil, nil, err
		}
		id := held.id
		dirID = &id
	}
	target := held.fd
	entries := make([]DirEntry, 0)
	err := forEachDirent(target, func(raw []byte, ft fileType) *Error {
		if !utf8.Valid(raw) {
			return newError(ErrInvalidName, "non-UTF-8 directory entry encountered during read_dir")
		}
		entryName := string(raw)
		if obsErr := ValidateObservedEntryName(entryName); obsErr != nil {
			return obsErr
		}
		if req.metadata {
			if len(entries) >= req.maxEntries {
				return newError(ErrBoundExceeded, "directory entry count exceeds max_entries")
			}
			if readDirMetadataHook != nil {
				readDirMetadataHook(entryName)
			}
			e, merr := observeEntry(held, entryName)
			if merr != nil {
				// The listing is refused whole: not_found would suggest the
				// listed directory is missing.
				if merr.Kind == ErrNotFound {
					return newError(ErrIo, "a listed entry vanished before its metadata was read")
				}
				return merr
			}
			entries = append(entries, DirEntry{Name: entryName, Kind: e.kind, Identity: &e.info.id, Mtime: &e.info.mtime})
			if e.kind == KindRegularFile {
				entries[len(entries)-1].ByteLength = &e.info.size
			}
			return nil
		}
		// An entry whose type the directory does not report is typed by
		// fstatat(AT_SYMLINK_NOFOLLOW) relative to the listed directory; one
		// that is gone by then is not_found.
		ft, terr := entryType(target, entryName, ft)
		if terr != nil {
			return terr
		}
		entries = append(entries, DirEntry{Name: entryName, Kind: entryKindOf(ft)})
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

// observedEntry is a no-follow observation of one entry of a held directory.
type observedEntry struct {
	kind FileKind
	info statInfo
}

// observeEntry observes name in the held directory without following it:
// fstatat(AT_SYMLINK_NOFOLLOW) relative to the held descriptor, then the
// entry's filesystem type must allow identity. An entry gone by then is
// not_found (read_dir refuses the listing with io_error).
func observeEntry(parent frame, name string) (observedEntry, *Error) {
	var st unix.Stat_t
	if err := fstatat(parent.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return observedEntry{}, mapErrno(err)
	}
	info, err := statInfoOf(&st)
	if err != nil {
		return observedEntry{}, err
	}
	ft := fileTypeOf(&st)
	if err := entryFsType(parent, name, info.id, ft).require(guaranteeIdentity); err != nil {
		return observedEntry{}, err
	}
	return observedEntry{kind: entryKindOf(ft), info: info}, nil
}

// entryFsType is the filesystem type of an entry observed without following
// in the held directory parent. An entry on the parent's device is on the
// parent's filesystem. One on another device is a mount point (or a Linux
// file mount): it is opened no-follow, without data access where the host
// allows, and its type read from that handle, accepted only when the handle is
// the observed object. Anything else is the unknown type.
func entryFsType(parent frame, name string, id ObjectId, ft fileType) fsType {
	if fsTypeHook != nil {
		if t, ok := fsTypeHook(id); ok {
			return t
		}
	}
	if id.Device == parent.id.Device {
		return parent.fstype
	}
	fd, ok := openEntryProbe(parent.fd, name, ft)
	if !ok {
		return unknownFsType()
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if fstat(fd, &st) != nil || statObjectID(&st) != id {
		return unknownFsType()
	}
	return fsTypeBelow(parent.id, parent.fstype, id, fd)
}

// lookup is the lookup operation: the parent of the final component is
// resolved like a read_dir directory, then the final component is observed
// without following relative to that held parent.
func (s rootSys) lookup(profile Profile, components []string, maxHops int) (LookupResult, *Error) {
	if err := s.fstype.require(guaranteeResolve); err != nil {
		return LookupResult{}, err
	}
	stack, serr := s.rootStack()
	if serr != nil {
		return LookupResult{}, serr
	}
	defer func() { closeFrames(stack) }()
	pending := append([]string(nil), components[:len(components)-1]...)
	hops := 0
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
			return LookupResult{}, err
		}
	}
	parent := stack[len(stack)-1]
	// The parent identity is part of the result: refused before the leaf is
	// observed.
	if err := parent.fstype.require(guaranteeIdentity); err != nil {
		return LookupResult{}, err
	}
	leaf := components[len(components)-1]
	var st unix.Stat_t
	if err := fstatat(parent.fd, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return LookupResult{}, mapErrno(err)
	}
	ft := fileTypeOf(&st)
	if ft == typeSymlink && profile == ProfileNoLinks {
		return LookupResult{}, newPolicyError(ReasonLinkRefused, "symbolic link refused under no-links/v0")
	}
	info, err := statInfoOf(&st)
	if err != nil {
		return LookupResult{}, err
	}
	leafType := entryFsType(parent, leaf, info.id, ft)
	if err := leafType.require(guaranteeResolve); err != nil {
		return LookupResult{}, err
	}
	if err := leafType.require(guaranteeIdentity); err != nil {
		return LookupResult{}, err
	}
	res := LookupResult{Kind: entryKindOf(ft), Identity: info.id, Mtime: info.mtime, ParentIdentity: parent.id}
	if ft == typeRegular {
		res.ByteLength = info.size
	}
	return res, nil
}

// stepDirectory resolves one directory component from the top of stack: "."
// is skipped, ".." pops a held frame after checking that the physical parent
// is the frame below (never opening ".."), and any other name is opened
// directory-only and no-follow relative to the held directory. A failed open
// is classified by classifyOpenFailure, which may expand a link into pending.
func stepDirectory(stack *[]frame, pending *[]string, component string, profile Profile, hops *int, maxHops int) *Error {
	if component == "." {
		return nil
	}
	if component == ".." {
		if len(*stack) <= 1 {
			return newPolicyError(ReasonEscape, "dot-dot step escapes held root")
		}
		top := (*stack)[len(*stack)-1]
		expectedParent := (*stack)[len(*stack)-2].id
		var pst unix.Stat_t
		if err := fstatat(top.fd, "..", &pst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return mapErrno(err)
		}
		if statObjectID(&pst) != expectedParent {
			return newPolicyError(ReasonEscape, "physical parent identity diverged from held root stack")
		}
		_ = unix.Close(top.fd)
		*stack = (*stack)[:len(*stack)-1]
		return nil
	}

	current := (*stack)[len(*stack)-1]
	childFd, err := openat(current.fd, component, traverseDirFlags, 0)
	if err != nil {
		if errnoOf(err) == unix.ENOENT {
			return newError(ErrNotFound, "component not found")
		}
		return classifyOpenFailure(current.fd, component, err, profile, pending, hops, maxHops, true)
	}
	var st unix.Stat_t
	if err := fstat(childFd, &st); err != nil {
		_ = unix.Close(childFd)
		return mapErrno(err)
	}
	switch ft := fileTypeOf(&st); {
	case ft == typeDirectory:
		// A traversed mount is checked before anything is looked up in it.
		id := statObjectID(&st)
		childType := fsTypeBelow(current.id, current.fstype, id, childFd)
		if err := childType.require(guaranteeResolve); err != nil {
			_ = unix.Close(childFd)
			return err
		}
		*stack = append(*stack, frame{fd: childFd, id: id, fstype: childType})
		return nil
	case ft == typeSymlink:
		_ = unix.Close(childFd)
		return newPolicyError(ReasonLinkRefused, "symbolic link refused")
	case ft.isSpecial():
		_ = unix.Close(childFd)
		return newPolicyError(ReasonSpecialFile, "special file refused")
	default:
		_ = unix.Close(childFd)
		return newError(ErrWrongType, "component is not a directory")
	}
}

// classifyOpenFailure classifies a failed no-follow open (other than ENOENT)
// of component by a no-follow stat of the entry.
//
// A symlink is expanded (or refused) only when the errno is one the no-follow
// guard produces (ELOOP, ENOTDIR, EMLINK); any other errno on a link is not
// proof that guard fired. A special file, or an object of the wrong type for
// the position, is refused by type. Otherwise the open errno is mapped, which
// yields io_error when nothing above explains it. A nil result means a link
// was expanded into pending.
func classifyOpenFailure(dirFd int, component string, openErr error, profile Profile, pending *[]string, hops *int, maxHops int, requireDirectory bool) *Error {
	errno := errnoOf(openErr)
	linkGuard := errno == unix.ELOOP || errno == unix.ENOTDIR || errno == unix.EMLINK
	var st unix.Stat_t
	if serr := fstatat(dirFd, component, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil {
		switch ft := fileTypeOf(&st); {
		case ft == typeSymlink && linkGuard:
			return expandLink(dirFd, component, profile, pending, hops, maxHops)
		case ft.isSpecial():
			return newPolicyError(ReasonSpecialFile, "special file refused")
		case ft == typeRegular && requireDirectory:
			return newError(ErrWrongType, "expected directory, found regular file")
		case ft == typeDirectory && !requireDirectory:
			return newError(ErrWrongType, "expected regular file, found directory")
		}
	} else if linkGuard {
		if errnoOf(serr) == unix.ENOENT {
			return newError(ErrNotFound, "component not found")
		}
		return mapErrno(serr)
	}
	return mapErrno(openErr)
}

// expandLink applies the profile to a link observed at component: no-links/v0
// refuses it; containment/v0 consumes one hop and pushes the admitted target
// components in front of pending.
func expandLink(dirFd int, component string, profile Profile, pending *[]string, hops *int, maxHops int) *Error {
	if profile == ProfileNoLinks {
		return newPolicyError(ReasonLinkRefused, "symbolic link refused under no-links/v0")
	}
	if *hops >= maxHops {
		return newPolicyError(ReasonHopLimit, "symlink hop limit exceeded")
	}
	*hops++
	target, err := readlinkat(dirFd, component)
	if err != nil {
		return mapErrno(err)
	}
	if !utf8.ValidString(target) {
		return newError(ErrInvalidName, "non-UTF-8 symlink target")
	}
	parts, admErr := AdmittedComponents(target, profile, true)
	if admErr != nil {
		return admErr
	}
	*pending = append(parts, *pending...)
	return nil
}

// mapErrno maps an operating-system error to a category.
func mapErrno(err error) *Error {
	switch errnoOf(err) {
	case unix.ENOENT:
		return newError(ErrNotFound, "entry not found")
	case unix.EEXIST:
		return newError(ErrAlreadyExists, "entry already exists")
	case unix.ENOTDIR, unix.EISDIR:
		return newError(ErrWrongType, "object type does not match operation")
	case unix.ELOOP:
		return newPolicyError(ReasonLinkRefused, "symbolic link refused")
	case unix.ENAMETOOLONG:
		return newError(ErrInvalidName, "name too long")
	default:
		return newError(ErrIo, "operating-system I/O failure")
	}
}

// errnoOf is the errno carried by err, or 0.
func errnoOf(err error) unix.Errno {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}

// fileType is the type field of a stat mode.
type fileType int

const (
	typeUnknown fileType = iota
	typeDirectory
	typeRegular
	typeSymlink
	typeFifo
	typeSocket
	typeCharDevice
	typeBlockDevice
)

func fileTypeOf(st *unix.Stat_t) fileType {
	switch uint32(st.Mode) & unix.S_IFMT {
	case unix.S_IFDIR:
		return typeDirectory
	case unix.S_IFREG:
		return typeRegular
	case unix.S_IFLNK:
		return typeSymlink
	case unix.S_IFIFO:
		return typeFifo
	case unix.S_IFSOCK:
		return typeSocket
	case unix.S_IFCHR:
		return typeCharDevice
	case unix.S_IFBLK:
		return typeBlockDevice
	default:
		return typeUnknown
	}
}

func (t fileType) isSpecial() bool {
	return t == typeFifo || t == typeSocket || t == typeCharDevice || t == typeBlockDevice
}

// leafOpenHook, when set by a test, runs before the open_regular leaf open
// with the held parent and the leaf name. Nil outside tests.
var leafOpenHook func(parentFd int, name string)

// fsTypeHook, when set by a test, classifies the object with a given identity
// as a given filesystem type, as a mount of that type would be. Nil outside
// tests.
var fsTypeHook func(id ObjectId) (fsType, bool)

// detectFsTypeOf is the filesystem type of fd. id is fd's identity when the
// caller has it; it is read only when a test seam is set.
func detectFsTypeOf(fd int, id *ObjectId) fsType {
	if fsTypeHook != nil {
		if id == nil {
			var st unix.Stat_t
			if fstat(fd, &st) == nil {
				got := statObjectID(&st)
				id = &got
			}
		}
		if id != nil {
			if t, ok := fsTypeHook(*id); ok {
				return t
			}
		}
	}
	return detectFsType(fd)
}

// fsTypeBelow is the filesystem type of a directory opened below a parent,
// read from the child's own handle.
func fsTypeBelow(parent ObjectId, parentType fsType, child ObjectId, childFd int) fsType {
	if fsTypeHook != nil {
		if t, ok := fsTypeHook(child); ok {
			return t
		}
	}
	return fsTypeBelowOS(parent, parentType, child, childFd)
}

// Read-only system calls are retried on EINTR; mutating ones never are.

func openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func fstat(fd int, st *unix.Stat_t) error {
	for {
		if err := unix.Fstat(fd, st); err != unix.EINTR {
			return err
		}
	}
}

func fstatat(dirfd int, name string, st *unix.Stat_t, flags int) error {
	for {
		if err := unix.Fstatat(dirfd, name, st, flags); err != unix.EINTR {
			return err
		}
	}
}

// maxLinkTarget bounds the readlinkat buffer.
const maxLinkTarget = 1 << 20

func readlinkat(dirfd int, name string) (string, error) {
	for size := 256; size <= maxLinkTarget; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err == unix.EINTR {
			size /= 2
			continue
		}
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", unix.ENAMETOOLONG
}
