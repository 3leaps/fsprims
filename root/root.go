// SPDX-License-Identifier: MIT OR Apache-2.0

// Package root provides typed local filesystem operations relative to a held
// root under the filesystem-access/v0 contract. This release enforces both
// profiles the contract defines, containment/v0 and no-links/v0; see
// SupportedProfiles.
package root

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// Profile identifies the link and containment policy enforced at the operation.
type Profile string

const (
	// ProfileContainment allows relative symbolic links and ".." only while
	// every visited directory object and link target stays within the held root.
	ProfileContainment Profile = "containment/v0"
	// ProfileNoLinks refuses symbolic links on every component; on Windows it
	// refuses every reparse point, symbolic links included, as reparse_refused.
	ProfileNoLinks Profile = "no-links/v0"
)

// supportedProfiles lists the profiles this release enforces.
var supportedProfiles = []Profile{ProfileContainment, ProfileNoLinks}

// SupportedProfiles returns the profiles this release enforces, as a new slice:
// both profiles filesystem-access/v0 defines, ProfileContainment and
// ProfileNoLinks. A string that is not a profile identifier is refused with
// ErrInvalidName before name validation, resolution or mutation.
func SupportedProfiles() []Profile {
	return append([]Profile(nil), supportedProfiles...)
}

// checkProfileID is shape validation: a string that is not a filesystem-access/v0
// profile identifier is refused as invalid_name before anything else, as the
// TypeScript binding does. A defined but unsupported profile reaches selectProfile.
func checkProfileID(profile Profile) *Error {
	if profile == ProfileContainment || profile == ProfileNoLinks {
		return nil
	}
	return newError(ErrInvalidName, "unknown profile identifier")
}

// selectProfile is capability selection for the requested profile (F5/F7): a
// profile outside enabled is refused before acting. No silent downgrade.
func selectProfile(profile Profile, enabled []Profile) *Error {
	for _, p := range enabled {
		if p == profile {
			return nil
		}
	}
	return newError(ErrUnsupportedCapability, "requested profile is not supported by this release")
}

// Operation identifies a filesystem-access/v0 operation.
type Operation string

const (
	OpOpenRoot        Operation = "open_root"
	OpOpenRead        Operation = "open_read"
	OpOpenRegular     Operation = "open_regular"
	OpLookup          Operation = "lookup"
	OpCreateExclusive Operation = "create_exclusive"
	OpReadDir         Operation = "read_dir"
	OpStat            Operation = "stat"
	OpSameObject      Operation = "same_object"
	OpWalk            Operation = "walk"
)

// AdversaryLevel identifies the adversary qualification level.
type AdversaryLevel string

const (
	AdversaryStableTree                AdversaryLevel = "stable_tree"
	AdversaryConcurrentRenameResistant AdversaryLevel = "concurrent_rename_resistant"
)

// ErrorKind is the closed error category vocabulary of filesystem-access/v0.
type ErrorKind string

const (
	ErrInvalidName            ErrorKind = "invalid_name"
	ErrPolicyDenied           ErrorKind = "policy_denied"
	ErrUnsupportedCapability  ErrorKind = "unsupported_capability"
	ErrNotFound               ErrorKind = "not_found"
	ErrAlreadyExists          ErrorKind = "already_exists"
	ErrWrongType              ErrorKind = "wrong_type"
	ErrBoundExceeded          ErrorKind = "bound_exceeded"
	ErrIo                     ErrorKind = "io_error"
	ErrUnknownMutationOutcome ErrorKind = "unknown_mutation_outcome"
)

// PolicyReason is the closed reason vocabulary when Kind == ErrPolicyDenied.
type PolicyReason string

const (
	ReasonEscape         PolicyReason = "escape"
	ReasonLinkRefused    PolicyReason = "link_refused"
	ReasonReparseRefused PolicyReason = "reparse_refused"
	ReasonSpecialFile    PolicyReason = "special_file"
	ReasonCrossDevice    PolicyReason = "cross_device"
	ReasonHopLimit       PolicyReason = "hop_limit"
	// ReasonIdentityMismatch: the identity of an opened directory handle
	// differs from the expected identity the caller supplied (open_root
	// ExpectedIdentity, read_dir ExpectedDirectoryIdentity).
	ReasonIdentityMismatch PolicyReason = "identity_mismatch"
)

// Error is a path-free fsprims error value.
//
// A filesystem-type refusal (ErrUnsupportedCapability on a type that does not
// allow the operation) also names the detected filesystem type, in Filesystem
// and in its Error text as "(filesystem type NAME)". The name is limited to a
// short run of ASCII letters, digits, spaces and "._+-()"; it is never a host
// path.
//
// A refused Walk may also carry the observed in-root path of the entry or
// directory where it failed (ObservedPath). Those are names read from the
// tree, so they are kept out of the Error text.
type Error struct {
	Kind   ErrorKind
	Reason PolicyReason
	Detail string

	filesystem   string
	observedPath []string
}

// Filesystem is the detected filesystem type named by a filesystem-type
// refusal, or "" for any other error.
func (e *Error) Filesystem() string { return e.filesystem }

// ObservedPath is, for a refused Walk, the observed in-root path (root-relative
// components) of the first failing entry, or of the verified directory whose
// enumeration failed; nil otherwise. It is set only for ErrInvalidName,
// ErrWrongType, ErrPolicyDenied, ErrIo and ErrNotFound, and only when the
// failure has a verified, representable observation. The result is a copy.
func (e *Error) ObservedPath() []string {
	if e.observedPath == nil {
		return nil
	}
	return append([]string{}, e.observedPath...)
}

// withObservedPath attaches a walk's observed in-root path to e and returns
// e. It is ignored for the categories that never carry one (bound_exceeded,
// unsupported_capability, already_exists, unknown_mutation_outcome).
func (e *Error) withObservedPath(path []string) *Error {
	switch e.Kind {
	case ErrInvalidName, ErrWrongType, ErrPolicyDenied, ErrIo, ErrNotFound:
		e.observedPath = append([]string{}, path...)
	}
	return e
}

func (e *Error) Error() string {
	var s string
	switch {
	case e.Reason != "" && e.Detail != "":
		s = fmt.Sprintf("%s (%s): %s", e.Kind, e.Reason, e.Detail)
	case e.Reason != "":
		s = fmt.Sprintf("%s (%s)", e.Kind, e.Reason)
	case e.Detail != "":
		s = fmt.Sprintf("%s: %s", e.Kind, e.Detail)
	default:
		s = string(e.Kind)
	}
	if e.filesystem != "" {
		s += " (filesystem type " + e.filesystem + ")"
	}
	return s
}

func newError(kind ErrorKind, detail string) *Error {
	return &Error{Kind: kind, Detail: detail}
}

func newPolicyError(reason PolicyReason, detail string) *Error {
	return &Error{Kind: ErrPolicyDenied, Reason: reason, Detail: detail}
}

// FileKind is the observed entry or object kind.
type FileKind string

const (
	KindDirectory    FileKind = "directory"
	KindRegularFile  FileKind = "regular_file"
	KindSymlink      FileKind = "symlink"
	KindReparsePoint FileKind = "reparse_point"
	KindOther        FileKind = "other"
)

// DirEntry is one immediate entry observed by ReadDir.
//
// Identity, Mtime and ByteLength are set only for a listing that requested
// entry metadata (ReadDirOptions.Metadata); ByteLength only for a regular
// file. They are observed without following links relative to the held
// directory handle: a symbolic link carries its own identity and mtime, never
// its target's. They are observations at listing time (F6).
type DirEntry struct {
	Name       string    `json:"name"`
	Kind       FileKind  `json:"kind"`
	Identity   *ObjectId `json:"identity,omitempty"`
	Mtime      *Mtime    `json:"mtime,omitempty"`
	ByteLength *uint64   `json:"byte_length,omitempty"`
}

// DirListing is a completed read_dir (Root.ReadDirListing).
type DirListing struct {
	// Entries is every immediate entry, sorted by name.
	Entries []DirEntry `json:"entries"`
	// DirectoryIdentity is the identity read from the directory handle held
	// during enumeration, set when the request asked for entry metadata or
	// supplied ExpectedDirectoryIdentity (also when Entries is empty). The
	// handle is closed before ReadDirListing returns, so it is an
	// observation: it cannot by itself rule out the directory's removal and
	// identity reuse afterwards (F6).
	DirectoryIdentity *ObjectId `json:"directory_identity,omitempty"`
}

// WalkDescent is how Walk treated an observed entry.
type WalkDescent string

const (
	// DescentDescended: a directory opened and enumerated.
	DescentDescended WalkDescent = "descended"
	// DescentNotDescendedDepthLimit: a directory at MaxDepth, reported but not
	// opened.
	DescentNotDescendedDepthLimit WalkDescent = "not_descended_depth_limit"
	// DescentNotApplicable: not a directory; never opened or descended.
	DescentNotApplicable WalkDescent = "not_applicable"
)

// WalkEntry is one entry observed by Walk.
type WalkEntry struct {
	// ObservedPath is the physical path relative to the held root, one raw
	// observed name per component (start directory components first).
	ObservedPath []string `json:"observed_path"`
	// Kind is the observed kind at enumeration time.
	Kind FileKind `json:"kind"`
	// Depth is 1 for children of the start directory, d+1 below a depth-d
	// directory.
	Depth int `json:"depth"`
	// Descent is whether the entry was descended.
	Descent WalkDescent `json:"descent"`
}

// Walk is a completed walk (Root.WalkWith).
//
// It is complete within MaxDepth for a tree that does not change during the
// walk (stable_tree); it is not a snapshot under concurrent change. Entries
// carry no object identity: hold a handle and use HeldFile.Stat or SameObject
// when continuity matters.
type Walk struct {
	// ResolvedPath is the physical path of the start directory relative to the
	// held root (empty for the root itself), in its stored spelling. Under
	// containment/v0 it can differ from the requested name when the name
	// traverses a link.
	ResolvedPath []string `json:"resolved_path"`
	// Entries is every observed entry below the start directory, sorted by
	// ObservedPath. The start directory, "." and ".." are excluded.
	Entries []WalkEntry `json:"entries"`
	// DepthPruned is true when any directory was reported at MaxDepth without
	// descent.
	DepthPruned bool `json:"depth_pruned"`
}

// ObjectId is the raw platform object identity under F6.
type ObjectId struct {
	Kind         string `json:"kind"`
	Device       string `json:"device,omitempty"`
	Inode        string `json:"inode,omitempty"`
	VolumeSerial string `json:"volume_serial,omitempty"`
	FileID128    string `json:"file_id_128,omitempty"`
}

// Mtime is a native last-modification time, with no rounding: whole seconds
// since 1970-01-01T00:00:00Z, floor-divided so Nanoseconds is always in
// 0..999999999, including before 1970. Precision is whatever the filesystem
// stores. It is an observation, never evidence that content is unchanged.
type Mtime struct {
	Seconds     int64  `json:"seconds,string"`
	Nanoseconds uint32 `json:"nanoseconds"`
}

// normalizeMtime builds an Mtime from seconds and a nanosecond offset that
// may lie outside 0..999999999, flooring the seconds.
func normalizeMtime(sec, nsec int64) Mtime {
	sec += nsec / 1e9
	nsec %= 1e9
	if nsec < 0 {
		nsec += 1e9
		sec--
	}
	return Mtime{Seconds: sec, Nanoseconds: uint32(nsec)}
}

// windowsEpochOffset is the number of seconds from 1601-01-01T00:00:00Z to
// 1970-01-01T00:00:00Z.
const windowsEpochOffset = 11644473600

// mtimeFromWindowsTicks converts a Windows timestamp (100 ns ticks since
// 1601-01-01T00:00:00Z) exactly, without overflow for any int64 tick count.
func mtimeFromWindowsTicks(ticks int64) Mtime {
	sec := ticks / 1e7
	rem := ticks % 1e7
	if rem < 0 {
		rem += 1e7
		sec--
	}
	return Mtime{Seconds: sec - windowsEpochOffset, Nanoseconds: uint32(rem * 100)}
}

// Stat holds inspected metadata and identity for a held handle or an
// observed entry.
type Stat struct {
	Kind     FileKind
	Identity ObjectId
	// ByteLength is the length of a regular file; it is zero for every other
	// kind, which reports no length. It serializes as byte_length for a
	// regular file only (zero included).
	ByteLength uint64
	Mtime      Mtime
}

// statWire is the serialized shape of Stat and LookupResult: byte_length is
// present for a regular file only.
type statWire struct {
	Kind           FileKind  `json:"kind"`
	Identity       ObjectId  `json:"identity"`
	ByteLength     *uint64   `json:"byte_length,omitempty"`
	Mtime          Mtime     `json:"mtime"`
	ParentIdentity *ObjectId `json:"parent_identity,omitempty"`
}

func regularLength(kind FileKind, n uint64) *uint64 {
	if kind != KindRegularFile {
		return nil
	}
	return &n
}

// MarshalJSON serializes kind, identity, mtime and, for a regular file only,
// byte_length.
func (s Stat) MarshalJSON() ([]byte, error) {
	return json.Marshal(statWire{Kind: s.Kind, Identity: s.Identity, ByteLength: regularLength(s.Kind, s.ByteLength), Mtime: s.Mtime})
}

// UnmarshalJSON decodes the shape MarshalJSON writes; an absent byte_length
// decodes as zero.
func (s *Stat) UnmarshalJSON(data []byte) error {
	var w statWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*s = Stat{Kind: w.Kind, Identity: w.Identity, Mtime: w.Mtime}
	if w.ByteLength != nil {
		s.ByteLength = *w.ByteLength
	}
	return nil
}

// statInfo is what an engine reads from a held handle.
type statInfo struct {
	id    ObjectId
	size  uint64
	mtime Mtime
}

// OpenRegularOptions configures OpenRegularWith.
type OpenRegularOptions struct {
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
}

// LookupOptions configures LookupWith.
type LookupOptions struct {
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
}

// LookupResult is an accepted lookup: a no-follow observation of the final
// component relative to the held parent directory actually used. Every field
// is an observation (F6); an equal identity proves nothing about continuity
// unless a handle on that object was held across the observation.
type LookupResult struct {
	// Kind is the observed entry's own kind: a symbolic link or reparse point
	// is reported as itself, never followed.
	Kind FileKind `json:"kind"`
	// Identity is the observed entry's own identity.
	Identity ObjectId `json:"identity"`
	// ByteLength is the length of a regular file; zero for every other kind.
	// It serializes as byte_length for a regular file only (zero included).
	ByteLength uint64 `json:"byte_length"`
	Mtime      Mtime  `json:"mtime"`
	// ParentIdentity is the identity of the held parent directory handle the
	// final component was observed from (the root's for a direct child).
	ParentIdentity ObjectId `json:"parent_identity"`
}

// MarshalJSON serializes the result with byte_length for a regular file only.
func (r LookupResult) MarshalJSON() ([]byte, error) {
	pid := r.ParentIdentity
	return json.Marshal(statWire{Kind: r.Kind, Identity: r.Identity, ByteLength: regularLength(r.Kind, r.ByteLength), Mtime: r.Mtime, ParentIdentity: &pid})
}

// RequestCapabilities specifies optional capability requirements.
type RequestCapabilities struct {
	NoXdev    bool
	Adversary AdversaryLevel
}

// RootOptions configures OpenRootWith.
type RootOptions struct {
	Capabilities     RequestCapabilities
	ExpectedIdentity *ObjectId
}

// ReadOptions configures OpenReadWith.
type ReadOptions struct {
	MaxBytes       uint64
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
}

// CreateOptions configures CreateExclusiveWith.
type CreateOptions struct {
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
}

// ReadDirOptions configures ReadDirWith.
type ReadDirOptions struct {
	MaxEntries     int
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
	// Metadata adds each entry's no-follow identity, mtime and (regular files)
	// byte length, observed relative to the held directory handle. Where that
	// cannot be met for every entry the whole listing is refused with
	// ErrUnsupportedCapability, never returned partially.
	Metadata bool
	// ExpectedDirectoryIdentity, when set, is compared with the identity of the
	// held directory handle before anything is enumerated; a mismatch is
	// refused with ErrPolicyDenied / ReasonIdentityMismatch and no entries,
	// even for an empty directory.
	ExpectedDirectoryIdentity *ObjectId
}

// readDirRequest is the metadata part of a read_dir request an engine acts on.
type readDirRequest struct {
	maxEntries int
	metadata   bool
	expected   *ObjectId
}

// wantsIdentity is whether the listing reports or checks the directory's identity.
func (q readDirRequest) wantsIdentity() bool { return q.metadata || q.expected != nil }

// WalkOptions configures WalkWith.
type WalkOptions struct {
	// MaxEntries is the maximum number of entries across the whole walk
	// (0..MaxWalkEntries); one more refuses the walk with ErrBoundExceeded.
	MaxEntries int
	// MaxDepth is the maximum depth (1..MaxWalkDepth): directories at this
	// depth are reported with DescentNotDescendedDepthLimit and not opened.
	MaxDepth int
	// MaxSymlinkHops is the hop budget for resolving the start name under
	// containment/v0 (1..40; 0 selects the default, 40). Below the start
	// directory no link is ever followed.
	MaxSymlinkHops int
	Capabilities   RequestCapabilities
}

const (
	MaxNameBytes          = 4096
	DefaultMaxBytes       = 9007199254740991
	DefaultMaxSymlinkHops = 40
	MaxSymlinkHops        = 40
	// MaxReadDirEntries is the read_dir max_entries ceiling, plain and
	// metadata listings alike.
	MaxReadDirEntries = 131072
	MaxWalkEntries    = 131072
	MaxWalkDepth      = 256
)

var nextGeneration uint64

func issueGeneration() uint64 {
	return atomic.AddUint64(&nextGeneration, 1)
}

// IsRootedSpelling returns true if value starts with '/', '\', or an ASCII drive prefix 'X:'.
func IsRootedSpelling(value string) bool {
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "\\") {
		return true
	}
	if len(value) >= 2 && isASCIIAlpha(value[0]) && value[1] == ':' {
		return true
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// IsWindowsReservedDevice checks F1 reserved Windows device stems, including superscript digits.
func IsWindowsReservedDevice(segment string) bool {
	trimmed := strings.TrimRight(segment, " .")
	stem := trimmed
	if idx := strings.IndexByte(trimmed, '.'); idx >= 0 {
		stem = trimmed[:idx]
	}
	stem = strings.TrimRight(stem, " ")
	upper := asciiUpper(stem)
	switch upper {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(upper) >= 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) {
		rest := upper[3:]
		switch rest {
		case "1", "2", "3", "4", "5", "6", "7", "8", "9", "\u00b9", "\u00b2", "\u00b3":
			return true
		}
	}
	return false
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// AdmittedComponents validates a caller-supplied relative name or link target under F1/F3.
func AdmittedComponents(value string, profile Profile, linkTarget bool) ([]string, *Error) {
	if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return nil, newError(ErrInvalidName, "name is not valid UTF-8 or contains NUL")
	}
	if IsRootedSpelling(value) {
		if linkTarget {
			return nil, newPolicyError(ReasonEscape, "rooted link target escapes held root")
		}
		return nil, newError(ErrInvalidName, "rooted path is not a root-relative name")
	}
	if value == "" || len(value) > MaxNameBytes || strings.ContainsRune(value, '\\') || strings.ContainsRune(value, ':') {
		return nil, newError(ErrInvalidName, "name violates portable relative syntax")
	}
	parts := strings.Split(value, "/")
	for _, comp := range parts {
		if comp == "" {
			return nil, newError(ErrInvalidName, "name contains empty path segment")
		}
		if comp == "." || comp == ".." {
			if profile == ProfileNoLinks {
				return nil, newError(ErrInvalidName, "dot and dot-dot segments are refused under no-links/v0")
			}
			continue
		}
		if strings.HasSuffix(comp, ".") || strings.HasSuffix(comp, " ") || IsWindowsReservedDevice(comp) {
			return nil, newError(ErrInvalidName, "segment uses a trailing dot/space or reserved device alias")
		}
	}
	return parts, nil
}

// ValidateObservedEntryName checks a directory entry name against observed-name.schema.json.
func ValidateObservedEntryName(name string) *Error {
	if name == "" || len(name) > MaxNameBytes || name == "." || name == ".." || !utf8.ValidString(name) || strings.IndexByte(name, 0) >= 0 || strings.ContainsRune(name, '/') {
		return newError(ErrInvalidName, "unrepresentable directory entry name")
	}
	return nil
}

// HeldFile wraps an open file handle obtained from Root operations.
type HeldFile struct {
	file       *os.File
	identity   ObjectId
	kind       FileKind
	fstype     fsType
	generation uint64
	// parentID is the open-time parent identity of a handle from OpenRegular.
	parentID *ObjectId
}

func (h *HeldFile) File() *os.File { return h.file }

// Identity is the object identity captured when the handle was acquired. It
// is refused with ErrUnsupportedCapability, naming the filesystem type, when
// object identity is refused on the filesystem type the file is on.
func (h *HeldFile) Identity() (ObjectId, *Error) {
	if err := h.fstype.require(guaranteeIdentity); err != nil {
		return ObjectId{}, err
	}
	return h.identity, nil
}

func (h *HeldFile) LifetimeGeneration() uint64 { return h.generation }
func (h *HeldFile) Close() error               { return h.file.Close() }

// ParentIdentity is, for a handle from OpenRegular, the identity of the held
// directory handle the regular file was opened from, as of open: under
// containment/v0 the directory holding the resolved target, and for a direct
// child of the root the root's identity. It is an observation (F6) and does
// not follow later renames; recheck with Lookup. ok is false for a handle that
// did not come from OpenRegular.
func (h *HeldFile) ParentIdentity() (id ObjectId, ok bool) {
	if h.parentID == nil {
		return ObjectId{}, false
	}
	return *h.parentID, true
}

// BoundedReader reads the held file through a reader that refuses, rather
// than truncates, a file longer than maxBytes (see NewBoundedReader). The
// contract does not bound reads through an OpenRegular handle; this is the
// caller's bound.
func (h *HeldFile) BoundedReader(maxBytes uint64) *BoundedReader {
	return NewBoundedReader(h.file, maxBytes)
}

// BoundedReader is an io.Reader that delivers at most MaxBytes bytes of an
// underlying reader and refuses overflow: once MaxBytes bytes have been
// delivered, a further byte from the underlying reader fails the read with an
// *Error of kind ErrBoundExceeded, and every later Read fails the same way. It
// never reports io.EOF for a stream longer than the bound, so reading to a
// clean io.EOF proves the whole stream was at most MaxBytes long.
type BoundedReader struct {
	r         io.Reader
	remaining uint64
	err       error
}

// NewBoundedReader returns a BoundedReader over r with the given bound.
func NewBoundedReader(r io.Reader, maxBytes uint64) *BoundedReader {
	return &BoundedReader{r: r, remaining: maxBytes}
}

// Read implements io.Reader. Errors from the underlying reader other than
// io.EOF, and an underlying read that reports more bytes than requested, are
// returned as *Error of kind ErrIo.
func (b *BoundedReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if b.remaining == 0 {
		// The bound is reached: one more byte is an overflow, end of stream
		// is success.
		var probe [1]byte
		for tries := 0; ; tries++ {
			if tries == 100 {
				b.err = newError(ErrIo, "regular file reader makes no progress")
				return 0, b.err
			}
			n, err := b.r.Read(probe[:])
			if n > 0 {
				b.err = newError(ErrBoundExceeded, "regular file length exceeds the read bound")
				return 0, b.err
			}
			if err == io.EOF {
				return 0, io.EOF
			}
			if err != nil {
				b.err = newError(ErrIo, "failed reading regular file")
				return 0, b.err
			}
		}
	}
	if uint64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	if n < 0 || n > len(p) {
		// A reader that reports more bytes than the buffer it was given is
		// broken; refuse rather than count past the bound.
		b.err = newError(ErrIo, "regular file reader returned an invalid count")
		return 0, b.err
	}
	b.remaining -= uint64(n)
	if err != nil && err != io.EOF {
		b.err = newError(ErrIo, "failed reading regular file")
		return n, b.err
	}
	return n, err
}

// Stat inspects the held file handle.
func (h *HeldFile) Stat() (Stat, *Error) {
	return h.StatWith(h.generation, RequestCapabilities{})
}

// StatWith inspects the held file handle after verifying generation and capabilities (F6/F7).
func (h *HeldFile) StatWith(generation uint64, caps RequestCapabilities) (Stat, *Error) {
	if generation != h.generation {
		return Stat{}, newError(ErrIo, "stale or mismatched handle lifetime_generation")
	}
	if caps.NoXdev || caps.Adversary == AdversaryConcurrentRenameResistant {
		return Stat{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for stat")
	}
	info, err := heldStat(h.file)
	if err != nil {
		return Stat{}, err
	}
	st := Stat{Kind: h.kind, Identity: info.id, Mtime: info.mtime}
	if h.kind == KindRegularFile {
		st.ByteLength = info.size
	}
	return st, nil
}

// SameObject compares raw object identities of two held handles.
func SameObject(left *HeldFile, right *HeldFile) (bool, *Error) {
	return SameObjectWith(left, left.generation, right, right.generation, RequestCapabilities{})
}

// SameObjectWith compares raw object identities after verifying generations and capabilities (F6/F7).
func SameObjectWith(left *HeldFile, leftGen uint64, right *HeldFile, rightGen uint64, caps RequestCapabilities) (bool, *Error) {
	if left == nil || right == nil || leftGen != left.generation || rightGen != right.generation {
		return false, newError(ErrIo, "stale or mismatched handle lifetime_generation")
	}
	if caps.NoXdev || caps.Adversary == AdversaryConcurrentRenameResistant {
		return false, newError(ErrUnsupportedCapability, "requested capability is unsupported for same_object")
	}
	// Compare identities read from the live handles now; a closed handle fails.
	leftStat, err := left.StatWith(leftGen, caps)
	if err != nil {
		return false, err
	}
	rightStat, err := right.StatWith(rightGen, caps)
	if err != nil {
		return false, err
	}
	if leftStat.Identity.Kind != rightStat.Identity.Kind {
		return false, newError(ErrUnsupportedCapability, "incompatible object identity namespaces")
	}
	return leftStat.Identity == rightStat.Identity, nil
}

// Root is an open directory handle anchoring rooted filesystem operations.
type Root struct {
	sys        rootSys
	identity   ObjectId
	generation uint64
}

// OpenRoot acquires a held root directory handle under F2.
func OpenRoot(path string) (*Root, *Error) {
	return OpenRootWith(path, RootOptions{})
}

// OpenRootWith acquires a held root directory handle with explicit options under F2.
func OpenRootWith(path string, opts RootOptions) (*Root, *Error) {
	sys, id, err := openRootSys(path, opts)
	if err != nil {
		return nil, err
	}
	return &Root{
		sys:        sys,
		identity:   id,
		generation: issueGeneration(),
	}, nil
}

// Identity is the object identity captured when the root was opened. It is
// refused with ErrUnsupportedCapability, naming the filesystem type, when
// object identity is refused on the root's filesystem type.
func (r *Root) Identity() (ObjectId, *Error) {
	if err := r.sys.identityType().require(guaranteeIdentity); err != nil {
		return ObjectId{}, err
	}
	return r.identity, nil
}

func (r *Root) LifetimeGeneration() uint64 { return r.generation }
func (r *Root) Close() error               { return r.sys.close() }

// Stat inspects the held root directory handle.
func (r *Root) Stat() (Stat, *Error) {
	return r.StatWith(r.generation, RequestCapabilities{})
}

// StatWith inspects the held root directory handle after verifying generation and capabilities (F6/F7).
func (r *Root) StatWith(generation uint64, caps RequestCapabilities) (Stat, *Error) {
	if generation != r.generation {
		return Stat{}, newError(ErrIo, "stale or mismatched root lifetime_generation")
	}
	if caps.NoXdev || caps.Adversary == AdversaryConcurrentRenameResistant {
		return Stat{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for stat")
	}
	info, err := r.sys.stat()
	if err != nil {
		return Stat{}, err
	}
	return Stat{
		Kind:     KindDirectory,
		Identity: info.id,
		Mtime:    info.mtime,
	}, nil
}

func checkCaps(profile Profile, enabled []Profile, caps RequestCapabilities) *Error {
	if err := selectProfile(profile, enabled); err != nil {
		return err
	}
	if caps.NoXdev || caps.Adversary == AdversaryConcurrentRenameResistant {
		return newError(ErrUnsupportedCapability, "requested capability is unsupported")
	}
	return nil
}

func normalizeHops(maxHops int) (int, *Error) {
	if maxHops == 0 {
		return DefaultMaxSymlinkHops, nil
	}
	if maxHops < 1 || maxHops > MaxSymlinkHops {
		return 0, newError(ErrInvalidName, "max_symlink_hops must be between 1 and 40")
	}
	return maxHops, nil
}

// OpenRead resolves name under profile and reads at most maxBytes from a regular file.
func (r *Root) OpenRead(profile Profile, name string, maxBytes uint64) ([]byte, *Error) {
	data, held, err := r.OpenReadWith(profile, name, ReadOptions{MaxBytes: maxBytes, MaxSymlinkHops: DefaultMaxSymlinkHops})
	if held != nil {
		_ = held.Close()
	}
	return data, err
}

// OpenReadWith resolves name under profile with explicit ReadOptions, returning the bytes and HeldFile.
// A profile outside SupportedProfiles fails with ErrUnsupportedCapability.
func (r *Root) OpenReadWith(profile Profile, name string, opts ReadOptions) ([]byte, *HeldFile, *Error) {
	return r.openReadWith(profile, name, opts, supportedProfiles)
}

func (r *Root) openReadWith(profile Profile, name string, opts ReadOptions, enabled []Profile) ([]byte, *HeldFile, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return nil, nil, shapeErr
	}
	if opts.MaxBytes > DefaultMaxBytes {
		return nil, nil, newError(ErrInvalidName, "max_bytes must be between 0 and 9007199254740991")
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return nil, nil, admErr
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return nil, nil, hopErr
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return nil, nil, capErr
	}
	data, f, id, fstype, err := r.sys.openRead(profile, name, components, maxHops, opts.MaxBytes)
	if err != nil {
		return nil, nil, err
	}
	return data, &HeldFile{
		file:       f,
		identity:   id,
		kind:       KindRegularFile,
		fstype:     fstype,
		generation: issueGeneration(),
	}, nil
}

// readBounded reads at most maxBytes plus one overflow byte from f and
// refuses a file longer than maxBytes with bound_exceeded. The limit saturates
// at math.MaxInt64 so a huge max_bytes never wraps to a negative limit.
func readBounded(f io.Reader, maxBytes uint64) ([]byte, *Error) {
	limit := int64(math.MaxInt64)
	if maxBytes < math.MaxInt64 {
		limit = int64(maxBytes) + 1
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, newError(ErrIo, "failed reading regular file")
	}
	if uint64(len(data)) > maxBytes {
		return nil, newError(ErrBoundExceeded, "regular file length exceeds max_bytes")
	}
	return data, nil
}

// CreateExclusive resolves the parent of name under profile and creates a new regular file exclusively.
func (r *Root) CreateExclusive(profile Profile, name string) (*HeldFile, *Error) {
	return r.CreateExclusiveWith(profile, name, CreateOptions{MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// CreateExclusiveWith resolves the parent of name with explicit CreateOptions and creates a new regular file exclusively.
// A profile outside SupportedProfiles fails with ErrUnsupportedCapability before any mutation.
func (r *Root) CreateExclusiveWith(profile Profile, name string, opts CreateOptions) (*HeldFile, *Error) {
	return r.createExclusiveWith(profile, name, opts, supportedProfiles)
}

func (r *Root) createExclusiveWith(profile Profile, name string, opts CreateOptions, enabled []Profile) (*HeldFile, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return nil, shapeErr
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return nil, admErr
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return nil, hopErr
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return nil, capErr
	}
	f, id, fstype, err := r.sys.createExclusive(profile, name, components, maxHops)
	if err != nil {
		return nil, err
	}
	return &HeldFile{
		file:       f,
		identity:   id,
		kind:       KindRegularFile,
		fstype:     fstype,
		generation: issueGeneration(),
	}, nil
}

// ReadDir resolves name under profile and lists immediate directory entries up to maxEntries.
func (r *Root) ReadDir(profile Profile, name string, maxEntries int) ([]DirEntry, *Error) {
	return r.ReadDirWith(profile, name, ReadDirOptions{MaxEntries: maxEntries, MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// ReadDirWith resolves name under profile with explicit ReadDirOptions.
// A profile outside SupportedProfiles fails with ErrUnsupportedCapability.
// ReadDirListing also returns the directory identity.
func (r *Root) ReadDirWith(profile Profile, name string, opts ReadDirOptions) ([]DirEntry, *Error) {
	l, err := r.readDirWith(profile, name, opts, supportedProfiles)
	return l.Entries, err
}

// ReadDirListing is ReadDirWith returning the whole listing: with
// opts.Metadata or opts.ExpectedDirectoryIdentity it carries the identity of
// the directory handle held during enumeration.
//
// A directory whose identity cannot be obtained (identity refused on its
// filesystem type, or on the type of any entry when Metadata is set) is
// refused with ErrUnsupportedCapability before enumeration, never reported as
// a mismatch. The engine on systems other than Linux, macOS and Windows
// refuses both options with ErrUnsupportedCapability.
func (r *Root) ReadDirListing(profile Profile, name string, opts ReadDirOptions) (DirListing, *Error) {
	return r.readDirWith(profile, name, opts, supportedProfiles)
}

func (r *Root) readDirWith(profile Profile, name string, opts ReadDirOptions, enabled []Profile) (DirListing, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return DirListing{}, shapeErr
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return DirListing{}, admErr
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return DirListing{}, hopErr
	}
	if opts.MaxEntries < 0 || opts.MaxEntries > MaxReadDirEntries {
		return DirListing{}, newError(ErrInvalidName, fmt.Sprintf("max_entries must be between 0 and %d", MaxReadDirEntries))
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return DirListing{}, capErr
	}
	req := readDirRequest{maxEntries: opts.MaxEntries, metadata: opts.Metadata, expected: opts.ExpectedDirectoryIdentity}
	entries, dirID, err := r.sys.readDir(profile, components, maxHops, req)
	if err != nil {
		return DirListing{}, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return DirListing{Entries: entries, DirectoryIdentity: dirID}, nil
}

// checkIdentityMatch is the expected-identity check on an opened directory
// handle (F2, F7): a mismatch is policy_denied / identity_mismatch.
func checkIdentityMatch(expected *ObjectId, got ObjectId) *Error {
	if expected != nil && *expected != got {
		return newPolicyError(ReasonIdentityMismatch, "opened directory identity did not match the expected identity")
	}
	return nil
}

// OpenRegular resolves name under profile and opens a regular file without
// reading any of it. See OpenRegularWith.
func (r *Root) OpenRegular(profile Profile, name string) (*HeldFile, Stat, *Error) {
	return r.OpenRegularWith(profile, name, OpenRegularOptions{MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// OpenRegularWith resolves name under profile and opens a regular file exactly
// as OpenReadWith does (no-follow, non-blocking, close-on-exec, a regular-file
// check on the opened handle, then blocking mode restored), but reads no byte
// and takes no byte bound: the caller owns the bound on later reads (see
// HeldFile.BoundedReader).
//
// It returns the held handle, the handle's metadata (kind, identity, byte
// length and mtime, read from the opened handle), and records the open-time
// parent identity (HeldFile.ParentIdentity). It is refused with
// ErrUnsupportedCapability where object identity is refused on the leaf's or
// the parent's filesystem type, and on systems other than Linux, macOS and
// Windows.
func (r *Root) OpenRegularWith(profile Profile, name string, opts OpenRegularOptions) (*HeldFile, Stat, *Error) {
	return r.openRegularWith(profile, name, opts, supportedProfiles)
}

func (r *Root) openRegularWith(profile Profile, name string, opts OpenRegularOptions, enabled []Profile) (*HeldFile, Stat, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return nil, Stat{}, shapeErr
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return nil, Stat{}, admErr
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return nil, Stat{}, hopErr
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return nil, Stat{}, capErr
	}
	f, info, parentID, fstype, err := r.sys.openRegular(profile, name, components, maxHops)
	if err != nil {
		return nil, Stat{}, err
	}
	pid := parentID
	held := &HeldFile{
		file:       f,
		identity:   info.id,
		kind:       KindRegularFile,
		fstype:     fstype,
		generation: issueGeneration(),
		parentID:   &pid,
	}
	st := Stat{
		Kind:       KindRegularFile,
		Identity:   info.id,
		ByteLength: info.size,
		Mtime:      info.mtime,
	}
	return held, st, nil
}

// Lookup observes name under profile without following its final component.
// See LookupWith.
func (r *Root) Lookup(profile Profile, name string) (LookupResult, *Error) {
	return r.LookupWith(profile, name, LookupOptions{MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// LookupWith resolves the parent of name under profile from the held root,
// as ReadDir resolves a directory, then observes the final component relative
// to that held parent handle without following it (fstatat with
// AT_SYMLINK_NOFOLLOW; on Windows an attribute-only FILE_OPEN_REPARSE_POINT
// open, queried and closed). Nothing is opened by a host path.
//
// A final "." or ".." is ErrInvalidName under both profiles; inspect the root
// with Root.Stat. Under no-links/v0 a final symbolic link is refused
// (ReasonLinkRefused; ReasonReparseRefused for any Windows reparse point);
// under containment/v0 it is reported as KindSymlink (or KindReparsePoint)
// with its own identity, consuming no hop. A FIFO, socket or device is
// reported as KindOther and never opened for data. It is refused with
// ErrUnsupportedCapability where object identity is refused on the parent's
// or the entry's filesystem type, and on systems other than Linux, macOS and
// Windows.
//
// Lookup detects a change between two observations (stable_tree); it does
// not resist a rename racing the lookup itself.
func (r *Root) LookupWith(profile Profile, name string, opts LookupOptions) (LookupResult, *Error) {
	return r.lookupWith(profile, name, opts, supportedProfiles)
}

func (r *Root) lookupWith(profile Profile, name string, opts LookupOptions, enabled []Profile) (LookupResult, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return LookupResult{}, shapeErr
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return LookupResult{}, admErr
	}
	if last := components[len(components)-1]; last == "." || last == ".." {
		return LookupResult{}, newError(ErrInvalidName, "lookup refuses a final dot or dot-dot component")
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return LookupResult{}, hopErr
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return LookupResult{}, capErr
	}
	return r.sys.lookup(profile, components, maxHops)
}

// Walk resolves the start directory name under profile, then walks below it
// without following any link, bounded by maxEntries and maxDepth.
//
// It refuses the whole walk, with no partial entries, on the first failure: a
// start name that does not resolve to a directory, more than maxEntries
// entries (ErrBoundExceeded), a directory that must be descended but has an
// inadmissible name (ErrInvalidName) or is no longer a directory when opened,
// a traversed filesystem type that refuses resolution or walking, or an I/O
// failure. See Error.ObservedPath.
func (r *Root) Walk(profile Profile, name string, maxEntries, maxDepth int) (Walk, *Error) {
	return r.WalkWith(profile, name, WalkOptions{MaxEntries: maxEntries, MaxDepth: maxDepth, MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// WalkWith walks with explicit WalkOptions. See Walk.
func (r *Root) WalkWith(profile Profile, name string, opts WalkOptions) (Walk, *Error) {
	return r.walkWith(profile, name, opts, supportedProfiles)
}

func (r *Root) walkWith(profile Profile, name string, opts WalkOptions, enabled []Profile) (Walk, *Error) {
	if shapeErr := checkProfileID(profile); shapeErr != nil {
		return Walk{}, shapeErr
	}
	components, admErr := AdmittedComponents(name, profile, false)
	if admErr != nil {
		return Walk{}, admErr
	}
	maxHops, hopErr := normalizeHops(opts.MaxSymlinkHops)
	if hopErr != nil {
		return Walk{}, hopErr
	}
	if opts.MaxEntries < 0 || opts.MaxEntries > MaxWalkEntries {
		return Walk{}, newError(ErrInvalidName, "max_entries must be between 0 and 131072")
	}
	if opts.MaxDepth < 1 || opts.MaxDepth > MaxWalkDepth {
		return Walk{}, newError(ErrInvalidName, "max_depth must be between 1 and 256")
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return Walk{}, capErr
	}
	w, err := r.sys.walk(profile, components, maxHops, opts.MaxEntries, opts.MaxDepth)
	if err != nil {
		return Walk{}, err
	}
	sort.Slice(w.Entries, func(i, j int) bool { return pathLess(w.Entries[i].ObservedPath, w.Entries[j].ObservedPath) })
	return w, nil
}

// readDirMetadataHook, when set by a test, runs before each entry of a
// metadata read_dir is observed. Nil outside tests.
var readDirMetadataHook func(name string)

// walkDescentHook, when set by a test, runs before every walk descent open
// with the name about to be opened, so the entry can be replaced between its
// observation and its descent. Nil outside tests.
var walkDescentHook func(name string)

// pathLess orders observed paths component by component, a prefix first.
func pathLess(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// walkDescentFor is how Walk treats an entry of kind observed at depth.
func walkDescentFor(kind FileKind, depth, maxDepth int) WalkDescent {
	switch {
	case kind != KindDirectory:
		return DescentNotApplicable
	case depth < maxDepth:
		return DescentDescended
	default:
		return DescentNotDescendedDepthLimit
	}
}

// descendable refuses a directory that must be descended but has a name that
// is not an admissible single component: it is never resolved through another
// spelling.
func descendable(name string, path []string) *Error {
	if parts, err := AdmittedComponents(name, ProfileNoLinks, false); err != nil || len(parts) != 1 {
		return newError(ErrInvalidName, "a directory that must be descended has an inadmissible name").withObservedPath(path)
	}
	return nil
}

// childPath is parent with name appended, in a new slice.
func childPath(parent []string, name string) []string {
	out := make([]string, 0, len(parent)+1)
	return append(append(out, parent...), name)
}
