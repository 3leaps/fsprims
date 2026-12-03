// SPDX-License-Identifier: MIT OR Apache-2.0

// Package root provides typed local filesystem operations relative to a held
// root under the filesystem-access/v0 contract. This release enforces the
// containment/v0 profile only; see SupportedProfiles.
package root

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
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
	// ProfileNoLinks refuses symbolic links and reparse points on every component.
	// The contract defines it; this release does not enforce it, and a request
	// under it fails with ErrUnsupportedCapability.
	ProfileNoLinks Profile = "no-links/v0"
)

// supportedProfiles lists the profiles this release enforces.
var supportedProfiles = []Profile{ProfileContainment}

// SupportedProfiles returns the profiles this release enforces, as a new slice.
//
// filesystem-access/v0 defines both ProfileContainment and ProfileNoLinks. This
// release enforces containment/v0 only: OpenRead, CreateExclusive and ReadDir
// (and their With variants) requested under any other profile, including
// no-links/v0 and any unrecognized profile string, fail with
// ErrUnsupportedCapability after name validation and before any resolution or
// mutation.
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
	OpCreateExclusive Operation = "create_exclusive"
	OpReadDir         Operation = "read_dir"
	OpStat            Operation = "stat"
	OpSameObject      Operation = "same_object"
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
)

// Error is a path-free fsprims error value.
type Error struct {
	Kind   ErrorKind
	Reason PolicyReason
	Detail string
}

func (e *Error) Error() string {
	if e.Reason != "" {
		if e.Detail != "" {
			return fmt.Sprintf("%s (%s): %s", e.Kind, e.Reason, e.Detail)
		}
		return fmt.Sprintf("%s (%s)", e.Kind, e.Reason)
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Kind, e.Detail)
	}
	return string(e.Kind)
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
type DirEntry struct {
	Name string   `json:"name"`
	Kind FileKind `json:"kind"`
}

// ObjectId is the raw platform object identity under F6.
type ObjectId struct {
	Kind         string `json:"kind"`
	Device       string `json:"device,omitempty"`
	Inode        string `json:"inode,omitempty"`
	VolumeSerial string `json:"volume_serial,omitempty"`
	FileID128    string `json:"file_id_128,omitempty"`
}

// Stat holds inspected metadata and identity for a held handle.
type Stat struct {
	Kind       FileKind
	Identity   ObjectId
	ByteLength uint64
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
}

const (
	MaxNameBytes          = 4096
	DefaultMaxBytes       = 9007199254740991
	DefaultMaxSymlinkHops = 40
	MaxSymlinkHops        = 40
	MaxReadDirEntries     = 65536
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
	generation uint64
}

func (h *HeldFile) File() *os.File { return h.file }

// Identity is the object identity captured when the handle was acquired.
func (h *HeldFile) Identity() ObjectId         { return h.identity }
func (h *HeldFile) LifetimeGeneration() uint64 { return h.generation }
func (h *HeldFile) Close() error               { return h.file.Close() }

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
	fi, err := h.file.Stat()
	if err != nil {
		return Stat{}, newError(ErrIo, "fstat on held handle failed")
	}
	id, idErr := objectIDFromFile(h.file, fi)
	if idErr != nil {
		return Stat{}, idErr
	}
	var size uint64
	if fi.Size() > 0 {
		size = uint64(fi.Size())
	}
	return Stat{
		Kind:       h.kind,
		Identity:   id,
		ByteLength: size,
	}, nil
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
	osRoot     *os.Root
	identity   ObjectId
	generation uint64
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

// OpenRoot acquires a held root directory handle under F2.
func OpenRoot(path string) (*Root, *Error) {
	return OpenRootWith(path, RootOptions{})
}

// OpenRootWith acquires a held root directory handle with explicit options under F2.
func OpenRootWith(path string, opts RootOptions) (*Root, *Error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, newError(ErrInvalidName, "root path must not be empty or contain NUL")
	}
	path, perr := sanitizeRootPath(path)
	if perr != nil {
		return nil, perr
	}
	if opts.Capabilities.NoXdev || opts.Capabilities.Adversary == AdversaryConcurrentRenameResistant {
		return nil, newError(ErrUnsupportedCapability, "requested capability is unsupported for open_root")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, newError(ErrNotFound, "root directory not found")
		}
		return nil, newError(ErrIo, "lstat on root path failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, newPolicyError(ReasonLinkRefused, "root leaf is a symbolic link")
	}
	if isSpecialMode(fi.Mode()) {
		return nil, newPolicyError(ReasonSpecialFile, "root leaf is a special file")
	}
	if !fi.IsDir() {
		return nil, newError(ErrWrongType, "root leaf is not a directory")
	}

	r, err := os.OpenRoot(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, newError(ErrNotFound, "root directory not found")
		}
		return nil, newError(ErrIo, "failed to open root directory")
	}
	openedFi, err := r.Stat(".")
	if err != nil {
		_ = r.Close()
		return nil, newError(ErrIo, "failed to stat opened root handle")
	}
	if !os.SameFile(fi, openedFi) {
		_ = r.Close()
		return nil, newError(ErrIo, "root directory changed during open")
	}
	id, idErr := objectIDFromRoot(r, openedFi)
	if idErr != nil {
		_ = r.Close()
		return nil, idErr
	}
	if opts.ExpectedIdentity != nil && *opts.ExpectedIdentity != id {
		_ = r.Close()
		return nil, newError(ErrIo, "opened root identity did not match expected_identity")
	}
	return &Root{
		osRoot:     r,
		identity:   id,
		generation: issueGeneration(),
	}, nil
}

func (r *Root) Identity() ObjectId         { return r.identity }
func (r *Root) LifetimeGeneration() uint64 { return r.generation }
func (r *Root) Close() error               { return r.osRoot.Close() }

// Stat inspects the held root directory handle.
func (r *Root) Stat() (Stat, *Error) {
	return r.StatWith(r.generation, RequestCapabilities{})
}

// StatWith inspects the held root directory handle after verifying generation and capabilities (F6/F7).
func (r *Root) StatWith(generation uint64, caps RequestCapabilities) (Stat, *Error) {
	if generation != r.generation {
		return Stat{}, newError(ErrIo, "stale or mismatched handle lifetime_generation")
	}
	if caps.NoXdev || caps.Adversary == AdversaryConcurrentRenameResistant {
		return Stat{}, newError(ErrUnsupportedCapability, "requested capability is unsupported for stat")
	}
	fi, err := r.osRoot.Stat(".")
	if err != nil {
		return Stat{}, newError(ErrIo, "fstat on held root handle failed")
	}
	id, idErr := objectIDFromRoot(r.osRoot, fi)
	if idErr != nil {
		return Stat{}, idErr
	}
	return Stat{
		Kind:     KindDirectory,
		Identity: id,
	}, nil
}

type dirFrame struct {
	handle *os.Root
	id     ObjectId
	owned  bool
}

func closeStack(stack []dirFrame) {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].owned {
			_ = stack[i].handle.Close()
		}
	}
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
	childID, idErr := objectIDFromRoot(child, childFi)
	if idErr != nil {
		_ = child.Close()
		return idErr
	}
	*stack = append(*stack, dirFrame{handle: child, id: childID, owned: true})
	return nil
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

	stack := []dirFrame{{handle: r.osRoot, id: r.identity, owned: false}}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeStack(stack) }()
	pending := append([]string(nil), components...)
	hops := 0

	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]

		if len(pending) > 0 || component == "." || component == ".." {
			if err := stepDirectory(&stack, &pending, component, profile, &hops, maxHops); err != nil {
				return nil, nil, err
			}
			if len(pending) == 0 {
				return nil, nil, newError(ErrWrongType, "resolved object is a directory, not a regular file")
			}
			continue
		}

		current := stack[len(stack)-1].handle
		fi, err := current.Lstat(component)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil, newError(ErrNotFound, "file not found")
			}
			return nil, nil, newError(ErrIo, "lstat on leaf failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if profile == ProfileNoLinks {
				return nil, nil, newPolicyError(ReasonLinkRefused, "symbolic link refused under no-links/v0")
			}
			if hops >= maxHops {
				return nil, nil, newPolicyError(ReasonHopLimit, "symlink hop limit exceeded")
			}
			hops++
			target, err := current.Readlink(component)
			if err != nil {
				return nil, nil, newError(ErrIo, "readlink failed")
			}
			targetParts, admErr := AdmittedComponents(normalizePlatformLinkTarget(target), profile, true)
			if admErr != nil {
				return nil, nil, admErr
			}
			pending = append(targetParts, pending...)
			continue
		}
		if isSpecialMode(fi.Mode()) {
			return nil, nil, newPolicyError(ReasonSpecialFile, "special file refused")
		}
		if fi.IsDir() {
			return nil, nil, newError(ErrWrongType, "expected regular file, found directory")
		}
		if !fi.Mode().IsRegular() {
			return nil, nil, newPolicyError(ReasonSpecialFile, "non-regular file refused")
		}

		f, err := current.OpenFile(component, os.O_RDONLY|platformNoFollowFlag, 0)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil, newError(ErrNotFound, "file not found")
			}
			return nil, nil, newError(ErrIo, "failed to open regular file")
		}
		openedFi, err := f.Stat()
		if err != nil || !os.SameFile(fi, openedFi) || !openedFi.Mode().IsRegular() {
			_ = f.Close()
			return nil, nil, newError(ErrIo, "leaf identity or type changed during open")
		}
		id, idErr := objectIDFromFile(f, openedFi)
		if idErr != nil {
			_ = f.Close()
			return nil, nil, idErr
		}
		// Read at most max_bytes plus one overflow byte. The limit saturates at
		// math.MaxInt64 so a huge max_bytes never wraps to a negative limit.
		limit := int64(math.MaxInt64)
		if opts.MaxBytes < math.MaxInt64 {
			limit = int64(opts.MaxBytes) + 1
		}
		data, err := io.ReadAll(io.LimitReader(f, limit))
		if err != nil {
			_ = f.Close()
			return nil, nil, newError(ErrIo, "failed reading regular file")
		}
		if uint64(len(data)) > opts.MaxBytes {
			_ = f.Close()
			return nil, nil, newError(ErrBoundExceeded, "regular file length exceeds max_bytes")
		}
		held := &HeldFile{
			file:       f,
			identity:   id,
			kind:       KindRegularFile,
			generation: issueGeneration(),
		}
		return data, held, nil
	}

	return nil, nil, newError(ErrWrongType, "resolved object is a directory, not a regular file")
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

	parentParts := components[:len(components)-1]
	leaf := components[len(components)-1]

	stack := []dirFrame{{handle: r.osRoot, id: r.identity, owned: false}}
	// The closure reads stack at return, so frames pushed during the walk are closed too.
	defer func() { closeStack(stack) }()
	pending := append([]string(nil), parentParts...)
	hops := 0

	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if err := stepDirectory(&stack, &pending, comp, profile, &hops, maxHops); err != nil {
			return nil, err
		}
	}

	if leaf == "." || leaf == ".." {
		return nil, newError(ErrAlreadyExists, "dot or dot-dot entry already exists")
	}

	parent := stack[len(stack)-1].handle
	if _, err := parent.Lstat(leaf); err == nil {
		return nil, newError(ErrAlreadyExists, "target entry already exists")
	}

	f, err := parent.OpenFile(leaf, os.O_WRONLY|os.O_CREATE|os.O_EXCL|platformNoFollowFlag, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, newError(ErrAlreadyExists, "target entry already exists")
		}
		return nil, newError(ErrIo, "failed to create file exclusively")
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, newError(ErrUnknownMutationOutcome, "file was created but post-create stat failed")
	}
	id, idErr := objectIDFromFile(f, fi)
	if idErr != nil {
		_ = f.Close()
		return nil, newError(ErrUnknownMutationOutcome, "file was created but post-create identity query failed")
	}
	return &HeldFile{
		file:       f,
		identity:   id,
		kind:       KindRegularFile,
		generation: issueGeneration(),
	}, nil
}

// ReadDir resolves name under profile and lists immediate directory entries up to maxEntries.
func (r *Root) ReadDir(profile Profile, name string, maxEntries int) ([]DirEntry, *Error) {
	return r.ReadDirWith(profile, name, ReadDirOptions{MaxEntries: maxEntries, MaxSymlinkHops: DefaultMaxSymlinkHops})
}

// ReadDirWith resolves name under profile with explicit ReadDirOptions.
// A profile outside SupportedProfiles fails with ErrUnsupportedCapability.
func (r *Root) ReadDirWith(profile Profile, name string, opts ReadDirOptions) ([]DirEntry, *Error) {
	return r.readDirWith(profile, name, opts, supportedProfiles)
}

func (r *Root) readDirWith(profile Profile, name string, opts ReadDirOptions, enabled []Profile) ([]DirEntry, *Error) {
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
	if opts.MaxEntries < 0 || opts.MaxEntries > MaxReadDirEntries {
		return nil, newError(ErrInvalidName, "max_entries must be between 0 and 65536")
	}
	if capErr := checkCaps(profile, enabled, opts.Capabilities); capErr != nil {
		return nil, capErr
	}

	stack := []dirFrame{{handle: r.osRoot, id: r.identity, owned: false}}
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

	// Read in bounded batches so a huge directory is never loaded whole before
	// the max_entries bound applies.
	const readDirBatch = 256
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
			if len(entries) > opts.MaxEntries {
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
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}
