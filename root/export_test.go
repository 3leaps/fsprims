// SPDX-License-Identifier: MIT OR Apache-2.0

package root

// Test-only access to the path operations with an explicit enabled-profile
// set. The exported methods enforce SupportedProfiles; these call the same
// implementations, so capability selection can be exercised for a contract
// profile outside the enabled set.

// AllContractProfiles is every profile filesystem-access/v0 defines.
var AllContractProfiles = []Profile{ProfileContainment, ProfileNoLinks}

func OpenReadWithEnabled(r *Root, profile Profile, name string, opts ReadOptions, enabled []Profile) ([]byte, *HeldFile, *Error) {
	return r.openReadWith(profile, name, opts, enabled)
}

func CreateExclusiveWithEnabled(r *Root, profile Profile, name string, opts CreateOptions, enabled []Profile) (*HeldFile, *Error) {
	return r.createExclusiveWith(profile, name, opts, enabled)
}

func ReadDirWithEnabled(r *Root, profile Profile, name string, opts ReadDirOptions, enabled []Profile) (DirListing, *Error) {
	return r.readDirWith(profile, name, opts, enabled)
}

func OpenRegularWithEnabled(r *Root, profile Profile, name string, opts OpenRegularOptions, enabled []Profile) (*HeldFile, Stat, *Error) {
	return r.openRegularWith(profile, name, opts, enabled)
}

func LookupWithEnabled(r *Root, profile Profile, name string, opts LookupOptions, enabled []Profile) (LookupResult, *Error) {
	return r.lookupWith(profile, name, opts, enabled)
}

// MtimeFromWindowsTicks exposes the Windows timestamp conversion.
func MtimeFromWindowsTicks(ticks int64) Mtime { return mtimeFromWindowsTicks(ticks) }

func WalkWithEnabled(r *Root, profile Profile, name string, opts WalkOptions, enabled []Profile) (Walk, *Error) {
	return r.walkWith(profile, name, opts, enabled)
}

// ArmWalkDescentHook runs hook before every walk descent open with the name
// about to be opened, and returns the function that disarms it.
func ArmWalkDescentHook(hook func(name string)) (disarm func()) {
	walkDescentHook = hook
	return func() { walkDescentHook = nil }
}

// ArmReadDirMetadataHook runs hook before each metadata read_dir entry is
// observed, with the entry's name, and returns the function that disarms it.
func ArmReadDirMetadataHook(hook func(name string)) (disarm func()) {
	readDirMetadataHook = hook
	return func() { readDirMetadataHook = nil }
}

// SetParentIdentity replaces the open-time parent identity a HeldFile from
// OpenRegular reports, so a negative control can return a wrong one.
func SetParentIdentity(h *HeldFile, id ObjectId) {
	h.parentID = &id
}
