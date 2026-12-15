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

func ReadDirWithEnabled(r *Root, profile Profile, name string, opts ReadDirOptions, enabled []Profile) ([]DirEntry, *Error) {
	return r.readDirWith(profile, name, opts, enabled)
}

func WalkWithEnabled(r *Root, profile Profile, name string, opts WalkOptions, enabled []Profile) (Walk, *Error) {
	return r.walkWith(profile, name, opts, enabled)
}

// ArmWalkDescentHook runs hook before every walk descent open with the name
// about to be opened, and returns the function that disarms it.
func ArmWalkDescentHook(hook func(name string)) (disarm func()) {
	walkDescentHook = hook
	return func() { walkDescentHook = nil }
}
