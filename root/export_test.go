// SPDX-License-Identifier: MIT OR Apache-2.0

package root

// Test-only access to the retained no-links/v0 walker. The exported methods
// enforce SupportedProfiles; these call the same implementations with an
// explicit enabled-profile set.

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
