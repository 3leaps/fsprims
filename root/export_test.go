// SPDX-License-Identifier: MIT OR Apache-2.0

package root

// Test-only access to the path operations with an explicit enabled-profile
// set. The exported methods enforce SupportedProfiles; these call the same
// implementations, so no-links/v0 can be graded before it is claimed.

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

// ErrorFilesystem is the filesystem type named by a filesystem-type refusal.
func ErrorFilesystem(e *Error) string { return e.filesystem }
