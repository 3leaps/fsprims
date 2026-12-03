// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root_test

import "github.com/3leaps/fsprims/root"

// independentIdentity reports ok=false on Windows: the standard library
// exposes no FILE_ID_128, so the grader relies on os.SameFile and file
// contents to identify the object reached.
func independentIdentity(string) (root.ObjectId, bool, error) {
	return root.ObjectId{}, false, nil
}
