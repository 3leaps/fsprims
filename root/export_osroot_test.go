// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin && !windows

package root

// ArmPostCreateFault reports that this engine has no post-create fault seam.
func ArmPostCreateFault() (disarm func(), ok bool) { return func() {}, false }
