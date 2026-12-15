// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package root

// ArmPostCreateFault arms a one-shot fault for the next create_exclusive: the
// create succeeds, then the post-create identity read fails. ok is true where
// the engine has the seam.
func ArmPostCreateFault() (disarm func(), ok bool) {
	armed := true
	postCreateIdentityHook = func() *Error {
		if !armed {
			return nil
		}
		armed = false
		return newError(ErrIo, "injected post-create fault")
	}
	return func() { postCreateIdentityHook = nil }, true
}
