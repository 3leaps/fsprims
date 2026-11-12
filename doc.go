// SPDX-License-Identifier: MIT OR Apache-2.0

// Package fsprims will provide typed local filesystem operations relative to a
// held root, with explicit link and containment policy enforced at the
// operation rather than by checking a path string and reopening it.
//
// The Go tree is planned and not yet implemented. While the repository is
// bootstrapping, the Rust tree is the operating implementation and the only
// one graded against conformance/. The Go tree will be a pure-Go twin
// (CGO_ENABLED=0; standard library and golang.org/x/sys only) that passes the
// same conformance vectors before the profile is locked.
package fsprims
