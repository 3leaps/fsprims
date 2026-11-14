// SPDX-License-Identifier: MIT OR Apache-2.0

// Package fsprims provides typed local filesystem operations relative to a
// held root, with explicit link and containment policy enforced at the
// operation rather than by checking a path string and reopening it.
//
// The Go tree is a pure-Go twin (CGO_ENABLED=0; standard library only) of the
// Rust fsprims-core and fsprims-root crates, passing the same
// filesystem-access/v0 conformance vectors under containment/v0 and no-links/v0.
// See package github.com/3leaps/fsprims/root for the held-root API.
package fsprims
