// SPDX-License-Identifier: MIT OR Apache-2.0

// Package root implements the held-root handle of the pure-Go tree:
// opening a root, bounded regular-file reads, held regular-file handles
// (OpenRegular), single-name lookups (Lookup), exclusive creates, directory
// listings with optional per-entry metadata, bounded no-follow recursive
// walks, handle-based stat with modification time, and physical
// object-identity comparisons, under both filesystem-access/v0
// profiles, containment/v0 and no-links/v0 (see SupportedProfiles).
//
// On Linux and macOS every name is resolved from the held root descriptor
// with openat, one component at a time: directories are opened
// directory-only and no-follow relative to their held parent, and a leaf is
// opened no-follow and non-blocking and inspected with fstat before it is
// read. The filesystem type of every directory resolved through, and of the
// object acted on, is read from its open handle; an operation the type does
// not allow is refused with ErrUnsupportedCapability before it acts.
//
// A walk resolves its start directory like any other directory name and
// reports the stored spelling of every directory resolved through. Below the
// start it opens each directory directory-only and no-follow relative to its
// held parent, at most max_depth levels deep and for at most max_entries
// entries; links, reparse points and special files are reported and never
// descended. A refusal, a bound or a fault fails the whole walk: no partial
// result is returned.
//
// On Windows every name is resolved with NtCreateFile relative to the held
// parent handle and FILE_OPEN_REPARSE_POINT, so a reparse point is opened as
// itself and classified from that handle before it is used. The filesystem
// type of the root volume governs every operation; a held file's type is read
// from its own handle when it is inspected.
package root
