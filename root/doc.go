// SPDX-License-Identifier: MIT OR Apache-2.0

// Package root implements the held-root handle of the pure-Go tree:
// opening a root, bounded regular-file reads, exclusive creates, directory
// listings, handle-based stat, and physical object-identity comparisons under
// the containment/v0 profile. filesystem-access/v0 also defines no-links/v0;
// this release refuses it with unsupported_capability (see SupportedProfiles).
package root
