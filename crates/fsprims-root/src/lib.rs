// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed local filesystem operations relative to a held root.
//!
//! A held root is an open directory handle. Every operation resolves its
//! relative name component by component from that handle and enforces the
//! root's [`Profile`] on the directory objects actually visited, so there is
//! no window between checking a path and using it.
//!
//! v0 operations (planned): open a root, read a regular file with a size
//! bound, and create a file exclusively inside an admitted parent.
//!
//! The per-OS backends land after the traversal seed decision
//! (`docs/decisions/`). Until then this crate re-exports the shared
//! vocabulary from `fsprims-core` only.

pub use fsprims_core::{Capabilities, Error, ErrorKind, Profile, Result};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_the_core_vocabulary() {
        assert_eq!(Profile::NoLinks.id(), "no-links/v0");
        let err = Error::new(ErrorKind::UnsupportedCapability, "");
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
    }
}
