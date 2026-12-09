// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared vocabulary and lexical name admission for fsprims.
//!
//! fsprims performs typed local filesystem operations relative to a held
//! root. Link and containment policy is enforced at the operation itself, on
//! the directory objects actually visited, rather than by checking a path
//! string and reopening it.
//!
//! This crate defines what every backend and binding agrees on under the
//! `filesystem-access/v0` contract:
//!
//! - [`Profile`], [`AdversaryLevel`], and [`RequestCapabilities`];
//! - [`Operation`]: the six `v0` operation identifiers;
//! - [`ErrorKind`], [`PolicyReason`], and [`Error`]: the closed error vocabulary;
//! - [`admitted_components`] and [`validate_observed_entry_name`]: F1/F3 lexical admission;
//! - [`FileKind`], [`DirEntry`], [`WalkEntry`], [`WalkDescent`], [`ObjectId`], and [`Stat`]:
//!   observed entries, held-handle metadata and identity;
//! - [`Capabilities`], [`CapabilityCell`], [`BackendId`], [`EnforcementMode`], and [`ObservationPoint`].
//!
//! It contains no filesystem code and no `unsafe`.

#![forbid(unsafe_code)]

pub mod caps;
pub mod error;
pub mod name;
pub mod op;
pub mod profile;
pub mod stat;

pub use caps::{BackendId, Capabilities, CapabilityCell, EnforcementMode, ObservationPoint};
pub use error::{Error, ErrorKind, PolicyReason, Result};
pub use name::{
    admitted_components, is_rooted_spelling, is_windows_reserved_device,
    validate_observed_entry_name, DEFAULT_MAX_SYMLINK_HOPS, MAX_NAME_BYTES, MAX_READ_BYTES,
    MAX_READ_DIR_ENTRIES, MAX_SYMLINK_HOPS, MAX_WALK_DEPTH, MAX_WALK_ENTRIES,
};
pub use op::Operation;
pub use profile::{AdversaryLevel, Profile, RequestCapabilities};
pub use stat::{DirEntry, FileKind, ObjectId, Stat, WalkDescent, WalkEntry};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_ids_are_stable() {
        assert_eq!(Profile::Containment.id(), "containment/v0");
        assert_eq!(Profile::NoLinks.id(), "no-links/v0");
        assert_eq!(Profile::Containment.to_string(), "containment/v0");
    }

    #[test]
    fn profile_ids_round_trip_exactly() {
        for p in Profile::ALL {
            assert_eq!(Profile::from_id(p.id()), Some(*p));
        }
        assert_eq!(Profile::from_id("containment"), None);
        assert_eq!(Profile::from_id("Containment/v0"), None);
        assert_eq!(Profile::from_id("no-links/v1"), None);
    }

    #[test]
    fn operation_ids_round_trip_exactly() {
        for op in Operation::ALL {
            assert_eq!(Operation::from_id(op.id()), Some(*op));
        }
        assert_eq!(Operation::from_id("unknown"), None);
    }

    #[test]
    fn error_categories_and_policy_reasons_round_trip() {
        let categories = [
            ErrorKind::InvalidName,
            ErrorKind::PolicyDenied,
            ErrorKind::UnsupportedCapability,
            ErrorKind::NotFound,
            ErrorKind::AlreadyExists,
            ErrorKind::WrongType,
            ErrorKind::BoundExceeded,
            ErrorKind::Io,
            ErrorKind::UnknownMutationOutcome,
        ];
        for c in categories {
            assert_eq!(ErrorKind::from_category_id(c.category_id()), Some(c));
        }
        let reasons = [
            PolicyReason::Escape,
            PolicyReason::LinkRefused,
            PolicyReason::ReparseRefused,
            PolicyReason::SpecialFile,
            PolicyReason::CrossDevice,
            PolicyReason::HopLimit,
        ];
        for r in reasons {
            assert_eq!(PolicyReason::from_reason_id(r.reason_id()), Some(r));
        }
    }

    #[test]
    fn display_never_carries_a_path() {
        let err = Error::policy_denied(PolicyReason::Escape, "link target leaves the root");
        let shown = err.to_string();
        assert_eq!(
            shown,
            "denied by policy (escape): link target leaves the root"
        );
        assert!(!shown.contains('/'));
        assert!(!shown.contains('\\'));
        assert_eq!(Error::new(ErrorKind::NotFound, "").to_string(), "not found");
    }

    #[test]
    fn capabilities_report_supported_profiles() {
        let caps = Capabilities {
            profiles: vec![Profile::Containment],
            ..Capabilities::default()
        };
        assert!(caps.supports(Profile::Containment));
        assert!(!caps.supports(Profile::NoLinks));
        assert!(!Capabilities::default().supports(Profile::Containment));
    }

    #[test]
    fn lexical_admission_enforces_f1_and_f3() {
        assert_eq!(
            admitted_components("a/b/../c/./file.txt", Profile::Containment, false).unwrap(),
            vec!["a", "b", "..", "c", ".", "file.txt"]
        );
        assert_eq!(
            admitted_components("a/../file", Profile::NoLinks, false)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidName
        );
        assert_eq!(
            admitted_components("a/./file", Profile::NoLinks, false)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidName
        );
        for bad in [
            "",
            "/outside/file",
            "\\outside",
            "C:file",
            "C:\\file",
            "//server/share",
            "a//b",
            "a/",
            "a\\b",
            "a\0b",
            "a:stream",
            "a.",
            "a ",
            "CON",
            "con.txt",
            "NUL.txt",
            "aux .log",
            "COM1",
            "lpt9.dat",
            "COM\u{00b9}.txt",
            "LPT\u{00b2}",
            "COM\u{00b3}.log",
        ] {
            let err = admitted_components(bad, Profile::Containment, false).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidName, "bad input: {bad:?}");
        }

        // Rooted link targets must yield policy_denied(escape) rather than invalid_name.
        for rooted_target in ["/outside", "\\outside", "C:outside", "C:\\outside"] {
            let err = admitted_components(rooted_target, Profile::Containment, true).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PolicyDenied);
            assert_eq!(err.reason(), Some(PolicyReason::Escape));
        }
    }
}
