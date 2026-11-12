// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared vocabulary for fsprims.
//!
//! fsprims performs typed local filesystem operations relative to a held
//! root. Link and containment policy is enforced at the operation itself, on
//! the directory objects actually visited, rather than by checking a path
//! string and reopening it.
//!
//! This crate defines what every backend and binding agrees on:
//!
//! - [`Profile`]: the policy a held root enforces, with a stable string ID;
//! - [`ErrorKind`] and [`Error`]: the outcome classes every operation reports;
//! - [`Capabilities`]: what a held root can enforce on this host.
//!
//! It contains no filesystem code and no `unsafe`.

#![forbid(unsafe_code)]

use std::fmt;

/// The link and containment policy a held root enforces.
///
/// Each profile has a stable, versioned string identifier ([`Profile::id`])
/// used in capability reports, conformance vectors and bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// `containment/v0`: symbolic links and `..` may be followed only while
    /// every visited directory object and every link target stays within the
    /// held root.
    Containment,
    /// `no-links/v0`: no symbolic link is followed on any traversed
    /// component, including the last.
    NoLinks,
}

impl Profile {
    /// Every profile defined in v0, in declaration order.
    pub const ALL: &'static [Profile] = &[Profile::Containment, Profile::NoLinks];

    /// The stable string identifier, e.g. `"containment/v0"`.
    pub const fn id(self) -> &'static str {
        match self {
            Profile::Containment => "containment/v0",
            Profile::NoLinks => "no-links/v0",
        }
    }

    /// Parse a stable string identifier. Matching is exact.
    pub fn from_id(id: &str) -> Option<Profile> {
        Profile::ALL.iter().copied().find(|p| p.id() == id)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// The class of an operation's failure.
///
/// Callers branch on the kind; the detail text is for humans only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A name or relative path was refused before any filesystem access
    /// (empty, absolute, NUL, or otherwise not a valid relative name).
    InvalidName,
    /// The profile refused the operation: a link or `..` would leave the held
    /// root, or a link was met under `no-links/v0`.
    PolicyDenied,
    /// The host cannot enforce the requested profile or operation.
    UnsupportedCapability,
    /// A component does not exist.
    NotFound,
    /// An exclusive create found an existing entry.
    AlreadyExists,
    /// Any other operating-system failure.
    Io,
    /// A mutation may or may not have taken effect (for example, the create
    /// succeeded but a later step failed in a way that cannot be undone).
    UnknownMutationOutcome,
}

impl ErrorKind {
    /// A short, stable description of the kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorKind::InvalidName => "invalid name",
            ErrorKind::PolicyDenied => "denied by policy",
            ErrorKind::UnsupportedCapability => "unsupported capability",
            ErrorKind::NotFound => "not found",
            ErrorKind::AlreadyExists => "already exists",
            ErrorKind::Io => "i/o error",
            ErrorKind::UnknownMutationOutcome => "unknown mutation outcome",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An fsprims error: a kind plus a static detail.
///
/// The detail is a fixed string chosen by the library. Neither it nor the
/// [`Display`](fmt::Display) output ever contains a host path or a
/// caller-supplied name, so errors are safe to log and to surface across a
/// trust boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: &'static str,
}

impl Error {
    /// Build an error from a kind and a static detail.
    pub const fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Error { kind, detail }
    }

    /// The error's kind.
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The static detail.
    pub const fn detail(&self) -> &'static str {
        self.detail
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.kind)
        } else {
            write!(f, "{}: {}", self.kind, self.detail)
        }
    }
}

impl std::error::Error for Error {}

/// A result whose error is an fsprims [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// What a held root can enforce on this host.
///
/// A stub in 0.0.x: the fields are fixed when the per-OS backends land.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Capabilities {
    /// Profiles this host can enforce at the operation.
    pub profiles: Vec<Profile>,
}

impl Capabilities {
    /// Whether `profile` can be enforced.
    pub fn supports(&self, profile: Profile) -> bool {
        self.profiles.contains(&profile)
    }
}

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
    fn display_never_carries_a_path() {
        let err = Error::new(ErrorKind::PolicyDenied, "link target leaves the root");
        let shown = err.to_string();
        assert_eq!(shown, "denied by policy: link target leaves the root");
        assert!(!shown.contains('/'));
        assert!(!shown.contains('\\'));
        assert_eq!(Error::new(ErrorKind::NotFound, "").to_string(), "not found");
    }

    #[test]
    fn capabilities_report_supported_profiles() {
        let caps = Capabilities {
            profiles: vec![Profile::Containment],
        };
        assert!(caps.supports(Profile::Containment));
        assert!(!caps.supports(Profile::NoLinks));
        assert!(!Capabilities::default().supports(Profile::Containment));
    }
}
