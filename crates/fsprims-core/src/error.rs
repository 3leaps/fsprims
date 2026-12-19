// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error categories and policy reasons defined by `filesystem-access/v0`.

use std::fmt;

/// The closed error category vocabulary (`common.schema.json#/$defs/error/properties/category`).
///
/// Callers branch on the kind; the detail text is for humans only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A name or relative path was refused before any filesystem access
    /// (`"invalid_name"`).
    InvalidName,
    /// The profile refused the operation (`"policy_denied"`). Always paired
    /// with a [`PolicyReason`].
    PolicyDenied,
    /// The host or backend cannot enforce the requested profile, operation or
    /// capability (`"unsupported_capability"`).
    UnsupportedCapability,
    /// A component does not exist (`"not_found"`).
    NotFound,
    /// An exclusive create found an existing entry (`"already_exists"`).
    AlreadyExists,
    /// The resolved object's type does not match the operation (`"wrong_type"`).
    WrongType,
    /// A byte or entry bound was exceeded (`"bound_exceeded"`).
    BoundExceeded,
    /// Any other operating-system or handle-lifetime failure (`"io_error"`).
    Io,
    /// A `create_exclusive` mutation may or may not have taken effect
    /// (`"unknown_mutation_outcome"`).
    UnknownMutationOutcome,
}

impl ErrorKind {
    /// The exact contract wire category identifier (`"invalid_name"`, `"policy_denied"`, ...).
    pub const fn category_id(self) -> &'static str {
        match self {
            ErrorKind::InvalidName => "invalid_name",
            ErrorKind::PolicyDenied => "policy_denied",
            ErrorKind::UnsupportedCapability => "unsupported_capability",
            ErrorKind::NotFound => "not_found",
            ErrorKind::AlreadyExists => "already_exists",
            ErrorKind::WrongType => "wrong_type",
            ErrorKind::BoundExceeded => "bound_exceeded",
            ErrorKind::Io => "io_error",
            ErrorKind::UnknownMutationOutcome => "unknown_mutation_outcome",
        }
    }

    /// Parse a contract wire category identifier.
    pub fn from_category_id(id: &str) -> Option<ErrorKind> {
        match id {
            "invalid_name" => Some(ErrorKind::InvalidName),
            "policy_denied" => Some(ErrorKind::PolicyDenied),
            "unsupported_capability" => Some(ErrorKind::UnsupportedCapability),
            "not_found" => Some(ErrorKind::NotFound),
            "already_exists" => Some(ErrorKind::AlreadyExists),
            "wrong_type" => Some(ErrorKind::WrongType),
            "bound_exceeded" => Some(ErrorKind::BoundExceeded),
            "io_error" => Some(ErrorKind::Io),
            "unknown_mutation_outcome" => Some(ErrorKind::UnknownMutationOutcome),
            _ => None,
        }
    }

    /// A short, stable human description of the kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorKind::InvalidName => "invalid name",
            ErrorKind::PolicyDenied => "denied by policy",
            ErrorKind::UnsupportedCapability => "unsupported capability",
            ErrorKind::NotFound => "not found",
            ErrorKind::AlreadyExists => "already exists",
            ErrorKind::WrongType => "wrong file type",
            ErrorKind::BoundExceeded => "bound exceeded",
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

/// The closed reason vocabulary when [`ErrorKind::PolicyDenied`] is reported
/// (`common.schema.json#/$defs/error/properties/reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PolicyReason {
    /// A link target or `..` step leaves the held root (`"escape"`).
    Escape,
    /// A symbolic link was refused under `no-links/v0` or at root acquisition (`"link_refused"`).
    LinkRefused,
    /// A Windows reparse point was refused (`"reparse_refused"`).
    ReparseRefused,
    /// A FIFO, socket or device special file was refused (`"special_file"`).
    SpecialFile,
    /// A mount boundary was crossed when `no_xdev` was requested (`"cross_device"`).
    CrossDevice,
    /// The symlink expansion hop budget was exhausted (`"hop_limit"`).
    HopLimit,
    /// A held directory handle's identity did not match the caller's expected
    /// identity (`"identity_mismatch"`): `open_root` with `expected_identity`,
    /// or `read_dir` with `expected_directory_identity`.
    IdentityMismatch,
}

impl PolicyReason {
    /// The exact contract wire reason identifier.
    pub const fn reason_id(self) -> &'static str {
        match self {
            PolicyReason::Escape => "escape",
            PolicyReason::LinkRefused => "link_refused",
            PolicyReason::ReparseRefused => "reparse_refused",
            PolicyReason::SpecialFile => "special_file",
            PolicyReason::CrossDevice => "cross_device",
            PolicyReason::HopLimit => "hop_limit",
            PolicyReason::IdentityMismatch => "identity_mismatch",
        }
    }

    /// Parse a contract wire reason identifier.
    pub fn from_reason_id(id: &str) -> Option<PolicyReason> {
        match id {
            "escape" => Some(PolicyReason::Escape),
            "link_refused" => Some(PolicyReason::LinkRefused),
            "reparse_refused" => Some(PolicyReason::ReparseRefused),
            "special_file" => Some(PolicyReason::SpecialFile),
            "cross_device" => Some(PolicyReason::CrossDevice),
            "hop_limit" => Some(PolicyReason::HopLimit),
            "identity_mismatch" => Some(PolicyReason::IdentityMismatch),
            _ => None,
        }
    }
}

impl fmt::Display for PolicyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason_id())
    }
}

/// An fsprims error: a kind, an optional policy reason, a static detail, and,
/// for a filesystem-type refusal, the detected filesystem type.
///
/// The detail is a fixed string chosen by the library. The filesystem type is
/// the name the library detected (or the raw value it read, or `unknown`),
/// limited to a short run of ASCII letters, digits, spaces and `._+-()`.
/// Neither it nor the [`Display`](fmt::Display) output ever contains a host
/// path or a caller-supplied name, so errors are safe to log and to surface
/// across a trust boundary.
///
/// A refused `walk` may also carry the observed in-root path of the entry or
/// directory where it failed ([`Error::observed_path`]). Those are names read
/// from the tree, so they are kept out of the `Display` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    reason: Option<PolicyReason>,
    detail: &'static str,
    filesystem: Option<Box<str>>,
    observed_path: Option<Box<[String]>>,
}

/// Longest filesystem type name an [`Error`] carries.
const MAX_FILESYSTEM_NAME: usize = 64;

impl Error {
    /// Build an error from a kind and a static detail.
    ///
    /// If `kind` is [`ErrorKind::PolicyDenied`], prefer [`Error::policy_denied`].
    pub const fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Error {
            kind,
            reason: None,
            detail,
            filesystem: None,
            observed_path: None,
        }
    }

    /// Build an [`ErrorKind::UnsupportedCapability`] refusal for a filesystem
    /// type that does not support the requested guarantee.
    ///
    /// Characters outside ASCII letters, digits, spaces and `._+-()` become
    /// `?`, and the name is cut to 64 characters.
    pub fn unsupported_filesystem(detail: &'static str, filesystem: &str) -> Self {
        let name: String = filesystem
            .chars()
            .take(MAX_FILESYSTEM_NAME)
            .map(|c| {
                if c.is_ascii_alphanumeric() || " ._+-()".contains(c) {
                    c
                } else {
                    '?'
                }
            })
            .collect();
        Error {
            kind: ErrorKind::UnsupportedCapability,
            reason: None,
            detail,
            filesystem: Some(name.into_boxed_str()),
            observed_path: None,
        }
    }

    /// Build a [`ErrorKind::PolicyDenied`] error with its mandatory [`PolicyReason`].
    pub const fn policy_denied(reason: PolicyReason, detail: &'static str) -> Self {
        Error {
            kind: ErrorKind::PolicyDenied,
            reason: Some(reason),
            detail,
            filesystem: None,
            observed_path: None,
        }
    }

    /// The error's kind.
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The policy denial reason, when `kind() == ErrorKind::PolicyDenied`.
    pub const fn reason(&self) -> Option<PolicyReason> {
        self.reason
    }

    /// The static detail.
    pub const fn detail(&self) -> &'static str {
        self.detail
    }

    /// The detected filesystem type, for a filesystem-type refusal.
    pub fn filesystem(&self) -> Option<&str> {
        self.filesystem.as_deref()
    }

    /// For a refused `walk`: the observed in-root path (root-relative
    /// components) of the first failing entry, or of the verified directory
    /// whose enumeration failed.
    ///
    /// Set only for `invalid_name`, `wrong_type`, `policy_denied`, `io_error`
    /// and `not_found`, and only when the failure has a verified,
    /// representable observation.
    pub fn observed_path(&self) -> Option<&[String]> {
        self.observed_path.as_deref()
    }

    /// Attach a walk's observed in-root path. Ignored for the categories that
    /// never carry one (`bound_exceeded`, `unsupported_capability`,
    /// `already_exists`, `unknown_mutation_outcome`).
    #[must_use]
    pub fn with_observed_path(mut self, path: Vec<String>) -> Self {
        if matches!(
            self.kind,
            ErrorKind::InvalidName
                | ErrorKind::WrongType
                | ErrorKind::PolicyDenied
                | ErrorKind::Io
                | ErrorKind::NotFound
        ) {
            self.observed_path = Some(path.into_boxed_slice());
        }
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.reason, self.detail.is_empty()) {
            (Some(r), true) => write!(f, "{} ({})", self.kind, r),
            (Some(r), false) => write!(f, "{} ({}): {}", self.kind, r, self.detail),
            (None, true) => write!(f, "{}", self.kind),
            (None, false) => write!(f, "{}: {}", self.kind, self.detail),
        }?;
        if let Some(fs) = &self.filesystem {
            write!(f, " (filesystem type {fs})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// A result whose error is an fsprims [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
