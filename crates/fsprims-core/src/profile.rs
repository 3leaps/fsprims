// SPDX-License-Identifier: MIT OR Apache-2.0

//! Policy profiles and request capability flags for `filesystem-access/v0`.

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
    /// `no-links/v0`: no symbolic link or Windows reparse point is followed on
    /// any traversed component, including the last. Defined by the contract;
    /// `fsprims-root` 0.1 refuses it with `unsupported_capability`.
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

/// Adversary qualification level from `filesystem-access/v0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum AdversaryLevel {
    /// Directory ancestry, links and mount topology do not change during the
    /// qualified resolution and operation interval.
    #[default]
    StableTree,
    /// Requires a qualified atomic kernel-enforced operation.
    ConcurrentRenameResistant,
}

impl AdversaryLevel {
    /// Stable wire identifier (`"stable_tree"` or `"concurrent_rename_resistant"`).
    pub const fn id(self) -> &'static str {
        match self {
            AdversaryLevel::StableTree => "stable_tree",
            AdversaryLevel::ConcurrentRenameResistant => "concurrent_rename_resistant",
        }
    }

    /// Parse a wire identifier.
    pub fn from_id(id: &str) -> Option<AdversaryLevel> {
        match id {
            "stable_tree" => Some(AdversaryLevel::StableTree),
            "concurrent_rename_resistant" => Some(AdversaryLevel::ConcurrentRenameResistant),
            _ => None,
        }
    }
}

impl fmt::Display for AdversaryLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// Optional capabilities requested for a root or operation (`common.schema.json#/$defs/capabilities`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RequestCapabilities {
    /// When `true`, refuse crossing a mount boundary (including same-device bind mounts).
    pub no_xdev: bool,
    /// Required adversary level (defaults to [`AdversaryLevel::StableTree`]).
    pub adversary: AdversaryLevel,
}
