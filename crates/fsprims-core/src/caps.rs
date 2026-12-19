// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability reports and cell descriptors (`capability-report.schema.json`).

use crate::{AdversaryLevel, Operation, Profile};

/// Backend implementation identifier (`common.schema.json#/$defs/backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendId {
    /// Linux `openat2` kernel-enforced resolver (`"linux-openat2"`).
    LinuxOpenat2,
    /// Linux manual `openat` handle-stack walker (`"linux-openat-walk"`).
    LinuxOpenatWalk,
    /// Darwin manual `openat` handle-stack walker (`"darwin-openat-walk"`).
    DarwinOpenatWalk,
    /// Windows manual `NtCreateFile` handle-stack walker (`"windows-ntcreatefile-walk"`).
    WindowsNtCreateFileWalk,
    /// Any other qualified backend (`"other-qualified"`).
    OtherQualified,
}

impl BackendId {
    /// Contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            BackendId::LinuxOpenat2 => "linux-openat2",
            BackendId::LinuxOpenatWalk => "linux-openat-walk",
            BackendId::DarwinOpenatWalk => "darwin-openat-walk",
            BackendId::WindowsNtCreateFileWalk => "windows-ntcreatefile-walk",
            BackendId::OtherQualified => "other-qualified",
        }
    }
}

/// Enforcement mechanism category (`capability-report.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnforcementMode {
    /// Step-wise handle-relative walker (`"manual_stepwise"`).
    ManualStepwise,
    /// Single atomic kernel resolution call (`"kernel_atomic"`).
    KernelAtomic,
}

impl EnforcementMode {
    /// Contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            EnforcementMode::ManualStepwise => "manual_stepwise",
            EnforcementMode::KernelAtomic => "kernel_atomic",
        }
    }
}

/// Membership observation point (`capability-report.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObservationPoint {
    /// Root acquisition (`"root_open"`).
    RootOpen,
    /// Intermediate component open (`"component_open"`).
    ComponentOpen,
    /// Leaf open (`"final_open"`).
    FinalOpen,
    /// No-follow observation of a final component (`"final_observation"`).
    FinalObservation,
    /// Parent directory admission before create (`"parent_admission"`).
    ParentAdmission,
    /// Directory enumeration (`"directory_enumeration"`).
    DirectoryEnumeration,
    /// Held-handle metadata inspection (`"held_handle_stat"`).
    HeldHandleStat,
    /// Held-handle identity comparison (`"identity_comparison"`).
    IdentityComparison,
}

impl ObservationPoint {
    /// Contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            ObservationPoint::RootOpen => "root_open",
            ObservationPoint::ComponentOpen => "component_open",
            ObservationPoint::FinalOpen => "final_open",
            ObservationPoint::FinalObservation => "final_observation",
            ObservationPoint::ParentAdmission => "parent_admission",
            ObservationPoint::DirectoryEnumeration => "directory_enumeration",
            ObservationPoint::HeldHandleStat => "held_handle_stat",
            ObservationPoint::IdentityComparison => "identity_comparison",
        }
    }
}

/// One qualified cell in a [`Capabilities`] report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityCell {
    /// Operating system (`"linux"`, `"darwin"`, `"windows"`, `"other"`).
    pub os: String,
    /// CPU architecture (`"aarch64"`, `"x86_64"`, ...).
    pub arch: String,
    /// Detected filesystem name (`"apfs"`, `"ext4"`, `"NTFS"`, ...).
    pub filesystem: String,
    /// Backend identifier.
    pub backend: BackendId,
    /// Qualified operation.
    pub operation: Operation,
    /// Qualified profile.
    pub profile: Profile,
    /// Membership observation point.
    pub observation_point: ObservationPoint,
    /// Qualified adversary level.
    pub adversary_level: AdversaryLevel,
    /// Enforcement mode.
    pub enforcement: EnforcementMode,
    /// Human-readable kernel mechanism summary.
    pub kernel_mechanism: String,
    /// Evidence references (`"evidence:..."`).
    pub evidence_refs: Vec<String>,
    /// Whether mount-boundary `no_xdev` is enforced on this cell.
    pub no_xdev: bool,
    /// On a `read_dir` cell: whether opt-in per-entry metadata
    /// (`metadata: true`) is offered. Always `false` on other operations.
    pub read_dir_entry_metadata: bool,
}

/// What a held root can enforce on this host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// Profiles this root can enforce at the operation.
    pub profiles: Vec<Profile>,
    /// Whether mount-boundary `no_xdev` is supported on this root.
    pub no_xdev_supported: bool,
    /// Detected filesystem type for the held root.
    pub filesystem: String,
    /// Qualified cells for this root.
    pub cells: Vec<CapabilityCell>,
}

impl Capabilities {
    /// Whether `profile` can be enforced.
    pub fn supports(&self, profile: Profile) -> bool {
        self.profiles.contains(&profile)
    }
}
