// SPDX-License-Identifier: MIT OR Apache-2.0

//! Operation identifiers defined by `filesystem-access/v0`.

use std::fmt;

/// A `filesystem-access/v0` operation tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    /// Trusted root acquisition (`"open_root"`).
    OpenRoot,
    /// Bounded regular-file read (`"open_read"`).
    OpenRead,
    /// Held regular-file handle without reading (`"open_regular"`).
    OpenRegular,
    /// Root-relative no-follow observation of a final component (`"lookup"`).
    Lookup,
    /// Exclusive regular-file creation in an admitted parent (`"create_exclusive"`).
    CreateExclusive,
    /// Bounded non-recursive directory listing (`"read_dir"`).
    ReadDir,
    /// Held-handle metadata and identity inspection (`"stat"`).
    Stat,
    /// Held-handle raw identity comparison (`"same_object"`).
    SameObject,
    /// Bounded no-follow recursive directory walk (`"walk"`).
    Walk,
}

impl Operation {
    /// Every operation defined in `filesystem-access/v0`.
    pub const ALL: &'static [Operation] = &[
        Operation::OpenRoot,
        Operation::OpenRead,
        Operation::OpenRegular,
        Operation::Lookup,
        Operation::CreateExclusive,
        Operation::ReadDir,
        Operation::Stat,
        Operation::SameObject,
        Operation::Walk,
    ];

    /// The contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Operation::OpenRoot => "open_root",
            Operation::OpenRead => "open_read",
            Operation::OpenRegular => "open_regular",
            Operation::Lookup => "lookup",
            Operation::CreateExclusive => "create_exclusive",
            Operation::ReadDir => "read_dir",
            Operation::Stat => "stat",
            Operation::SameObject => "same_object",
            Operation::Walk => "walk",
        }
    }

    /// Parse a contract wire identifier.
    pub fn from_id(id: &str) -> Option<Operation> {
        Operation::ALL.iter().copied().find(|op| op.id() == id)
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}
