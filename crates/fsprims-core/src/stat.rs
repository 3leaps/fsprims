// SPDX-License-Identifier: MIT OR Apache-2.0

//! Object identity, directory entry and metadata types for `filesystem-access/v0`.

use std::fmt;

/// Observed entry or object kind (`access-result.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum FileKind {
    /// A directory (`"directory"`).
    Directory,
    /// A regular file (`"regular_file"`).
    RegularFile,
    /// A symbolic link (`"symlink"`).
    Symlink,
    /// A non-symlink Windows reparse point (`"reparse_point"`).
    ReparsePoint,
    /// Any other object kind, such as a FIFO, socket or device (`"other"`).
    Other,
}

impl FileKind {
    /// The contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            FileKind::Directory => "directory",
            FileKind::RegularFile => "regular_file",
            FileKind::Symlink => "symlink",
            FileKind::ReparsePoint => "reparse_point",
            FileKind::Other => "other",
        }
    }

    /// Parse a contract wire identifier.
    pub fn from_id(id: &str) -> Option<FileKind> {
        match id {
            "directory" => Some(FileKind::Directory),
            "regular_file" => Some(FileKind::RegularFile),
            "symlink" => Some(FileKind::Symlink),
            "reparse_point" => Some(FileKind::ReparsePoint),
            "other" => Some(FileKind::Other),
            _ => None,
        }
    }
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// Native last-modification time (`common.schema.json#/$defs/mtime`).
///
/// `seconds` is floor-divided from the native value, so `nanoseconds` is
/// always `0..=999_999_999`, including before `1970-01-01T00:00:00Z`. The
/// value is whatever the filesystem stores, with no rounding. It is an
/// observation, never evidence that file content is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mtime {
    /// Whole seconds since `1970-01-01T00:00:00Z` (negative before it).
    pub seconds: i64,
    /// Nanoseconds past `seconds` (`0..=999_999_999`).
    pub nanoseconds: u32,
}

/// 100 ns ticks between `1601-01-01T00:00:00Z` and `1970-01-01T00:00:00Z`.
const WINDOWS_TICKS_TO_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;
const NANOS_PER_SECOND: i64 = 1_000_000_000;

impl Mtime {
    /// Normalize a Unix `(seconds, nanoseconds)` pair, carrying out-of-range
    /// nanoseconds into the seconds by floor division.
    ///
    /// Returns `None` if the normalized seconds overflow `i64`.
    pub fn from_unix(seconds: i64, nanoseconds: i64) -> Option<Mtime> {
        let carry = nanoseconds.div_euclid(NANOS_PER_SECOND);
        let nanos = nanoseconds.rem_euclid(NANOS_PER_SECOND);
        Some(Mtime {
            seconds: seconds.checked_add(carry)?,
            nanoseconds: u32::try_from(nanos).ok()?,
        })
    }

    /// Convert a Windows `LastWriteTime` (signed 100 ns ticks since
    /// `1601-01-01T00:00:00Z`) exactly.
    pub fn from_windows_ticks(ticks: i64) -> Mtime {
        // i128 keeps the epoch shift exact for every i64 tick value.
        let since_unix = i128::from(ticks) - i128::from(WINDOWS_TICKS_TO_UNIX_EPOCH);
        let per_second = i128::from(TICKS_PER_SECOND);
        let seconds = since_unix.div_euclid(per_second);
        let sub_ticks = since_unix.rem_euclid(per_second);
        Mtime {
            // |ticks| / 10^7 is far inside i64.
            seconds: i64::try_from(seconds).expect("tick seconds fit in i64"),
            nanoseconds: u32::try_from(sub_ticks * 100).expect("sub-second nanoseconds fit in u32"),
        }
    }

    /// `seconds` as the canonical decimal string the contract's wire form uses.
    pub fn seconds_string(&self) -> String {
        self.seconds.to_string()
    }
}

/// Per-entry metadata from a `read_dir` with `metadata: true`, observed
/// without following links relative to the held directory handle.
///
/// The identity is what `stat` would report for the observed object (a
/// symlink entry carries the link's own identity; a mount point carries the
/// mounted root's). It is an observation at listing time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryMetadata {
    /// Raw platform identity of the observed entry.
    pub identity: ObjectId,
    /// Native last-modification time of the observed entry.
    pub mtime: Mtime,
    /// Size in bytes, for a regular file only.
    pub byte_length: Option<u64>,
}

/// One immediate entry observed by `read_dir`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirEntry {
    /// Raw UTF-8 entry name (never `.` or `..`).
    pub name: String,
    /// Observed kind at enumeration time.
    pub kind: FileKind,
    /// Present exactly when the listing requested `metadata: true`.
    pub metadata: Option<EntryMetadata>,
}

/// A `read_dir` result with the identity of the enumerated directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    /// Immediate entries, sorted by name.
    pub entries: Vec<DirEntry>,
    /// Identity read from the directory handle held during enumeration, when
    /// `metadata` or `expected_directory_identity` was requested (also when
    /// `entries` is empty). It is an observation: the handle is closed before
    /// the listing returns.
    pub directory_identity: Option<ObjectId>,
}

/// A `lookup` result: a no-follow observation of a final component relative
/// to the held parent directory actually used.
///
/// Every field is an observation (F6), not a held identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup {
    /// Observed kind (`symlink` or `reparse_point` for a link; never its target).
    pub kind: FileKind,
    /// Raw platform identity of the observed object.
    pub identity: ObjectId,
    /// Native last-modification time of the observed object.
    pub mtime: Mtime,
    /// Size in bytes, for a regular file only.
    pub byte_length: Option<u64>,
    /// Identity of the held parent directory handle the observation was made from.
    pub parent_identity: ObjectId,
}

/// How `walk` treated an observed entry (`access-result.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum WalkDescent {
    /// A directory opened and enumerated (`"descended"`).
    Descended,
    /// A directory at `max_depth`, reported but not opened (`"not_descended_depth_limit"`).
    NotDescendedDepthLimit,
    /// Not a directory: never opened or descended (`"not_applicable"`).
    NotApplicable,
}

impl WalkDescent {
    /// The contract wire identifier.
    pub const fn id(self) -> &'static str {
        match self {
            WalkDescent::Descended => "descended",
            WalkDescent::NotDescendedDepthLimit => "not_descended_depth_limit",
            WalkDescent::NotApplicable => "not_applicable",
        }
    }

    /// Parse a contract wire identifier.
    pub fn from_id(id: &str) -> Option<WalkDescent> {
        match id {
            "descended" => Some(WalkDescent::Descended),
            "not_descended_depth_limit" => Some(WalkDescent::NotDescendedDepthLimit),
            "not_applicable" => Some(WalkDescent::NotApplicable),
            _ => None,
        }
    }
}

impl fmt::Display for WalkDescent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// One entry observed by `walk`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WalkEntry {
    /// Physical path relative to the held root, one raw observed name per
    /// component (start directory components first).
    pub observed_path: Vec<String>,
    /// Observed kind at enumeration time.
    pub kind: FileKind,
    /// `1` for children of the start directory, `d + 1` below a depth-`d` directory.
    pub depth: u32,
    /// Whether the entry was descended.
    pub descent: WalkDescent,
}

/// Raw platform object identity (`common.schema.json#/$defs/object_identity`).
///
/// The ordering is arbitrary but total; it lets entries carrying an identity
/// be sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ObjectId {
    /// Unix `(st_dev, st_ino)` tuple.
    Unix {
        /// Device ID (`st_dev`).
        device: u64,
        /// Inode number (`st_ino`).
        inode: u64,
    },
    /// Windows `(VolumeSerialNumber, FileId128)` tuple from `FileIdInfo`.
    Windows {
        /// Volume serial number (`VolumeSerialNumber`).
        volume_serial: u64,
        /// 128-bit file identifier (`FileId`).
        file_id_128: [u8; 16],
    },
}

impl ObjectId {
    /// Returns `"unix"` or `"windows"`.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            ObjectId::Unix { .. } => "unix",
            ObjectId::Windows { .. } => "windows",
        }
    }

    /// Returns `true` if `self` and `other` use the same platform identity scheme.
    pub const fn is_compatible_with(&self, other: &ObjectId) -> bool {
        matches!(
            (self, other),
            (ObjectId::Unix { .. }, ObjectId::Unix { .. })
                | (ObjectId::Windows { .. }, ObjectId::Windows { .. })
        )
    }

    /// Formats `volume_serial` as a 16-character uppercase hex string when `self` is `Windows`.
    pub fn windows_volume_serial_hex(&self) -> Option<String> {
        match self {
            ObjectId::Windows { volume_serial, .. } => Some(format!("{volume_serial:016X}")),
            ObjectId::Unix { .. } => None,
        }
    }

    /// Formats `file_id_128` as a 32-character uppercase hex string when `self` is `Windows`.
    pub fn windows_file_id_hex(&self) -> Option<String> {
        match self {
            ObjectId::Windows { file_id_128, .. } => {
                let mut out = String::with_capacity(32);
                for b in file_id_128 {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b:02X}");
                }
                Some(out)
            }
            ObjectId::Unix { .. } => None,
        }
    }
}

/// Metadata and identity inspected on a held handle (`stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// Object kind of the held handle.
    pub kind: FileKind,
    /// Raw platform identity of the held handle.
    pub identity: ObjectId,
    /// Size in bytes when the held handle is a regular file.
    pub byte_length: Option<u64>,
    /// Native last-modification time of the held handle.
    pub mtime: Mtime,
}
