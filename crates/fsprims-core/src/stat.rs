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

/// One immediate entry observed by `read_dir`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirEntry {
    /// Raw UTF-8 entry name (never `.` or `..`).
    pub name: String,
    /// Observed kind at enumeration time.
    pub kind: FileKind,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
}
