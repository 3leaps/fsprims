// SPDX-License-Identifier: MIT OR Apache-2.0

//! Filesystem-type policy: which guarantees each detected filesystem type
//! allows.
//!
//! The type is always read from a held handle (or from kernel state keyed by
//! an identifier read from it), never from a path. Every type the table does
//! not name, and every failed query, refuses all guarantees. A refusal is
//! `unsupported_capability` and names the detected type: the recognised name,
//! otherwise the raw value read, otherwise `unknown`.

#[cfg(test)]
use fsprims_core::ErrorKind;
use fsprims_core::{Error, Result};

/// A guarantee whose support depends on the filesystem it is exercised on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
pub(crate) enum Guarantee {
    /// Contained, no-follow resolution and reading: `open_read`, `read_dir`,
    /// and every directory traversed to reach a target.
    Resolve,
    /// `create_exclusive` in a directory on this filesystem.
    Create,
    /// Object identity: `stat`, `same_object`, expected-identity `open_root`.
    Identity,
    /// `walk`: enumerating and descending a tree on this filesystem. Graded
    /// separately from `read_dir` (a listing cell never implies `walk`).
    Walk,
}

impl Guarantee {
    const fn refusal(self) -> &'static str {
        match self {
            Self::Resolve => "resolution and reading are not supported on this filesystem type",
            Self::Create => "create_exclusive is not supported on this filesystem type",
            Self::Identity => "object identity is not supported on this filesystem type",
            Self::Walk => "walk is not supported on this filesystem type",
        }
    }
}

/// The guarantees a filesystem type allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Allows {
    resolve: bool,
    create: bool,
    identity: bool,
    walk: bool,
}

const ALL: Allows = Allows {
    resolve: true,
    create: true,
    identity: true,
    walk: true,
};
const NO_IDENTITY: Allows = Allows {
    resolve: true,
    create: true,
    identity: false,
    walk: true,
};
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
const READ_ONLY_MEDIA: Allows = Allows {
    resolve: true,
    create: false,
    identity: true,
    walk: true,
};
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
/// virtiofs: contained reads and listings only; `walk` waits for its own cell.
const READ_ONLY: Allows = Allows {
    resolve: true,
    create: false,
    identity: false,
    walk: false,
};
const NONE: Allows = Allows {
    resolve: false,
    create: false,
    identity: false,
    walk: false,
};

/// A detected filesystem type and the guarantees it allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FsType {
    name: String,
    allows: Allows,
    /// Classified from the FUSE magic (Linux), so the type came from a
    /// mountinfo lookup.
    fuse: bool,
}

impl FsType {
    /// The detected type name reported in capabilities and refusals.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Whether `guarantee` may be exercised on this filesystem.
    pub(crate) const fn allows(&self, guarantee: Guarantee) -> bool {
        match guarantee {
            Guarantee::Resolve => self.allows.resolve,
            Guarantee::Create => self.allows.create,
            Guarantee::Walk => self.allows.walk,
            Guarantee::Identity => self.allows.identity,
        }
    }

    /// Refuse with `unsupported_capability`, naming the type, unless
    /// `guarantee` is allowed.
    pub(crate) fn require(&self, guarantee: Guarantee) -> Result<()> {
        if self.allows(guarantee) {
            Ok(())
        } else {
            Err(Error::unsupported_filesystem(
                guarantee.refusal(),
                &self.name,
            ))
        }
    }

    fn new(name: impl Into<String>, allows: Allows) -> Self {
        Self {
            name: name.into(),
            allows,
            fuse: false,
        }
    }

    /// Whether this type was classified from the Linux FUSE magic.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub(crate) const fn is_fuse(&self) -> bool {
        self.fuse
    }

    /// Test seam: a type named `name` that allows every guarantee, or every
    /// guarantee but identity (as overlayfs does).
    #[cfg(all(test, unix))]
    pub(crate) fn for_test(name: &str, identity: bool) -> Self {
        Self::new(name, if identity { ALL } else { NO_IDENTITY })
    }

    /// A failed type or locality query: refused, named `unknown`.
    pub(crate) fn unknown() -> Self {
        Self::new("unknown", NONE)
    }

    /// A Unix host whose filesystems are not graded: refused.
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )))]
    pub(crate) fn ungraded_host() -> Self {
        Self::new("ungraded host", NONE)
    }

    /// Linux: classify a `statfs` magic. `fuse_type` is consulted only for the
    /// FUSE magic and returns the mount's type from mountinfo, if it can be
    /// read safely.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn from_linux_magic(magic: u64, fuse_type: impl FnOnce() -> Option<String>) -> Self {
        match magic {
            0xef53 => Self::new("ext4", ALL),
            0x0102_1994 => Self::new("tmpfs", ALL),
            0x9123_683e => Self::new("btrfs", ALL),
            0x5846_5342 => Self::new("xfs", ALL),
            0x2fc1_2fc1 => Self::new("zfs", ALL),
            0xf2f5_2010 => Self::new("f2fs", ALL),
            0xca45_1a4e => Self::new("bcachefs", ALL),
            0x482b => Self::new("hfsplus", ALL),
            0x4d44 => Self::new("fat", NO_IDENTITY),
            0x2011_bab0 => Self::new("exfat", NO_IDENTITY),
            0x794c_7630 => Self::new("overlayfs", NO_IDENTITY),
            0x7371_7368 => Self::new("squashfs", READ_ONLY_MEDIA),
            0xe0f5_e1e2 => Self::new("erofs", READ_ONLY_MEDIA),
            // Linux on Android is not graded: FUSE stays refused there.
            FUSE_SUPER_MAGIC => {
                let mut t = if cfg!(target_os = "linux") {
                    match fuse_type() {
                        Some(t) if t == "virtiofs" => Self::new(t, READ_ONLY),
                        Some(t) => Self::new(t, NONE),
                        None => Self::new("fuse", NONE),
                    }
                } else {
                    Self::new("fuse", NONE)
                };
                t.fuse = true;
                t
            }
            0x6969 => Self::new("nfs", NONE),
            0x517b => Self::new("smb", NONE),
            0xff53_4d42 => Self::new("cifs", NONE),
            0xfe53_4d42 => Self::new("smb2", NONE),
            0x0102_1997 => Self::new("9p", NONE),
            other => Self::new(format!("0x{other:x}"), NONE),
        }
    }

    /// macOS: classify `f_fstypename` and the `MNT_LOCAL` flag. A volume that
    /// is not local is refused whatever name it reports.
    #[cfg(target_vendor = "apple")]
    pub(crate) fn from_darwin(type_name: &str, local: bool) -> Self {
        if type_name.is_empty() {
            return Self::unknown();
        }
        if !local {
            return Self::new(format!("{type_name} (not local)"), NONE);
        }
        let allows = match type_name {
            "apfs" | "hfs" | "zfs" => ALL,
            "msdos" | "exfat" => NO_IDENTITY,
            _ => NONE,
        };
        Self::new(type_name, allows)
    }

    /// Windows: classify the volume's filesystem name and whether the device
    /// is remote. A remote device is refused whatever name it reports.
    #[cfg(windows)]
    pub(crate) fn from_windows(fs_name: &str, remote: bool) -> Self {
        if fs_name.is_empty() {
            return Self::unknown();
        }
        if remote {
            return Self::new(format!("{fs_name} (remote)"), NONE);
        }
        let allows = match fs_name {
            "NTFS" | "ReFS" => ALL,
            "FAT" | "FAT32" | "exFAT" => NO_IDENTITY,
            _ => NONE,
        };
        Self::new(fs_name, allows)
    }
}

/// Linux `FUSE_SUPER_MAGIC`; virtiofs reports it too.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

/// Linux: the type field of the mountinfo line whose mount ID is `mount_id`.
///
/// The line is matched by its first field. The type is the field after the
/// field that is exactly `-`; mount paths and sources are not read. The text
/// is handled as bytes, so another mount's non-UTF-8 fields do not matter;
/// only the matched type must be UTF-8.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) fn mountinfo_fstype(mountinfo: &[u8], mount_id: u64) -> Option<String> {
    let id = mount_id.to_string();
    for line in mountinfo.split(|b| *b == b'\n') {
        let mut fields = line.split(|b| *b == b' ');
        if fields.next() != Some(id.as_bytes()) {
            continue;
        }
        let mut fields = fields.skip_while(|f| *f != b"-");
        fields.next()?;
        return fields
            .next()
            .filter(|t| !t.is_empty())
            .and_then(|t| std::str::from_utf8(t).ok())
            .map(str::to_owned);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_type_is_the_field_after_the_separator() {
        let info: &[u8] = b"\
21 1 0:19 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
26 21 0:36 / /mnt/\xff\xfe rw - tmpfs \xff rw
27 21 0:37 / /scratch rw,relatime shared:9 master:3 - virtiofs ROOTFS rw
30 21 0:40 / /mnt/a\\040-\\040b rw - fuse.sshfs host:/x rw
31 21 0:41 / /mnt/c rw - \xff\xfe x rw";
        // Another mount's non-UTF-8 fields do not stop the match.
        assert_eq!(mountinfo_fstype(info, 27).as_deref(), Some("virtiofs"));
        // A non-UTF-8 type is no type.
        assert_eq!(mountinfo_fstype(info, 31), None);
        assert_eq!(mountinfo_fstype(info, 21).as_deref(), Some("ext4"));
        // Escaped spaces in the mount point do not shift the fields.
        assert_eq!(mountinfo_fstype(info, 30).as_deref(), Some("fuse.sshfs"));
        // The ID must match the first field exactly, not a prefix.
        assert_eq!(mountinfo_fstype(info, 2), None);
        assert_eq!(mountinfo_fstype(info, 99), None);
        assert_eq!(mountinfo_fstype(b"27 21 0:37 / /x rw", 27), None);
    }

    #[test]
    fn refusal_is_unsupported_capability_naming_the_type() {
        let err = FsType::unknown().require(Guarantee::Resolve).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
        assert!(
            err.to_string().contains("(filesystem type unknown)"),
            "{err}"
        );
        assert_eq!(err.filesystem(), Some("unknown"));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_table() {
        let none = || -> Option<String> { panic!("mountinfo read for a non-FUSE type") };
        let t = FsType::from_linux_magic(0xef53, none);
        assert!(t.allows(Guarantee::Resolve) && t.allows(Guarantee::Create));
        assert!(t.allows(Guarantee::Identity) && t.allows(Guarantee::Walk));
        let o = FsType::from_linux_magic(0x794c_7630, none);
        assert!(o.allows(Guarantee::Create) && !o.allows(Guarantee::Identity));
        assert!(o.allows(Guarantee::Walk));
        let sq = FsType::from_linux_magic(0x7371_7368, none);
        assert!(sq.allows(Guarantee::Identity) && !sq.allows(Guarantee::Create));
        for magic in [0x6969, 0x517b, 0xff53_4d42, 0x0102_1997, 0x1234_5678] {
            let t = FsType::from_linux_magic(magic, none);
            assert!(!t.allows(Guarantee::Resolve), "{}", t.name());
            assert!(!t.allows(Guarantee::Walk), "{}", t.name());
        }
        assert_eq!(
            FsType::from_linux_magic(0x1234_5678, none).name(),
            "0x12345678"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_fuse_is_refused_unless_mountinfo_says_virtiofs() {
        let v = FsType::from_linux_magic(0x6573_5546, || Some("virtiofs".to_owned()));
        assert_eq!(v.name(), "virtiofs");
        assert!(v.allows(Guarantee::Resolve));
        assert!(!v.allows(Guarantee::Create) && !v.allows(Guarantee::Identity));
        // virtiofs walk waits for its own graded cell.
        assert!(!v.allows(Guarantee::Walk));
        for t in [Some("fuse"), Some("fuse.sshfs"), Some("Virtiofs"), None] {
            let f = FsType::from_linux_magic(0x6573_5546, || t.map(str::to_owned));
            assert!(!f.allows(Guarantee::Resolve), "{}", f.name());
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn darwin_table() {
        assert!(FsType::from_darwin("apfs", true).allows(Guarantee::Identity));
        let fat = FsType::from_darwin("msdos", true);
        assert!(fat.allows(Guarantee::Create) && !fat.allows(Guarantee::Identity));
        let remote = FsType::from_darwin("apfs", false);
        assert!(!remote.allows(Guarantee::Resolve));
        assert_eq!(remote.name(), "apfs (not local)");
        assert!(!FsType::from_darwin("smbfs", true).allows(Guarantee::Resolve));
        assert_eq!(FsType::from_darwin("", true).name(), "unknown");
    }
}
