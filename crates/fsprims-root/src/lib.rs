// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed local filesystem operations relative to a held root.
//!
//! A held root is an open directory handle. Every operation resolves its
//! relative name component by component from that handle, and the requested
//! [`Profile`] is enforced on handles to the objects actually visited rather
//! than on a path spelling that is checked once and reopened later. These
//! guarantees are qualified for the `stable_tree` adversary
//! ([`AdversaryLevel::StableTree`]): directory ancestry, links and mount
//! topology must not change during the operation. Concurrent-rename
//! resistance is not claimed and is refused as unsupported.
//!
//! Operations defined by `filesystem-access/v0`:
//!
//! - [`Root::open`] / [`Root::open_with`]: trusted root acquisition (`open_root`);
//! - [`Root::open_read`] / [`Root::open_read_with`]: bounded regular-file read (`open_read`);
//! - [`Root::create_exclusive`] / [`Root::create_exclusive_with`]: exclusive regular-file creation (`create_exclusive`);
//! - [`Root::read_dir`] / [`Root::read_dir_with`]: bounded non-recursive directory listing (`read_dir`);
//! - [`Root::walk`] / [`Root::walk_with`]: bounded no-follow recursive directory walk (`walk`);
//! - [`Root::stat`], [`HeldFile::stat`], and [`same_object`]: held-handle identity and metadata (`stat`, `same_object`).

use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub use fsprims_core::{
    admitted_components, validate_observed_entry_name, AdversaryLevel, BackendId, Capabilities,
    CapabilityCell, DirEntry, EnforcementMode, Error, ErrorKind, FileKind, ObjectId,
    ObservationPoint, Operation, PolicyReason, Profile, RequestCapabilities, Result, Stat,
    WalkDescent, WalkEntry, DEFAULT_MAX_SYMLINK_HOPS, MAX_NAME_BYTES, MAX_READ_BYTES,
    MAX_READ_DIR_ENTRIES, MAX_SYMLINK_HOPS, MAX_WALK_DEPTH, MAX_WALK_ENTRIES,
};

mod fstype;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::{OsHeldFile, OsRoot};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{OsHeldFile, OsRoot};

/// Profiles this release enforces: both profiles `filesystem-access/v0`
/// defines, [`Profile::Containment`] and [`Profile::NoLinks`].
/// [`Root::capabilities`] reports a cell for each.
pub const SUPPORTED_PROFILES: &[Profile] = &[Profile::Containment, Profile::NoLinks];

/// Whether this release enforces `capabilities.no_xdev` (mount-boundary refusal).
///
/// `false`: no release cell has a graded same-device bind-mount negative control
/// yet, so a `no_xdev` request fails with [`ErrorKind::UnsupportedCapability`] and
/// capability reports advertise `no_xdev: false`.
// Read by the Unix backend; the Windows backend refuses `no_xdev` unconditionally.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const NO_XDEV_QUALIFIED: bool = false;

/// Capability selection for the requested profile (`F5`/`F7`): refuse a profile
/// outside `enabled` before acting. No silent downgrade.
pub(crate) fn select_profile(profile: Profile, enabled: &[Profile]) -> Result<()> {
    if enabled.contains(&profile) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::UnsupportedCapability,
            "requested profile is not supported by this release",
        ))
    }
}

/// Shape validation for `max_entries` (`0..=MAX_READ_DIR_ENTRIES`), before any resolution.
pub(crate) fn validate_entry_bound(max_entries: usize) -> Result<()> {
    if max_entries <= MAX_READ_DIR_ENTRIES {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidName,
            "max_entries must be between 0 and 65536",
        ))
    }
}

/// Shape validation for `walk` bounds (`max_entries` `0..=131072`,
/// `max_depth` `1..=256`), before any resolution.
pub(crate) fn validate_walk_bounds(max_entries: usize, max_depth: u32) -> Result<()> {
    if max_entries > MAX_WALK_ENTRIES {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "max_entries must be between 0 and 131072",
        ));
    }
    if max_depth == 0 || max_depth > MAX_WALK_DEPTH {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "max_depth must be between 1 and 256",
        ));
    }
    Ok(())
}

/// Shape validation for `max_bytes` (`0..=MAX_READ_BYTES`, the schema maximum
/// `2^53-1`), before any resolution.
pub(crate) fn validate_byte_bound(max_bytes: u64) -> Result<()> {
    if max_bytes <= MAX_READ_BYTES {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidName,
            "max_bytes must be between 0 and 9007199254740991",
        ))
    }
}

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Options for [`Root::open_with`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RootOptions {
    /// Requested capability flags (`no_xdev`, `adversary`).
    pub capabilities: RequestCapabilities,
    /// Optional pre-open object identity to verify against the opened root handle.
    pub expected_identity: Option<ObjectId>,
}

/// Options for [`Root::open_read_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOptions {
    /// Maximum number of bytes to read before failing with [`ErrorKind::BoundExceeded`]
    /// (`0..=`[`MAX_READ_BYTES`]; a larger value fails with [`ErrorKind::InvalidName`]).
    pub max_bytes: u64,
    /// Symlink hop budget under [`Profile::Containment`] (`1..=40`, default `40`).
    pub max_symlink_hops: u8,
    /// Optional capability constraints for this operation.
    pub capabilities: RequestCapabilities,
}

impl ReadOptions {
    /// Construct options with `max_bytes` and default hop budget (`40`).
    pub const fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            max_symlink_hops: DEFAULT_MAX_SYMLINK_HOPS,
            capabilities: RequestCapabilities {
                no_xdev: false,
                adversary: AdversaryLevel::StableTree,
            },
        }
    }
}

/// Options for [`Root::create_exclusive_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateOptions {
    /// Symlink hop budget for parent resolution under [`Profile::Containment`] (`1..=40`, default `40`).
    pub max_symlink_hops: u8,
    /// Optional capability constraints for this operation.
    pub capabilities: RequestCapabilities,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            max_symlink_hops: DEFAULT_MAX_SYMLINK_HOPS,
            capabilities: RequestCapabilities::default(),
        }
    }
}

/// Options for [`Root::read_dir_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadDirOptions {
    /// Maximum number of entries to return before failing with [`ErrorKind::BoundExceeded`].
    pub max_entries: usize,
    /// Symlink hop budget under [`Profile::Containment`] (`1..=40`, default `40`).
    pub max_symlink_hops: u8,
    /// Optional capability constraints for this operation.
    pub capabilities: RequestCapabilities,
}

impl ReadDirOptions {
    /// Construct options with `max_entries` and default hop budget (`40`).
    pub const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            max_symlink_hops: DEFAULT_MAX_SYMLINK_HOPS,
            capabilities: RequestCapabilities {
                no_xdev: false,
                adversary: AdversaryLevel::StableTree,
            },
        }
    }
}

impl Default for ReadDirOptions {
    fn default() -> Self {
        Self::new(MAX_READ_DIR_ENTRIES)
    }
}

/// Options for [`Root::walk_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOptions {
    /// Maximum number of entries across the whole walk (`0..=131072`); one
    /// more refuses the walk with [`ErrorKind::BoundExceeded`].
    pub max_entries: usize,
    /// Maximum depth (`1..=256`): directories at this depth are reported with
    /// [`WalkDescent::NotDescendedDepthLimit`] and not opened.
    pub max_depth: u32,
    /// Symlink hop budget for resolving the start name under
    /// [`Profile::Containment`] (`1..=40`, default `40`). Below the start
    /// directory no link is ever followed.
    pub max_symlink_hops: u8,
    /// Optional capability constraints for this operation.
    pub capabilities: RequestCapabilities,
}

impl WalkOptions {
    /// Construct options with both bounds and the default hop budget (`40`).
    pub const fn new(max_entries: usize, max_depth: u32) -> Self {
        Self {
            max_entries,
            max_depth,
            max_symlink_hops: DEFAULT_MAX_SYMLINK_HOPS,
            capabilities: RequestCapabilities {
                no_xdev: false,
                adversary: AdversaryLevel::StableTree,
            },
        }
    }
}

/// A completed walk ([`Root::walk_with`]).
///
/// Complete within `max_depth` for a tree that does not change during the
/// walk (`stable_tree`); not a snapshot under concurrent change. Entries carry
/// no object identity: hold a handle and use [`HeldFile::stat`] /
/// [`same_object`] when continuity matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    /// Physical path of the start directory relative to the held root (empty
    /// for the root itself). Under [`Profile::Containment`] it can differ
    /// from the requested name when the name traverses a link.
    pub resolved_path: Vec<String>,
    /// Every observed entry below the start directory, sorted by
    /// `observed_path`. The start directory, `.` and `..` are excluded.
    pub entries: Vec<WalkEntry>,
    /// `true` when any directory was reported at `max_depth` without descent.
    pub depth_pruned: bool,
}

/// An open regular-file handle returned by [`Root::open_read_with`] or [`Root::create_exclusive`].
#[derive(Debug)]
pub struct HeldFile {
    inner: OsHeldFile,
    lifetime_generation: u64,
}

impl HeldFile {
    pub(crate) fn new(inner: OsHeldFile) -> Self {
        Self {
            inner,
            lifetime_generation: next_generation(),
        }
    }

    /// The raw object identity captured when this handle was acquired.
    ///
    /// This is acquisition-time identity. It is not refreshed if the caller
    /// replaces the underlying [`File`] through [`HeldFile::as_file_mut`];
    /// [`HeldFile::stat`] and [`same_object`] query the live handle instead.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedCapability`] when object identity is refused on
    /// the filesystem type the file is on.
    pub fn identity(&self) -> Result<ObjectId> {
        self.inner.identity()
    }

    /// The handle's lifetime generation token.
    pub const fn lifetime_generation(&self) -> u64 {
        self.lifetime_generation
    }

    /// Borrow the underlying [`std::fs::File`].
    pub fn as_file(&self) -> &File {
        self.inner.as_file()
    }

    /// Mutably borrow the underlying [`std::fs::File`].
    ///
    /// Replacing the file through this borrow does not change
    /// [`HeldFile::identity`]; identity comparison uses the live handle.
    pub fn as_file_mut(&mut self) -> &mut File {
        self.inner.as_file_mut()
    }

    /// Consume this wrapper and return the underlying [`std::fs::File`].
    pub fn into_file(self) -> File {
        self.inner.into_file()
    }

    /// Inspect metadata and identity on this held handle (`stat`).
    ///
    /// Identity and size come from the live handle. The kind is the one
    /// recorded at acquisition, like [`HeldFile::identity`]; it is not
    /// refreshed if the caller replaces the file through
    /// [`HeldFile::as_file_mut`].
    pub fn stat(&self) -> Result<Stat> {
        self.stat_with(self.lifetime_generation, RequestCapabilities::default())
    }

    /// Inspect metadata and identity with explicit generation and capability checks (`F6`/`F7`).
    ///
    /// Reference generation validity is checked before capability selection.
    pub fn stat_with(&self, generation: u64, capabilities: RequestCapabilities) -> Result<Stat> {
        if generation != self.lifetime_generation {
            return Err(Error::new(
                ErrorKind::Io,
                "stale or mismatched handle lifetime_generation",
            ));
        }
        if capabilities.no_xdev
            || capabilities.adversary == AdversaryLevel::ConcurrentRenameResistant
        {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "requested capability is unsupported for stat",
            ));
        }
        self.inner.stat()
    }
}

/// Compare raw object identities of two held handles (`same_object`).
///
/// Both identities are read from the live handles at comparison time, not from
/// the identities cached at acquisition.
pub fn same_object(left: &HeldFile, right: &HeldFile) -> Result<bool> {
    same_object_with(
        left,
        left.lifetime_generation(),
        right,
        right.lifetime_generation(),
        RequestCapabilities::default(),
    )
}

/// Compare raw object identities of two held handles with explicit generation and capability checks.
///
/// Reference generation validity is checked before capability selection (`F6`/`F7`).
pub fn same_object_with(
    left: &HeldFile,
    left_generation: u64,
    right: &HeldFile,
    right_generation: u64,
    capabilities: RequestCapabilities,
) -> Result<bool> {
    if left_generation != left.lifetime_generation()
        || right_generation != right.lifetime_generation()
    {
        return Err(Error::new(
            ErrorKind::Io,
            "stale or mismatched handle lifetime_generation",
        ));
    }
    if capabilities.no_xdev || capabilities.adversary == AdversaryLevel::ConcurrentRenameResistant {
        return Err(Error::new(
            ErrorKind::UnsupportedCapability,
            "requested capability is unsupported for same_object",
        ));
    }
    // Query the live handles: `as_file_mut` lets a caller replace the file
    // after acquisition, so the cached `identity()` may describe another object.
    let left_id = left.inner.stat()?.identity;
    let right_id = right.inner.stat()?.identity;
    if !left_id.is_compatible_with(&right_id) {
        return Err(Error::new(
            ErrorKind::UnsupportedCapability,
            "incompatible object identity namespaces",
        ));
    }
    Ok(left_id == right_id)
}

/// An open directory handle anchoring rooted filesystem operations.
#[derive(Debug)]
pub struct Root {
    inner: OsRoot,
}

impl Root {
    /// Open `path` as a held root directory (`open_root`), refusing a root-leaf
    /// symlink or Windows reparse point.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, &RootOptions::default())
    }

    /// Open `path` with explicit [`RootOptions`] (`expected_identity`, `capabilities`).
    pub fn open_with(path: impl AsRef<Path>, opts: &RootOptions) -> Result<Self> {
        let inner = OsRoot::open(path.as_ref(), opts)?;
        Ok(Self { inner })
    }

    /// Raw object identity of the held root directory.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedCapability`] when object identity is refused on
    /// the root's filesystem type.
    pub fn identity(&self) -> Result<ObjectId> {
        self.inner.identity()
    }

    /// Lifetime generation token for this held root handle.
    pub fn lifetime_generation(&self) -> u64 {
        self.inner.lifetime_generation()
    }

    /// Report the capabilities and qualified cells for this held root.
    pub fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    /// Inspect metadata and identity of the held root handle (`stat`).
    pub fn stat(&self) -> Result<Stat> {
        self.stat_with(self.lifetime_generation(), RequestCapabilities::default())
    }

    /// Inspect metadata and identity of the held root handle with explicit generation and capabilities.
    pub fn stat_with(&self, generation: u64, capabilities: RequestCapabilities) -> Result<Stat> {
        if generation != self.lifetime_generation() {
            return Err(Error::new(
                ErrorKind::Io,
                "stale or mismatched root lifetime_generation",
            ));
        }
        if capabilities.no_xdev
            || capabilities.adversary == AdversaryLevel::ConcurrentRenameResistant
        {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "requested capability is unsupported for stat",
            ));
        }
        self.inner.stat()
    }

    /// Resolve `name` under `profile` and read at most `max_bytes` bytes from a regular file.
    ///
    /// Fails with [`ErrorKind::BoundExceeded`] if the file contains more than `max_bytes` bytes.
    pub fn open_read(&self, profile: Profile, name: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let (bytes, _held) = self.open_read_with(profile, name, &ReadOptions::new(max_bytes))?;
        Ok(bytes)
    }

    /// Resolve `name` under `profile` with [`ReadOptions`], returning the file bytes and open [`HeldFile`].
    pub fn open_read_with(
        &self,
        profile: Profile,
        name: &str,
        opts: &ReadOptions,
    ) -> Result<(Vec<u8>, HeldFile)> {
        self.inner
            .open_read(profile, name, opts, SUPPORTED_PROFILES)
    }

    /// Resolve the parent of `name` under `profile` and exclusively create a new regular file at the leaf.
    ///
    /// Never creates missing parent directories, and never follows or mutates an existing leaf entry
    /// (including a dangling symbolic link).
    pub fn create_exclusive(&self, profile: Profile, name: &str) -> Result<HeldFile> {
        self.create_exclusive_with(profile, name, &CreateOptions::default())
    }

    /// Exclusively create a new regular file with explicit [`CreateOptions`].
    pub fn create_exclusive_with(
        &self,
        profile: Profile,
        name: &str,
        opts: &CreateOptions,
    ) -> Result<HeldFile> {
        self.inner
            .create_exclusive(profile, name, opts, SUPPORTED_PROFILES)
    }

    /// Resolve `name` under `profile` and enumerate immediate directory entries (up to `max_entries`).
    pub fn read_dir(
        &self,
        profile: Profile,
        name: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        self.read_dir_with(profile, name, &ReadDirOptions::new(max_entries))
    }

    /// Enumerate immediate directory entries with explicit [`ReadDirOptions`].
    pub fn read_dir_with(
        &self,
        profile: Profile,
        name: &str,
        opts: &ReadDirOptions,
    ) -> Result<Vec<DirEntry>> {
        self.inner.read_dir(profile, name, opts, SUPPORTED_PROFILES)
    }

    /// Resolve the start directory `name` under `profile`, then walk below it
    /// without following any link, bounded by `max_entries` and `max_depth`.
    ///
    /// # Errors
    ///
    /// Refuses the whole walk, with no partial entries, on the first failure:
    /// a start name that does not resolve to a directory, more than
    /// `max_entries` entries ([`ErrorKind::BoundExceeded`]), a directory that
    /// must be descended but has an inadmissible name
    /// ([`ErrorKind::InvalidName`]) or is no longer a directory when opened, a
    /// traversed filesystem type that refuses resolution, or an I/O failure.
    /// See [`Error::observed_path`].
    pub fn walk(
        &self,
        profile: Profile,
        name: &str,
        max_entries: usize,
        max_depth: u32,
    ) -> Result<Walk> {
        self.walk_with(profile, name, &WalkOptions::new(max_entries, max_depth))
    }

    /// Walk with explicit [`WalkOptions`]. See [`Root::walk`].
    ///
    /// # Errors
    ///
    /// As [`Root::walk`].
    pub fn walk_with(&self, profile: Profile, name: &str, opts: &WalkOptions) -> Result<Walk> {
        self.inner.walk(profile, name, opts, SUPPORTED_PROFILES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempWorkspace {
        top: PathBuf,
        root: PathBuf,
        outside: PathBuf,
    }

    impl TempWorkspace {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let top = std::env::temp_dir().join(format!(
                "fsprims-root-test-{label}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            let root = top.join("root");
            let outside = top.join("outside");
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(&outside).unwrap();
            Self { top, root, outside }
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.top);
        }
    }

    #[cfg(unix)]
    fn make_symlink_file(target: &str, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(unix)]
    fn make_symlink_dir(target: &str, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn make_symlink_file(target: &str, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target.replace('/', "\\"), link)
    }

    #[cfg(windows)]
    fn make_symlink_dir(target: &str, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_dir(target.replace('/', "\\"), link)
    }

    #[test]
    fn reexports_the_core_vocabulary() {
        assert_eq!(Profile::NoLinks.id(), "no-links/v0");
        let err = Error::new(ErrorKind::UnsupportedCapability, "");
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
    }

    #[test]
    fn basic_read_create_readdir_and_identity() {
        let ws = TempWorkspace::new("basic");
        fs::create_dir_all(ws.root.join("a")).unwrap();
        fs::write(ws.root.join("a/hello.txt"), b"hello").unwrap();

        let root = Root::open(&ws.root).unwrap();
        assert!(root.capabilities().supports(Profile::Containment));
        assert!(root.capabilities().supports(Profile::NoLinks));

        let data = root
            .open_read(Profile::Containment, "a/hello.txt", 5)
            .unwrap();
        assert_eq!(data, b"hello");

        let bound_err = root
            .open_read(Profile::Containment, "a/hello.txt", 4)
            .unwrap_err();
        assert_eq!(bound_err.kind(), ErrorKind::BoundExceeded);

        let mut created = root
            .create_exclusive(Profile::Containment, "a/new.txt")
            .unwrap();
        created.as_file_mut().write_all(b"created").unwrap();

        let dup_err = root
            .create_exclusive(Profile::Containment, "a/new.txt")
            .unwrap_err();
        assert_eq!(dup_err.kind(), ErrorKind::AlreadyExists);

        // F4: any existing final entry is `already_exists`, a directory included.
        for profile in [Profile::Containment, Profile::NoLinks] {
            let err = root.create_exclusive(profile, "a").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
        }

        let (_, reopened) = root
            .open_read_with(Profile::Containment, "a/new.txt", &ReadOptions::new(16))
            .unwrap();
        assert!(same_object(&created, &reopened).unwrap());

        let stale_err = created
            .stat_with(
                created.lifetime_generation() + 999,
                RequestCapabilities::default(),
            )
            .unwrap_err();
        assert_eq!(stale_err.kind(), ErrorKind::Io);

        let entries = root.read_dir(Profile::Containment, "a", 10).unwrap();
        assert_eq!(
            entries,
            vec![
                DirEntry {
                    name: "hello.txt".to_owned(),
                    kind: FileKind::RegularFile,
                },
                DirEntry {
                    name: "new.txt".to_owned(),
                    kind: FileKind::RegularFile,
                },
            ]
        );
    }

    #[test]
    fn containment_vs_nolinks_and_escape_vectors() {
        let ws = TempWorkspace::new("links");
        fs::write(ws.outside.join("secret.txt"), b"secret").unwrap();
        fs::create_dir_all(ws.root.join("a")).unwrap();
        fs::create_dir_all(ws.root.join("b")).unwrap();
        fs::create_dir_all(ws.root.join("sub/dir")).unwrap();
        fs::write(ws.root.join("sub/marker.txt"), b"m").unwrap();
        fs::write(ws.root.join("b/file.txt"), b"sibling").unwrap();

        if make_symlink_file("../b/file.txt", &ws.root.join("a/sibling_link")).is_err() {
            return;
        }
        make_symlink_dir("../sub/dir", &ws.root.join("a/dir_link")).unwrap();
        make_symlink_file("../../outside/secret.txt", &ws.root.join("a/escape_link")).unwrap();
        for profile in [Profile::Containment, Profile::NoLinks] {
            let root = Root::open(&ws.root).unwrap();
            let err = root.create_exclusive(profile, "a/dir_link").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
        }
        make_symlink_file("missing_target", &ws.root.join("a/dangling")).unwrap();
        make_symlink_file("loop_self", &ws.root.join("a/loop_self")).unwrap();

        let root = Root::open(&ws.root).unwrap();

        // Upward-relative sibling link succeeds under containment/v0 and is
        // refused under no-links/v0, which follows no link.
        let bytes = root
            .open_read(Profile::Containment, "a/sibling_link", 64)
            .unwrap();
        assert_eq!(bytes, b"sibling");
        let no_links = root
            .open_read(Profile::NoLinks, "a/sibling_link", 64)
            .unwrap_err();
        // Windows refuses every reparse point under no-links/v0 as reparse_refused.
        let no_links_reason = if cfg!(windows) {
            PolicyReason::ReparseRefused
        } else {
            PolicyReason::LinkRefused
        };
        assert_eq!(no_links.kind(), ErrorKind::PolicyDenied);
        assert_eq!(no_links.reason(), Some(no_links_reason));
        let through_dir_link = root
            .read_dir(Profile::NoLinks, "a/dir_link", 16)
            .unwrap_err();
        assert_eq!(through_dir_link.reason(), Some(no_links_reason));

        // Physical `..` after symlinked directory (`a/dir_link/..` -> `sub`, not `a`).
        let entries = root
            .read_dir(Profile::Containment, "a/dir_link/..", 16)
            .unwrap();
        assert!(entries.iter().any(|e| e.name == "marker.txt"));

        // Escaping symlink refused with Escape.
        let esc = root
            .open_read(Profile::Containment, "a/escape_link", 64)
            .unwrap_err();
        assert_eq!(esc.kind(), ErrorKind::PolicyDenied);
        assert_eq!(esc.reason(), Some(PolicyReason::Escape));

        // Exclusive create on a dangling symlink fails with AlreadyExists and never creates target.
        let create_err = root
            .create_exclusive(Profile::Containment, "a/dangling")
            .unwrap_err();
        assert_eq!(create_err.kind(), ErrorKind::AlreadyExists);
        assert!(!ws.root.join("a/missing_target").exists());

        // Hop loop fails with HopLimit.
        let hop_err = root
            .open_read_with(
                Profile::Containment,
                "a/loop_self",
                &ReadOptions {
                    max_bytes: 16,
                    max_symlink_hops: 3,
                    capabilities: RequestCapabilities::default(),
                },
            )
            .unwrap_err();
        assert_eq!(hop_err.kind(), ErrorKind::PolicyDenied);
        assert_eq!(hop_err.reason(), Some(PolicyReason::HopLimit));
    }

    #[test]
    fn no_links_is_enforced_and_no_xdev_is_refused_before_acting() {
        let ws = TempWorkspace::new("nolinks");
        fs::create_dir_all(ws.root.join("a")).unwrap();
        fs::write(ws.root.join("a/file"), b"data").unwrap();
        let root = Root::open(&ws.root).unwrap();

        let caps = root.capabilities();
        assert_eq!(caps.profiles, SUPPORTED_PROFILES);
        for profile in [Profile::Containment, Profile::NoLinks] {
            assert!(caps.cells.iter().any(|c| c.profile == profile));
        }

        // no-links/v0 resolves link-free names like containment/v0.
        assert_eq!(
            root.open_read(Profile::NoLinks, "a/file", 16).unwrap(),
            b"data"
        );
        let missing = root
            .open_read(Profile::NoLinks, "a/missing", 16)
            .unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
        let listing = root.read_dir(Profile::NoLinks, "a", 16).unwrap();
        assert_eq!(listing.len(), 1);
        root.create_exclusive(Profile::NoLinks, "a/new").unwrap();
        assert!(ws.root.join("a/new").exists());

        // The refused no_xdev capability is selected before resolution and
        // before mutation, under either profile.
        let no_xdev = RequestCapabilities {
            no_xdev: true,
            ..RequestCapabilities::default()
        };
        for profile in [Profile::Containment, Profile::NoLinks] {
            let read = root
                .open_read_with(
                    profile,
                    "a/missing",
                    &ReadOptions {
                        capabilities: no_xdev,
                        ..ReadOptions::new(16)
                    },
                )
                .unwrap_err();
            assert_eq!(read.kind(), ErrorKind::UnsupportedCapability);
            let create = root
                .create_exclusive_with(
                    profile,
                    "a/other",
                    &CreateOptions {
                        capabilities: no_xdev,
                        ..CreateOptions::default()
                    },
                )
                .unwrap_err();
            assert_eq!(create.kind(), ErrorKind::UnsupportedCapability);
            assert!(!ws.root.join("a/other").exists());
        }

        // Name validation precedes capability selection (F7).
        let dotdot = root
            .open_read(Profile::NoLinks, "a/../a/file", 16)
            .unwrap_err();
        assert_eq!(dotdot.kind(), ErrorKind::InvalidName);
        let empty = root.read_dir(Profile::NoLinks, "", 16).unwrap_err();
        assert_eq!(empty.kind(), ErrorKind::InvalidName);
    }

    #[test]
    fn read_dir_refuses_entry_bound_above_maximum() {
        let ws = TempWorkspace::new("entry-bound");
        fs::create_dir_all(ws.root.join("a")).unwrap();
        let root = Root::open(&ws.root).unwrap();
        let err = root
            .read_dir(Profile::Containment, "missing", MAX_READ_DIR_ENTRIES + 1)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidName);
        let err = root
            .read_dir(Profile::Containment, "missing", usize::MAX)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidName);
        assert!(root
            .read_dir(Profile::Containment, "a", MAX_READ_DIR_ENTRIES)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn validate_byte_bound_accepts_schema_range_only() {
        assert!(validate_byte_bound(0).is_ok());
        assert!(validate_byte_bound(MAX_READ_BYTES).is_ok());
        assert_eq!(
            validate_byte_bound(MAX_READ_BYTES + 1).unwrap_err().kind(),
            ErrorKind::InvalidName
        );
        assert_eq!(
            validate_byte_bound(u64::MAX).unwrap_err().kind(),
            ErrorKind::InvalidName
        );
    }

    #[test]
    fn open_read_refuses_byte_bound_above_maximum_before_resolution() {
        let ws = TempWorkspace::new("byte-bound");
        fs::write(ws.root.join("f"), b"data").unwrap();
        let root = Root::open(&ws.root).unwrap();
        for name in ["missing", "f"] {
            let err = root
                .open_read(Profile::Containment, name, MAX_READ_BYTES + 1)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidName, "{name}");
        }
        assert_eq!(
            root.open_read(Profile::Containment, "f", MAX_READ_BYTES)
                .unwrap(),
            b"data"
        );
    }

    #[test]
    fn same_object_compares_live_handles_not_cached_identity() {
        let ws = TempWorkspace::new("live-identity");
        fs::write(ws.root.join("a"), b"a").unwrap();
        fs::write(ws.root.join("b"), b"b").unwrap();
        let root = Root::open(&ws.root).unwrap();
        let (_, a1) = root
            .open_read_with(Profile::Containment, "a", &ReadOptions::new(8))
            .unwrap();
        let (_, mut a2) = root
            .open_read_with(Profile::Containment, "a", &ReadOptions::new(8))
            .unwrap();
        let (_, b) = root
            .open_read_with(Profile::Containment, "b", &ReadOptions::new(8))
            .unwrap();
        assert!(same_object(&a1, &a2).unwrap());
        assert!(!same_object(&a2, &b).unwrap());

        let acquired = a2.identity();
        *a2.as_file_mut() = File::open(ws.root.join("b")).unwrap();

        // Acquisition-time identity is unchanged; comparison follows the live handle.
        assert_eq!(a2.identity(), acquired);
        assert_eq!(a2.identity(), a1.identity());
        assert!(!same_object(&a1, &a2).unwrap());
        assert!(same_object(&a2, &b).unwrap());
    }
}
