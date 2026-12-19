// SPDX-License-Identifier: MIT OR Apache-2.0

//! Windows (`windows-sys` / `NtCreateFile`) implementation of held-root operations.
//!
//! # Sequences
//!
//! - **Root acquisition (`open_root`).** The root spelling is sanitized first
//!   (`invalid_name`), then capability selection runs. Before any open, Win32
//!   device-namespace spellings (`\\.\…`, `\??\…`, and `\\?\…` other than a
//!   drive or `UNC` form), UNC `pipe`, `mailslot` and `IPC$` shares, and names
//!   that Win32 maps into the device namespace (for example `NUL`) are refused.
//!   An admitted spelling is made absolute with `GetFullPathNameW` (the Win32
//!   normalisation `CreateFileW` applies) and converted to a `\??\` NT path,
//!   which is opened with `NtCreateFile(FILE_DIRECTORY_FILE |
//!   FILE_OPEN_REPARSE_POINT)`, least directory access, a non-inheritable handle
//!   and a `SecurityIdentification` quality of service. On
//!   `STATUS_NOT_A_DIRECTORY` the leaf is classified with an attribute-only
//!   `FILE_OPEN_REPARSE_POINT` open. `GetFileType` and `FileAttributeTagInfo`
//!   are checked before the handle is used.
//! - **Intermediate components.** Each is opened relative to the held parent
//!   with `NtCreateFile(FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT)`. On
//!   `STATUS_NOT_A_DIRECTORY` the component is classified with an
//!   attribute-only (`FILE_READ_ATTRIBUTES | SYNCHRONIZE`)
//!   `FILE_OPEN_REPARSE_POINT` open, so a non-directory never receives a
//!   data-access open.
//! - **`..` steps** pop the held handle stack and never open `..` by name (NT
//!   relative opens do not interpret `.` or `..`). Under `stable_tree` every
//!   pushed handle was opened relative to the handle below it, including after
//!   a followed symlink, so the stack is the physical ancestry. `..` at the
//!   held root is an escape.
//! - **Read leaf.** `NtCreateFile(FILE_NON_DIRECTORY_FILE |
//!   FILE_OPEN_REPARSE_POINT)`; on `STATUS_FILE_IS_A_DIRECTORY` the leaf is
//!   classified with an attribute-only open, so a directory symlink at the leaf
//!   is still followed under containment before its target type is checked.
//! - **Exclusive create.** `NtCreateFile(FILE_CREATE | FILE_NON_DIRECTORY_FILE |
//!   FILE_OPEN_REPARSE_POINT)` in the held parent; see
//!   [`classify_create_failure`] for the outcome classification.
//! - **Directory listing.** `GetFileInformationByHandleEx(FileIdBothDirectoryInfo)`;
//!   the `max_entries` bound is applied while enumerating, and entries are never
//!   opened.
//!
//! # Mappings
//!
//! | Observation | Result |
//! | ----------- | ------ |
//! | Root leaf is an `IO_REPARSE_TAG_SYMLINK` reparse point | `policy_denied` / `link_refused` |
//! | Root leaf is any other reparse point (junction, cloud, …) | `policy_denied` / `reparse_refused` |
//! | Root in the device namespace, a pipe/mailslot/`IPC$` share, a non-disk handle or `FILE_ATTRIBUTE_DEVICE` | `policy_denied` / `special_file` |
//! | Non-directory at the root or an intermediate position | `wrong_type` |
//! | Non-symlink reparse point during resolution | `policy_denied` / `reparse_refused` |
//! | Any reparse point, symlinks included, during resolution under `no-links/v0` | `policy_denied` / `reparse_refused` |
//! | Non-disk handle or `FILE_ATTRIBUTE_DEVICE` during resolution | `policy_denied` / `special_file` |
//! | Symlink target without `SYMLINK_FLAG_RELATIVE`, rooted, or drive-qualified | `policy_denied` / `escape` |
//! | Listed entry with `FILE_ATTRIBUTE_REPARSE_POINT` | `symlink` if `EaSize` (the reparse tag) is `IO_REPARSE_TAG_SYMLINK`, else `reparse_point` |
//! | Listed entry with `FILE_ATTRIBUTE_DEVICE` | `other` |
//!
//! **Symlink target separators (deviation from F3).** F3 makes a backslash in a
//! link target `invalid_name`. Windows stores relative symlink targets with `\`
//! as its native separator (`CreateSymbolicLinkW` and `mklink` write
//! `..\b\file`), so this backend translates `\` to `/` before F3 admission.
//! NTFS names cannot contain `\` or `/`, so the translation cannot alias a name
//! character. Consequence: the backslash rule never fires for a Windows link
//! target, and a target mixing `\` and `/` is admitted as if every separator
//! were `/`. Every other F3 rule (rooted, drive and device refusal before
//! separator checks, colon, empty components, portable aliases) still applies.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Read;
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::rc::Rc;

use fsprims_core::{
    admitted_components, validate_observed_entry_name, AdversaryLevel, BackendId, Capabilities,
    CapabilityCell, DirEntry, DirListing, EnforcementMode, EntryMetadata, Error, ErrorKind,
    FileKind, Lookup, Mtime, ObjectId, ObservationPoint, Operation, PolicyReason, Profile,
    RequestCapabilities, Result, Stat, WalkDescent, WalkEntry,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ID_BOTH_DIR_INFO;

use crate::fstype::{FsType, Guarantee};
use crate::{
    next_generation, CreateOptions, HeldFile, LookupOptions, OpenRegularOptions, ReadDirOptions,
    ReadOptions, RootOptions, Walk, WalkOptions,
};

const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const SYMLINK_FLAG_RELATIVE: u32 = 0x1;

const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_OBJECT_PATH_INVALID: i32 = 0xC000_0039_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_OBJECT_PATH_SYNTAX_BAD: i32 = 0xC000_003B_u32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const STATUS_NAME_TOO_LONG: i32 = 0xC000_0106_u32 as i32;
const STATUS_STOPPED_ON_SYMLINK: i32 = 0x8000_002D_u32 as i32;
const STATUS_IO_REPARSE_TAG_NOT_HANDLED: i32 = 0xC000_0279_u32 as i32;

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;
const QUESTION: u16 = b'?' as u16;

/// `kernel_mechanism` for each reported operation; each names the sequence actually run.
const MECHANISM_OPEN_ROOT: &str = "device-namespace and pipe spellings refused before open; \
     GetFullPathNameW to \\??\\ NT path; NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT, \
     SecurityIdentification QoS); GetFileType + FileAttributeTagInfo";
const MECHANISM_OPEN_READ: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack; \
     leaf NtCreateFile(FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT); FileAttributeTagInfo";
const MECHANISM_OPEN_REGULAR: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack; \
     leaf NtCreateFile(FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT); FileAttributeTagInfo; \
     no read";
const MECHANISM_LOOKUP: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) parent stack; final \
     NtCreateFile(FILE_READ_ATTRIBUTES, FILE_OPEN_REPARSE_POINT) from the held parent; \
     FileIdInfo, FileBasicInfo; closed";
const MECHANISM_CREATE: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack; \
     leaf NtCreateFile(FILE_CREATE|FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT)";
const MECHANISM_READ_DIR: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack; \
     FileIdBothDirectoryInfo, reparse tag from EaSize; metadata: per-entry \
     NtCreateFile(FILE_READ_ATTRIBUTES, FILE_OPEN_REPARSE_POINT) + FileIdInfo, FileBasicInfo";
const MECHANISM_WALK: &str =
    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack; each descended dir \
     opened the same way from its parent's held handle; FileIdBothDirectoryInfo, reparse tag from EaSize";
const MECHANISM_STAT: &str =
    "GetFileInformationByHandleEx(FileIdInfo, FileStandardInfo, FileBasicInfo) on the held handle";
const MECHANISM_SAME_OBJECT: &str =
    "FileIdInfo (volume serial, 128-bit file id) captured from held handles";

/// Words in the directory enumeration buffer (16 KiB, 8-byte aligned).
const DIR_BUFFER_WORDS: usize = 2048;

#[derive(Debug)]
pub(crate) struct OsRoot {
    handle: OwnedHandle,
    /// Read only where the type allows identity: `FileIdInfo` may be
    /// unavailable on a type that refuses it.
    identity: Option<ObjectId>,
    /// The root volume's type. Resolution cannot leave the root volume:
    /// containment refuses mount-point reparse points and no-links refuses
    /// every reparse point, so this type governs every operation.
    fstype: FsType,
    lifetime_generation: u64,
}

#[derive(Debug)]
pub(crate) struct OsHeldFile {
    file: File,
    /// Read at acquisition only where the type allows identity.
    identity: Option<ObjectId>,
    kind: FileKind,
    fstype: FsType,
}

impl OsHeldFile {
    pub(crate) fn into_file(self) -> File {
        self.file
    }

    pub(crate) fn as_file(&self) -> &File {
        &self.file
    }

    pub(crate) fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub(crate) fn identity(&self) -> Result<ObjectId> {
        self.fstype.require(Guarantee::Identity)?;
        self.identity.ok_or(IDENTITY_NOT_READ)
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        // `as_file_mut` can replace the file, so a live query classifies the
        // live handle rather than reusing the type recorded at acquisition.
        classify(&self.file).require(Guarantee::Identity)?;
        let id = ffi::file_id(&self.file)?;
        let byte_length = if self.kind == FileKind::RegularFile {
            Some(ffi::file_size(&self.file)?)
        } else {
            None
        };
        Ok(Stat {
            kind: self.kind,
            identity: id,
            byte_length,
            mtime: Mtime::from_windows_ticks(ffi::last_write_time(&self.file)?),
        })
    }
}

impl OsRoot {
    pub(crate) fn open(path: &Path, opts: &RootOptions) -> Result<Self> {
        // F7: lexical validation of the root spelling precedes capability selection.
        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let trimmed = sanitize_windows_root_wide(&raw_wide)?;

        check_request_capabilities(opts.capabilities)?;

        // Device-namespace and pipe spellings are refused here, before any open.
        let nt_path = root_nt_path(&trimmed)?;
        let handle = open_root_handle(&nt_path)?;

        let fstype = classify(&handle);
        if opts.expected_identity.is_some() {
            // An expected-identity open is refused where identity is.
            fstype.require(Guarantee::Identity)?;
        }
        let identity = if fstype.allows(Guarantee::Identity) {
            Some(ffi::file_id(&handle)?)
        } else {
            None
        };
        if let (Some(expected), Some(identity)) = (&opts.expected_identity, &identity) {
            if expected != identity {
                return Err(Error::policy_denied(
                    PolicyReason::IdentityMismatch,
                    "opened root identity did not match expected_identity",
                ));
            }
        }

        Ok(Self {
            handle,
            identity,
            fstype,
            lifetime_generation: next_generation(),
        })
    }

    pub(crate) fn identity(&self) -> Result<ObjectId> {
        self.fstype.require(Guarantee::Identity)?;
        self.identity.ok_or(IDENTITY_NOT_READ)
    }

    pub(crate) fn lifetime_generation(&self) -> u64 {
        self.lifetime_generation
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        self.fstype.require(Guarantee::Identity)?;
        let id = ffi::file_id(&self.handle)?;
        Ok(Stat {
            kind: FileKind::Directory,
            identity: id,
            byte_length: None,
            mtime: Mtime::from_windows_ticks(ffi::last_write_time(&self.handle)?),
        })
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        let mut cells = Vec::new();
        for &profile in crate::SUPPORTED_PROFILES {
            for &(operation, obs, mechanism) in &[
                (
                    Operation::OpenRoot,
                    ObservationPoint::RootOpen,
                    MECHANISM_OPEN_ROOT,
                ),
                (
                    Operation::OpenRead,
                    ObservationPoint::FinalOpen,
                    MECHANISM_OPEN_READ,
                ),
                (
                    Operation::OpenRegular,
                    ObservationPoint::FinalOpen,
                    MECHANISM_OPEN_REGULAR,
                ),
                (
                    Operation::Lookup,
                    ObservationPoint::FinalObservation,
                    MECHANISM_LOOKUP,
                ),
                (
                    Operation::CreateExclusive,
                    ObservationPoint::ParentAdmission,
                    MECHANISM_CREATE,
                ),
                (
                    Operation::ReadDir,
                    ObservationPoint::DirectoryEnumeration,
                    MECHANISM_READ_DIR,
                ),
                (
                    Operation::Stat,
                    ObservationPoint::HeldHandleStat,
                    MECHANISM_STAT,
                ),
                (
                    Operation::SameObject,
                    ObservationPoint::IdentityComparison,
                    MECHANISM_SAME_OBJECT,
                ),
                (
                    Operation::Walk,
                    ObservationPoint::DirectoryEnumeration,
                    MECHANISM_WALK,
                ),
            ] {
                // A cell is a claim: none for an operation this root's
                // filesystem type refuses.
                let allowed = self.fstype.allows(Guarantee::Resolve)
                    && match operation {
                        Operation::CreateExclusive => self.fstype.allows(Guarantee::Create),
                        Operation::Stat
                        | Operation::SameObject
                        | Operation::OpenRegular
                        | Operation::Lookup => self.fstype.allows(Guarantee::Identity),
                        Operation::Walk => self.fstype.allows(Guarantee::Walk),
                        _ => true,
                    };
                if !allowed {
                    continue;
                }
                cells.push(CapabilityCell {
                    os: "windows".to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    filesystem: self.fstype.name().to_owned(),
                    backend: BackendId::WindowsNtCreateFileWalk,
                    operation,
                    profile,
                    observation_point: obs,
                    adversary_level: AdversaryLevel::StableTree,
                    enforcement: EnforcementMode::ManualStepwise,
                    kernel_mechanism: mechanism.to_owned(),
                    evidence_refs: vec!["evidence:ddr-0001-capprobe".to_owned()],
                    no_xdev: false,
                    read_dir_entry_metadata: operation == Operation::ReadDir
                        && self.fstype.allows(Guarantee::Identity),
                });
            }
        }
        Capabilities {
            profiles: crate::SUPPORTED_PROFILES.to_vec(),
            no_xdev_supported: false,
            filesystem: self.fstype.name().to_owned(),
            cells,
        }
    }

    fn check_traversal_capabilities(
        &self,
        profile: Profile,
        enabled: &[Profile],
        caps: RequestCapabilities,
    ) -> Result<()> {
        crate::select_profile(profile, enabled)?;
        check_request_capabilities(caps)
    }

    fn walk_stack(&self) -> Result<Vec<OwnedHandle>> {
        self.fstype.require(Guarantee::Resolve)?;
        let root_dup = self
            .handle
            .try_clone()
            .map_err(|_| Error::new(ErrorKind::Io, "failed to duplicate root handle"))?;
        Ok(vec![root_dup])
    }

    /// The identity of a handle on the root volume, read only where the type
    /// allows identity.
    fn identity_of(&self, h: &impl std::os::windows::io::AsRawHandle) -> Result<Option<ObjectId>> {
        if self.fstype.allows(Guarantee::Identity) {
            Ok(Some(ffi::file_id(h)?))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn open_read(
        &self,
        profile: Profile,
        name: &str,
        opts: &ReadOptions,
        enabled: &[Profile],
    ) -> Result<(Vec<u8>, HeldFile)> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        crate::validate_byte_bound(opts.max_bytes)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        let (h, _) = self.open_regular_leaf(components, profile, opts.max_symlink_hops)?;
        let id = self.identity_of(&h)?;
        let mut file = File::from(h);
        let bytes = read_bounded(&mut file, opts.max_bytes)?;
        let held = HeldFile::new(OsHeldFile {
            file,
            identity: id,
            kind: FileKind::RegularFile,
            fstype: self.fstype.clone(),
        });
        Ok((bytes, held))
    }

    /// `open_regular`: the `open_read` leaf sequence with no read, plus the
    /// identity of the held parent handle the leaf was opened from. The root
    /// volume's type governs every object reached, so identity is required
    /// of it before resolution.
    pub(crate) fn open_regular(
        &self,
        profile: Profile,
        name: &str,
        opts: &OpenRegularOptions,
        enabled: &[Profile],
    ) -> Result<(OsHeldFile, ObjectId)> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        self.fstype.require(Guarantee::Identity)?;
        let (h, parent_identity) =
            self.open_regular_leaf(components, profile, opts.max_symlink_hops)?;
        let identity = ffi::file_id(&h)?;
        let held = OsHeldFile {
            file: File::from(h),
            identity: Some(identity),
            kind: FileKind::RegularFile,
            fstype: self.fstype.clone(),
        };
        Ok((held, parent_identity))
    }

    /// Resolve `components` and open the final regular file
    /// (`FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT`, type-checked on
    /// the handle). Nothing is read. Returns the handle and the identity of
    /// the held parent it was opened from (read only where identity is allowed;
    /// otherwise the root's placeholder is never exposed: callers that need
    /// it require identity first).
    fn open_regular_leaf(
        &self,
        components: Vec<&str>,
        profile: Profile,
        max_hops: u8,
    ) -> Result<(OwnedHandle, ObjectId)> {
        let mut stack = self.walk_stack()?;
        let mut pending: VecDeque<String> = components
            .into_iter()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        let mut hops: u8 = 0;

        while let Some(component) = pending.pop_front() {
            if !pending.is_empty() || component == "." || component == ".." {
                step_directory(
                    &mut stack,
                    &mut pending,
                    &component,
                    profile,
                    &mut hops,
                    max_hops,
                )?;
                if pending.is_empty() {
                    return Err(Error::new(
                        ErrorKind::WrongType,
                        "resolved object is a directory, not a regular file",
                    ));
                }
                continue;
            }

            let current_dir = stack.last().expect("root handle stays on stack");
            let observed = match ffi::nt_open(
                current_dir,
                &component,
                ffi::READ_ACCESS,
                ffi::DISP_OPEN,
                ffi::OPT_NON_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
            ) {
                Ok(h) => observe(h)?,
                Err(STATUS_FILE_IS_A_DIRECTORY) => {
                    // A directory, or a directory-flagged reparse point (a directory
                    // symlink is followed before its target type is checked).
                    match observe(classify_open(current_dir, &component)?)? {
                        Observed::NonDirectory(_) => Observed::Directory(None),
                        other => other,
                    }
                }
                Err(st) => return Err(map_ntstatus(st)),
            };
            match observed {
                Observed::NonDirectory(h) => {
                    let parent_identity = if self.fstype.allows(Guarantee::Identity) {
                        ffi::file_id(current_dir)?
                    } else {
                        // Unused: open_read does not report it, and
                        // open_regular refuses this type before resolving.
                        ObjectId::Windows {
                            volume_serial: 0,
                            file_id_128: [0; 16],
                        }
                    };
                    return Ok((h, parent_identity));
                }
                Observed::Symlink(h) => {
                    follow_symlink(&h, profile, &mut pending, &mut hops, max_hops)?;
                }
                Observed::Directory(_) => {
                    return Err(Error::new(
                        ErrorKind::WrongType,
                        "expected regular file, found directory",
                    ));
                }
                Observed::OtherReparse => return Err(reparse_refused()),
                Observed::Special => return Err(special_file()),
            }
        }

        Err(Error::new(
            ErrorKind::WrongType,
            "resolved object is a directory, not a regular file",
        ))
    }

    /// `lookup`: resolve every component but the last like `read_dir`, then
    /// open the last relative to the held parent with `FILE_OPEN_REPARSE_POINT`
    /// and attribute-only access, query it, and close it.
    pub(crate) fn lookup(
        &self,
        profile: Profile,
        name: &str,
        opts: &LookupOptions,
        enabled: &[Profile],
    ) -> Result<Lookup> {
        let components = admitted_components(name, profile, false)?;
        let (leaf, parent_parts) = components
            .split_last()
            .expect("admitted_components never returns an empty slice");
        if *leaf == "." || *leaf == ".." {
            return Err(Error::new(
                ErrorKind::InvalidName,
                "lookup refuses a final dot or dot-dot component",
            ));
        }
        validate_hop_budget(opts.max_symlink_hops)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        self.fstype.require(Guarantee::Identity)?;

        let mut stack = self.walk_stack()?;
        let mut pending: VecDeque<String> = parent_parts.iter().map(|s| (*s).to_owned()).collect();
        let mut hops: u8 = 0;
        while let Some(component) = pending.pop_front() {
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                &mut hops,
                opts.max_symlink_hops,
            )?;
        }
        let parent = stack.last().expect("root handle stays on stack");
        let parent_identity = ffi::file_id(parent)?;
        let h = classify_open_exact(parent, leaf)?;
        let meta = observe_metadata(&h)?;
        if profile == Profile::NoLinks
            && matches!(meta.kind, FileKind::Symlink | FileKind::ReparsePoint)
        {
            // Under no-links/v0 every reparse point is refused as reparse_refused.
            return Err(reparse_refused());
        }
        Ok(Lookup {
            kind: meta.kind,
            identity: meta.identity,
            mtime: meta.mtime,
            byte_length: meta.byte_length,
            parent_identity,
        })
    }

    pub(crate) fn create_exclusive(
        &self,
        profile: Profile,
        name: &str,
        opts: &CreateOptions,
        enabled: &[Profile],
    ) -> Result<HeldFile> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let (leaf, parent_parts) = components
            .split_last()
            .expect("admitted_components never returns an empty slice");

        let mut stack = self.walk_stack()?;
        let mut pending: VecDeque<String> = parent_parts.iter().map(|s| (*s).to_owned()).collect();
        let mut hops: u8 = 0;

        while let Some(component) = pending.pop_front() {
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                &mut hops,
                opts.max_symlink_hops,
            )?;
        }

        if *leaf == "." || *leaf == ".." {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "dot or dot-dot entry already exists",
            ));
        }

        let parent_dir = stack.last().expect("root handle stays on stack");
        self.fstype.require(Guarantee::Create)?;
        let h = match ffi::nt_open(
            parent_dir,
            leaf,
            ffi::WRITE_ACCESS,
            ffi::DISP_CREATE,
            ffi::OPT_NON_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        ) {
            Ok(h) => h,
            Err(st) => return Err(classify_create_failure(st, || probe_leaf(parent_dir, leaf))),
        };

        let id = self.identity_of(&h).map_err(|_| {
            Error::new(
                ErrorKind::UnknownMutationOutcome,
                "file was created but post-create FileIdInfo query failed",
            )
        })?;
        Ok(HeldFile::new(OsHeldFile {
            file: File::from(h),
            identity: id,
            kind: FileKind::RegularFile,
            fstype: self.fstype.clone(),
        }))
    }

    pub(crate) fn read_dir(
        &self,
        profile: Profile,
        name: &str,
        opts: &ReadDirOptions,
        enabled: &[Profile],
    ) -> Result<DirListing> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        crate::validate_entry_bound(opts.max_entries)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        if opts.wants_directory_identity() {
            self.fstype.require(Guarantee::Identity)?;
        }

        let mut stack = self.walk_stack()?;
        let mut pending: VecDeque<String> = components
            .into_iter()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        let mut hops: u8 = 0;

        while let Some(component) = pending.pop_front() {
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                &mut hops,
                opts.max_symlink_hops,
            )?;
        }

        let target_dir = stack.last().expect("root handle stays on stack");
        let scan_handle = ffi::nt_open(
            target_dir,
            "",
            ffi::DIR_ACCESS,
            ffi::DISP_OPEN,
            ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        )
        .map_err(map_ntstatus)?;
        // The identity of the handle that is enumerated, read before
        // enumeration and compared with the expectation there.
        let directory_identity = if opts.wants_directory_identity() {
            let id = ffi::file_id(&scan_handle)?;
            if let Some(expected) = &opts.expected_directory_identity {
                if *expected != id {
                    return Err(Error::policy_denied(
                        PolicyReason::IdentityMismatch,
                        "listed directory identity did not match expected_directory_identity",
                    ));
                }
            }
            Some(id)
        } else {
            None
        };

        let mut entries = Vec::new();
        for_each_dir_entry(&scan_handle, |name, kind, listed_id| {
            if entries.len() >= opts.max_entries {
                return Err(Error::new(
                    ErrorKind::BoundExceeded,
                    "directory entry count exceeds max_entries",
                ));
            }
            // Entry identity is never taken from the listing: each entry is
            // opened attribute-only with FILE_OPEN_REPARSE_POINT relative to
            // the held directory and queried as `stat` would query it.
            let (kind, metadata) = if opts.metadata {
                let h = classify_open_exact(target_dir, &name).map_err(|e| {
                    if e.kind() == ErrorKind::NotFound {
                        Error::new(
                            ErrorKind::Io,
                            "a listed entry vanished before its metadata was read",
                        )
                    } else {
                        e
                    }
                })?;
                let meta = observe_metadata(&h)?;
                // The listing's file id is a consistency check, never the
                // identity reported.
                if !enumerated_id_consistent(listed_id, &meta.identity) {
                    return Err(Error::new(
                        ErrorKind::Io,
                        "a listed entry changed before its metadata was read",
                    ));
                }
                (
                    meta.kind,
                    Some(EntryMetadata {
                        identity: meta.identity,
                        mtime: meta.mtime,
                        byte_length: meta.byte_length,
                    }),
                )
            } else {
                (kind, None)
            };
            entries.push(DirEntry {
                name,
                kind,
                metadata,
            });
            Ok(())
        })?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(DirListing {
            entries,
            directory_identity,
        })
    }

    pub(crate) fn walk(
        &self,
        profile: Profile,
        name: &str,
        opts: &WalkOptions,
        enabled: &[Profile],
    ) -> Result<Walk> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        crate::validate_walk_bounds(opts.max_entries, opts.max_depth)?;
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let mut stack = self.walk_stack()?;
        self.fstype.require(Guarantee::Walk)?;
        // Physical names of the directories on the stack above the root.
        let mut resolved: Vec<String> = Vec::new();
        let mut pending: VecDeque<String> = components
            .into_iter()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        let mut hops: u8 = 0;
        while let Some(component) = pending.pop_front() {
            let before = stack.len();
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                &mut hops,
                opts.max_symlink_hops,
            )?;
            match stack.len().cmp(&before) {
                std::cmp::Ordering::Greater => {
                    // Report the stored spelling, not the requested one: on a
                    // case-insensitive directory, or through a short name,
                    // they differ.
                    let n = stack.len();
                    resolved.push(stored_spelling(&stack[n - 2], &stack[n - 1], &component)?);
                }
                std::cmp::Ordering::Less => {
                    resolved.pop();
                }
                std::cmp::Ordering::Equal => {}
            }
        }
        let start = stack.pop().expect("root handle stays on stack");
        drop(stack);

        // The root's volume type covers the walk: another volume is reached
        // only through a mount-point reparse point, which is reported and
        // never traversed.
        let mut entries: Vec<WalkEntry> = Vec::new();
        let mut depth_pruned = false;
        let mut work: Vec<WalkDir> = vec![WalkDir {
            parent: None,
            handle: Some(start),
            path: resolved.clone(),
            depth: 0,
        }];
        while let Some(item) = work.pop() {
            let dir = match item.handle {
                Some(h) => h,
                None => {
                    let parent = item.parent.as_ref().expect("a child keeps its parent");
                    let leaf = item.path.last().expect("a child has a name");
                    open_walk_child(parent, leaf, profile)
                        .map_err(|e| e.with_observed_path(item.path.clone()))?
                }
            };
            let dir = Rc::new(dir);
            let scan = ffi::nt_open(
                &dir,
                "",
                ffi::DIR_ACCESS,
                ffi::DISP_OPEN,
                ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
            )
            .map_err(|st| map_ntstatus(st).with_observed_path(item.path.clone()))?;
            let depth = item.depth + 1;
            for_each_dir_entry(&scan, |entry_name, kind, _| {
                if entries.len() >= opts.max_entries {
                    return Err(Error::new(
                        ErrorKind::BoundExceeded,
                        "walk entry count exceeds max_entries",
                    ));
                }
                let mut path = item.path.clone();
                path.push(entry_name);
                let descent = if kind != FileKind::Directory {
                    WalkDescent::NotApplicable
                } else if depth < opts.max_depth {
                    // A directory that must be descended needs an admissible
                    // name: it is never resolved through another spelling.
                    let leaf = path.last().expect("just pushed");
                    if admitted_components(leaf, Profile::NoLinks, false)
                        .map(|c| c.len() != 1)
                        .unwrap_or(true)
                    {
                        return Err(Error::new(
                            ErrorKind::InvalidName,
                            "a directory that must be descended has an inadmissible name",
                        )
                        .with_observed_path(path));
                    }
                    work.push(WalkDir {
                        parent: Some(Rc::clone(&dir)),
                        handle: None,
                        path: path.clone(),
                        depth,
                    });
                    WalkDescent::Descended
                } else {
                    depth_pruned = true;
                    WalkDescent::NotDescendedDepthLimit
                };
                entries.push(WalkEntry {
                    observed_path: path,
                    kind,
                    depth,
                    descent,
                });
                Ok(())
            })
            .map_err(|e| {
                // An enumeration fault names the directory being listed; a
                // descent refusal above already names its entry.
                if e.observed_path().is_some() {
                    e
                } else {
                    e.with_observed_path(item.path.clone())
                }
            })?;
        }
        entries.sort();
        Ok(Walk {
            resolved_path: resolved,
            entries,
            depth_pruned,
        })
    }
}

/// A directory the walk will enumerate: the start directory (already held),
/// or a child to open relative to its parent's held handle.
struct WalkDir {
    parent: Option<Rc<OwnedHandle>>,
    handle: Option<OwnedHandle>,
    path: Vec<String>,
    depth: u32,
}

/// Open a directory observed during a walk for descent: directory-only and
/// without following a reparse point, relative to its parent's held handle.
/// Whatever it is by now decides the refusal.
fn open_walk_child(parent: &OwnedHandle, name: &str, profile: Profile) -> Result<OwnedHandle> {
    #[cfg(test)]
    walk_fault::before_open(name);
    let observed = match ffi::nt_open(
        parent,
        name,
        ffi::DIR_ACCESS,
        ffi::DISP_OPEN,
        ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => observe(h)?,
        Err(STATUS_NOT_A_DIRECTORY) => match observe(classify_open(parent, name)?)? {
            Observed::Directory(_) => {
                return Err(Error::new(
                    ErrorKind::WrongType,
                    "directory changed type during walk",
                ));
            }
            other => other,
        },
        Err(st) => return Err(map_ntstatus(st)),
    };
    match observed {
        Observed::Directory(Some(h)) => Ok(h),
        Observed::Directory(None) => Err(Error::new(
            ErrorKind::Io,
            "directory observed without a traversal handle",
        )),
        // Under no-links/v0 every reparse point is refused as reparse_refused.
        Observed::Symlink(_) if profile == Profile::NoLinks => Err(reparse_refused()),
        Observed::Symlink(_) => Err(Error::policy_denied(
            PolicyReason::LinkRefused,
            "symbolic link refused",
        )),
        Observed::OtherReparse => Err(reparse_refused()),
        Observed::Special => Err(special_file()),
        Observed::NonDirectory(_) => Err(Error::new(ErrorKind::WrongType, "expected directory")),
    }
}

#[cfg(test)]
pub(crate) mod walk_fault {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` before every walk descent open on this thread.
    pub(crate) fn arm(hook: impl FnMut(&str) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn disarm() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn before_open(name: &str) {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook(name);
            }
        });
    }
}

/// Refuse request capabilities this backend cannot enforce, before acting (F5).
fn check_request_capabilities(caps: RequestCapabilities) -> Result<()> {
    if caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
        return Err(Error::new(
            ErrorKind::UnsupportedCapability,
            "concurrent_rename_resistant is not supported by the manual walker",
        ));
    }
    if caps.no_xdev {
        // Volume-serial equality is a device check, not a mount check, so this
        // backend has no mount-boundary control and refuses `no_xdev` even if a
        // Unix cell is qualified.
        let detail = if crate::NO_XDEV_QUALIFIED {
            "mount-boundary no_xdev has no Windows control"
        } else {
            "mount-boundary no_xdev is not qualified in this release"
        };
        return Err(Error::new(ErrorKind::UnsupportedCapability, detail));
    }
    Ok(())
}

fn validate_hop_budget(max_hops: u8) -> Result<()> {
    if (1..=fsprims_core::MAX_SYMLINK_HOPS).contains(&max_hops) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidName,
            "max_symlink_hops must be between 1 and 40",
        ))
    }
}

fn read_bounded(file: &mut File, max_bytes: u64) -> Result<Vec<u8>> {
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| Error::new(ErrorKind::Io, "failed reading regular file"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(Error::new(
            ErrorKind::BoundExceeded,
            "regular file length exceeds max_bytes",
        ));
    }
    Ok(buf)
}

fn reparse_refused() -> Error {
    Error::policy_denied(
        PolicyReason::ReparseRefused,
        "Windows reparse point refused",
    )
}

fn special_file() -> Error {
    Error::policy_denied(PolicyReason::SpecialFile, "special file refused")
}

/// An object classified from a handle opened with `FILE_OPEN_REPARSE_POINT`.
enum Observed {
    /// A directory. `None` when observed only through an attribute-only open.
    Directory(Option<OwnedHandle>),
    /// A non-directory, non-reparse disk object.
    NonDirectory(OwnedHandle),
    /// An `IO_REPARSE_TAG_SYMLINK` reparse point (the link itself).
    Symlink(OwnedHandle),
    /// Any other reparse tag.
    OtherReparse,
    /// A non-disk handle or a device.
    Special,
}

/// Classify an opened object by `GetFileType` and `FileAttributeTagInfo`, before use.
fn observe(h: OwnedHandle) -> Result<Observed> {
    if !ffi::is_disk_handle(&h) {
        return Ok(Observed::Special);
    }
    let (attrs, tag) = ffi::tag_info(&h)?;
    if (attrs & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(if tag == IO_REPARSE_TAG_SYMLINK {
            Observed::Symlink(h)
        } else {
            Observed::OtherReparse
        });
    }
    if (attrs & ffi::ATTRIBUTE_DEVICE) != 0 {
        return Ok(Observed::Special);
    }
    if (attrs & ffi::ATTRIBUTE_DIRECTORY) != 0 {
        Ok(Observed::Directory(Some(h)))
    } else {
        Ok(Observed::NonDirectory(h))
    }
}

/// Metadata read from a `FILE_OPEN_REPARSE_POINT` handle, as `stat` reports it.
struct HandleMetadata {
    kind: FileKind,
    identity: ObjectId,
    mtime: Mtime,
    byte_length: Option<u64>,
}

/// Kind, identity (`FileIdInfo`), `mtime` (`FileBasicInfo.LastWriteTime`)
/// and, for a regular file, size of the object `h` names itself.
fn observe_metadata(h: &OwnedHandle) -> Result<HandleMetadata> {
    let kind = if ffi::is_disk_handle(h) {
        let (attrs, tag) = ffi::tag_info(h)?;
        if (attrs & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
            if tag == IO_REPARSE_TAG_SYMLINK {
                FileKind::Symlink
            } else {
                FileKind::ReparsePoint
            }
        } else if (attrs & ffi::ATTRIBUTE_DEVICE) != 0 {
            FileKind::Other
        } else if (attrs & ffi::ATTRIBUTE_DIRECTORY) != 0 {
            FileKind::Directory
        } else {
            FileKind::RegularFile
        }
    } else {
        FileKind::Other
    };
    let byte_length = if kind == FileKind::RegularFile {
        Some(ffi::file_size(h)?)
    } else {
        None
    };
    Ok(HandleMetadata {
        kind,
        identity: ffi::file_id(h)?,
        mtime: Mtime::from_windows_ticks(ffi::last_write_time(h)?),
        byte_length,
    })
}

/// Attribute-only, no-follow open used to classify an object a typed open refused.
///
/// `FILE_READ_ATTRIBUTES | SYNCHRONIZE` carries no data access, so it neither
/// waits on oplocks nor conflicts with share modes.
fn classify_open(parent: &OwnedHandle, name: &str) -> Result<OwnedHandle> {
    ffi::nt_open(
        parent,
        name,
        ffi::READ_ATTRIBUTES,
        ffi::DISP_OPEN,
        ffi::OPT_OPEN_REPARSE_POINT,
    )
    .map_err(map_ntstatus)
}

/// [`classify_open`] without `OBJ_CASE_INSENSITIVE`: the observation open of
/// `lookup` and metadata `read_dir`. This does not guarantee an exact-name
/// match: on a default Windows host (`obcaseinsensitive` = 1) the object
/// manager folds case regardless. For metadata `read_dir`, the comparison of
/// the observed identity with the enumeration's file id is what detects a
/// different object.
fn classify_open_exact(parent: &OwnedHandle, name: &str) -> Result<OwnedHandle> {
    ffi::nt_open_exact(
        parent,
        name,
        ffi::READ_ATTRIBUTES,
        ffi::DISP_OPEN,
        ffi::OPT_OPEN_REPARSE_POINT,
    )
    .map_err(map_ntstatus)
}

/// Refusal for an identity the type allows but that was not read; unreachable
/// while the type is fixed for the handle's life.
const IDENTITY_NOT_READ: Error = Error::new(ErrorKind::Io, "object identity was not read");

/// The filesystem type of the volume holding `h`, with locality, read from
/// the handle. A failed query is refused as `unknown`.
fn classify(h: &impl std::os::windows::io::AsRawHandle) -> FsType {
    match (ffi::fs_name(h), ffi::is_remote_volume(h)) {
        (Ok(name), Ok(remote)) => FsType::from_windows(&name, remote),
        _ => FsType::unknown(),
    }
}

fn step_directory(
    stack: &mut Vec<OwnedHandle>,
    pending: &mut VecDeque<String>,
    component: &str,
    profile: Profile,
    hops: &mut u8,
    max_hops: u8,
) -> Result<()> {
    if component == "." {
        return Ok(());
    }
    if component == ".." {
        // The held stack is the physical ancestry under `stable_tree`: every entry
        // was opened relative to the one below it. `..` pops it rather than
        // opening `..` by name, which NT relative opens do not interpret.
        if stack.len() <= 1 {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "dot-dot step escapes held root",
            ));
        }
        stack.pop();
        return Ok(());
    }

    let current_dir = stack.last().expect("root handle stays on stack");
    let observed = match ffi::nt_open(
        current_dir,
        component,
        ffi::DIR_ACCESS,
        ffi::DISP_OPEN,
        ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => observe(h)?,
        Err(STATUS_NOT_A_DIRECTORY) => match observe(classify_open(current_dir, component)?)? {
            // The directory-only open refused it; report conservatively.
            Observed::Directory(_) => {
                return Err(Error::new(
                    ErrorKind::WrongType,
                    "component changed type during resolution",
                ));
            }
            other => other,
        },
        Err(st) => return Err(map_ntstatus(st)),
    };

    match observed {
        Observed::Directory(Some(h)) => {
            stack.push(h);
            Ok(())
        }
        Observed::Directory(None) => Err(Error::new(
            ErrorKind::Io,
            "directory observed without a traversal handle",
        )),
        Observed::Symlink(h) => follow_symlink(&h, profile, pending, hops, max_hops),
        Observed::OtherReparse => Err(reparse_refused()),
        Observed::Special => Err(special_file()),
        Observed::NonDirectory(_) => Err(Error::new(
            ErrorKind::WrongType,
            "expected directory, found regular file",
        )),
    }
}

fn follow_symlink(
    handle: &OwnedHandle,
    profile: Profile,
    pending: &mut VecDeque<String>,
    hops: &mut u8,
    max_hops: u8,
) -> Result<()> {
    if profile == Profile::NoLinks {
        // Under no-links/v0 every reparse point is refused as reparse_refused,
        // symbolic links included.
        return Err(reparse_refused());
    }
    if *hops >= max_hops {
        return Err(Error::policy_denied(
            PolicyReason::HopLimit,
            "symlink hop limit exceeded",
        ));
    }
    *hops += 1;

    let raw_buf = ffi::get_reparse_point(handle)?;
    let (is_relative, target_u16) = decode_symlink_reparse_buffer(&raw_buf)?;
    let target_raw = String::from_utf16(&target_u16).map_err(|_| {
        Error::new(
            ErrorKind::InvalidName,
            "ill-formed UTF-16 in symlink target",
        )
    })?;
    if !is_relative
        || target_raw.starts_with('\\')
        || target_raw.starts_with('/')
        || (target_raw.len() >= 2
            && target_raw.as_bytes()[0].is_ascii_alphabetic()
            && target_raw.as_bytes()[1] == b':')
    {
        return Err(Error::policy_denied(
            PolicyReason::Escape,
            "non-relative Windows symlink target refused",
        ));
    }
    // Documented deviation from F3 (module docs): `\` is the native separator in
    // Windows symlink targets and is translated to `/` before F1/F3 admission.
    let normalized = target_raw.replace('\\', "/");
    let target_parts = admitted_components(&normalized, profile, true)?;
    for part in target_parts.into_iter().rev() {
        pending.push_front(part.to_owned());
    }
    Ok(())
}

/// Whether the final entry of a failed exclusive create is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafState {
    Absent,
    Present,
    Unknown,
}

/// Probe the leaf after a failed create, without following or mutating it.
fn probe_leaf(parent: &OwnedHandle, leaf: &str) -> LeafState {
    match ffi::nt_open(
        parent,
        leaf,
        ffi::READ_ATTRIBUTES,
        ffi::DISP_OPEN,
        ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(_) => LeafState::Present,
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => LeafState::Absent,
        Err(_) => LeafState::Unknown,
    }
}

/// Classify a failed `NtCreateFile(FILE_CREATE)` (F4 `unknown_mutation_outcome`).
///
/// Statuses the I/O manager or filesystem returns before any entry is created
/// stay definite and are not probed:
///
/// - `STATUS_OBJECT_NAME_COLLISION`: `already_exists` (the existing entry, even a
///   dangling link, is not followed or mutated);
/// - `STATUS_FILE_IS_A_DIRECTORY`: `already_exists`. `FILE_NON_DIRECTORY_FILE`
///   makes NTFS report an existing directory-attributed entry (a directory, a
///   directory symlink or a junction) this way instead of as a collision; the
///   leaf is a single name in the held parent, so the status means that entry
///   holds the name and nothing was created (F4: any existing final entry);
/// - not-found statuses: `not_found`;
/// - `STATUS_DELETE_PENDING`: `io_error`; the name may still be held by an
///   entry awaiting deletion, so `not_found` would misreport it;
/// - `STATUS_ACCESS_DENIED` (the parent `FILE_ADD_FILE` check precedes
///   creation), name and path syntax statuses, `STATUS_INVALID_PARAMETER`, and
///   type mismatches: their usual mapping. A filesystem filter that denies
///   after the entry was made is not distinguished; such a denial is reported
///   as a definite `io_error`.
///
/// Any other failure happened after the create was issued and may follow a
/// creation (for example a filter failing the create after the filesystem made
/// the entry). The leaf is then probed with an attribute-only
/// `FILE_OPEN_REPARSE_POINT` open: absent means nothing was created and the
/// failure is a definite `io_error`; present or unknown yields
/// `unknown_mutation_outcome`. The caller must not retry blindly.
fn classify_create_failure(status: i32, probe: impl FnOnce() -> LeafState) -> Error {
    match status {
        STATUS_OBJECT_NAME_COLLISION | STATUS_FILE_IS_A_DIRECTORY => {
            Error::new(ErrorKind::AlreadyExists, "target entry already exists")
        }
        STATUS_DELETE_PENDING => Error::new(
            ErrorKind::Io,
            "target name is held by an entry pending deletion",
        ),
        STATUS_OBJECT_NAME_NOT_FOUND
        | STATUS_OBJECT_PATH_NOT_FOUND
        | STATUS_ACCESS_DENIED
        | STATUS_OBJECT_NAME_INVALID
        | STATUS_OBJECT_PATH_INVALID
        | STATUS_OBJECT_PATH_SYNTAX_BAD
        | STATUS_NAME_TOO_LONG
        | STATUS_INVALID_PARAMETER
        | STATUS_NOT_A_DIRECTORY => map_ntstatus(status),
        _ => match probe() {
            LeafState::Absent => map_ntstatus(status),
            LeafState::Present | LeafState::Unknown => Error::new(
                ErrorKind::UnknownMutationOutcome,
                "create failed and whether the entry was created is unknown",
            ),
        },
    }
}

/// Classify a listed entry from its attributes and `EaSize`, without opening it.
///
/// For entries with `FILE_ATTRIBUTE_REPARSE_POINT`, `EaSize` holds the reparse
/// tag (MS-FSCC `FileIdBothDirectoryInformation`).
fn classify_dir_entry(attributes: u32, ea_size: u32) -> FileKind {
    if (attributes & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
        if ea_size == IO_REPARSE_TAG_SYMLINK {
            FileKind::Symlink
        } else {
            FileKind::ReparsePoint
        }
    } else if (attributes & ffi::ATTRIBUTE_DEVICE) != 0 {
        FileKind::Other
    } else if (attributes & ffi::ATTRIBUTE_DIRECTORY) != 0 {
        FileKind::Directory
    } else {
        FileKind::RegularFile
    }
}

/// The stored spelling of the directory `child`, just opened from `parent`
/// by `requested`: the leaf of the held handle's normalized name (long name,
/// stored case), accepted when that name, opened from `parent` without
/// following a reparse point, is the child (`FileIdInfo`); a name that is
/// another object, or is absent, gives `io_error`. Where the filesystem does
/// not report a normalized name, or the check cannot read both identities,
/// the parent's listing supplies the entry whose file id is the child's,
/// preferring the requested name; with no usable file id, the requested
/// spelling is kept only when the listing holds exactly that name. A parent
/// that cannot be listed, or a listing that cannot verify the name, refuses
/// the walk with `unsupported_capability`; a child missing from its parent's
/// listing gives `io_error`.
fn stored_spelling(parent: &OwnedHandle, child: &OwnedHandle, requested: &str) -> Result<String> {
    let not_in_parent = || {
        Error::new(
            ErrorKind::Io,
            "a resolved directory is not in its parent's listing",
        )
    };
    if let Ok(leaf) = ffi::normalized_name_leaf(child) {
        let name = String::from_utf16(&leaf).map_err(|_| {
            Error::new(
                ErrorKind::InvalidName,
                "ill-formed UTF-16 stored name for a resolved directory",
            )
        })?;
        validate_observed_entry_name(&name)?;
        match leaf_names_child(parent, child, &name) {
            Some(true) => return Ok(name),
            Some(false) => return Err(not_in_parent()),
            None => {}
        }
    }
    let unverifiable = || {
        Error::new(
            ErrorKind::UnsupportedCapability,
            "the stored spelling of a resolved directory cannot be verified",
        )
    };
    let scan = match ffi::nt_open(
        parent,
        "",
        ffi::DIR_ACCESS,
        ffi::DISP_OPEN,
        ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(scan) => scan,
        Err(STATUS_ACCESS_DENIED) => return Err(unverifiable()),
        Err(status) => return Err(map_ntstatus(status)),
    };
    // The listing's 64-bit file id names the child only where the held
    // handle's 128-bit id is a zero-extended 64-bit one.
    let want = ffi::file_id(child).ok().and_then(|id| short_file_id(&id));
    let mut exact = false;
    let mut matched: Option<String> = None;
    for_each_dir_entry(&scan, |name, _, file_id| {
        match want {
            Some(want) if file_id == want => {
                if name == requested {
                    exact = true;
                } else if matched.is_none() {
                    matched = Some(name);
                }
            }
            Some(_) => {}
            None => exact |= name == requested,
        }
        Ok(())
    })?;
    if exact {
        return Ok(requested.to_owned());
    }
    match (want, matched) {
        (Some(_), Some(name)) => Ok(name),
        (Some(_), None) => Err(not_in_parent()),
        (None, _) => Err(unverifiable()),
    }
}

/// Whether `name`, opened from `parent` with an attribute-only,
/// `FILE_OPEN_REPARSE_POINT` open, is `child` (`FileIdInfo`). A name absent
/// from `parent` is not the child; `None` when the name could not be opened
/// otherwise or an identity could not be read.
fn leaf_names_child(parent: &OwnedHandle, child: &OwnedHandle, name: &str) -> Option<bool> {
    match ffi::nt_open(
        parent,
        name,
        ffi::READ_ATTRIBUTES,
        ffi::DISP_OPEN,
        ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => match (ffi::file_id(&h), ffi::file_id(child)) {
            (Ok(got), Ok(want)) => Some(got == want),
            _ => None,
        },
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => Some(false),
        Err(_) => None,
    }
}

/// Whether the 64-bit file id a directory listing reported for an entry
/// agrees with the identity read from a handle opened on it. A listing id of
/// zero, or an identity with no 64-bit form, is not compared.
fn enumerated_id_consistent(listed: u64, id: &ObjectId) -> bool {
    short_file_id(id).is_none_or(|short| listed == 0 || listed == short)
}

/// The 64-bit file id a directory listing reports for `id`: its low eight
/// bytes, when the upper eight are zero and the id is not zero.
fn short_file_id(id: &ObjectId) -> Option<u64> {
    let ObjectId::Windows { file_id_128, .. } = id else {
        return None;
    };
    let (low, high) = file_id_128.split_at(8);
    if high.iter().any(|&b| b != 0) {
        return None;
    }
    let low = u64::from_le_bytes(low.try_into().ok()?);
    (low != 0).then_some(low)
}

/// Enumerate `scan`, calling `visit` with each entry's name, kind and 64-bit
/// file id (`.` and `..` excluded). The first error, from the query or from
/// `visit`, stops it.
fn for_each_dir_entry(
    scan: &OwnedHandle,
    mut visit: impl FnMut(String, FileKind, u64) -> Result<()>,
) -> Result<()> {
    let mut words = vec![0u64; DIR_BUFFER_WORDS];
    let mut restart = true;
    while ffi::query_directory_batch(scan, &mut words, restart)? {
        restart = false;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let mut cursor = Some(0usize);
        while let Some(offset) = cursor {
            let record = decode_dir_record(&bytes, offset)?;
            cursor = record.next_offset;
            if record.name == [DOT] || record.name == [DOT, DOT] {
                continue;
            }
            let name = String::from_utf16(&record.name).map_err(|_| {
                Error::new(
                    ErrorKind::InvalidName,
                    "ill-formed UTF-16 directory entry name",
                )
            })?;
            validate_observed_entry_name(&name)?;
            visit(
                name,
                classify_dir_entry(record.attributes, record.ea_size),
                record.file_id,
            )?;
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct DirRecord {
    attributes: u32,
    ea_size: u32,
    file_id: u64,
    name: Vec<u16>,
    next_offset: Option<usize>,
}

fn ne_u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        b.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn ne_u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        b.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Decode one `FILE_ID_BOTH_DIR_INFO` record from a byte copy of the query buffer.
fn decode_dir_record(bytes: &[u8], offset: usize) -> Result<DirRecord> {
    let malformed = || Error::new(ErrorKind::Io, "malformed directory record");
    let align = std::mem::align_of::<FILE_ID_BOTH_DIR_INFO>();
    if !offset.is_multiple_of(align) {
        return Err(malformed());
    }
    let field = |name_off: usize| offset.checked_add(name_off).ok_or_else(malformed);
    let header_end = field(offset_of!(FILE_ID_BOTH_DIR_INFO, FileName))?;
    if header_end > bytes.len() {
        return Err(malformed());
    }
    let next_entry = ne_u32_at(
        bytes,
        field(offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset))?,
    )
    .ok_or_else(malformed)? as usize;
    let attributes = ne_u32_at(
        bytes,
        field(offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes))?,
    )
    .ok_or_else(malformed)?;
    let name_bytes = ne_u32_at(
        bytes,
        field(offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength))?,
    )
    .ok_or_else(malformed)? as usize;
    let ea_size = ne_u32_at(bytes, field(offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize))?)
        .ok_or_else(malformed)?;
    let file_id = ne_u64_at(bytes, field(offset_of!(FILE_ID_BOTH_DIR_INFO, FileId))?)
        .ok_or_else(malformed)?;

    let (record_bound, next_offset) = if next_entry == 0 {
        (bytes.len(), None)
    } else {
        let next_off = offset.checked_add(next_entry).ok_or_else(malformed)?;
        if next_off > bytes.len() || !next_off.is_multiple_of(align) {
            return Err(malformed());
        }
        (next_off, Some(next_off))
    };

    if !name_bytes.is_multiple_of(2) {
        return Err(malformed());
    }
    let name_end = header_end.checked_add(name_bytes).ok_or_else(malformed)?;
    if name_end > record_bound {
        return Err(malformed());
    }
    let name = bytes[header_end..name_end]
        .chunks_exact(2)
        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
        .collect();
    Ok(DirRecord {
        attributes,
        ea_size,
        file_id,
        name,
        next_offset,
    })
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn decode_symlink_reparse_buffer(b: &[u8]) -> Result<(bool, Vec<u16>)> {
    let (Some(tag), Some(data_len)) = (u32_at(b, 0), u16_at(b, 4)) else {
        return Err(Error::new(ErrorKind::Io, "short reparse buffer"));
    };
    if tag != IO_REPARSE_TAG_SYMLINK {
        return Err(Error::policy_denied(
            PolicyReason::ReparseRefused,
            "non-symlink reparse point refused",
        ));
    }
    let Some(total_end) = 8usize.checked_add(data_len as usize) else {
        return Err(Error::new(ErrorKind::Io, "invalid reparse data length"));
    };
    if total_end > b.len() {
        return Err(Error::new(ErrorKind::Io, "truncated reparse data"));
    }
    let b = &b[..total_end];
    let (Some(so), Some(sl), Some(flags)) = (u16_at(b, 8), u16_at(b, 10), u32_at(b, 16)) else {
        return Err(Error::new(ErrorKind::Io, "short symlink reparse header"));
    };
    if sl == 0 || sl % 2 != 0 || so % 2 != 0 {
        return Err(Error::new(
            ErrorKind::Io,
            "unaligned or empty symlink substitute name",
        ));
    }
    let Some(sub_start) = 20usize.checked_add(so as usize) else {
        return Err(Error::new(ErrorKind::Io, "substitute offset overflow"));
    };
    let Some(sub_end) = sub_start.checked_add(sl as usize) else {
        return Err(Error::new(ErrorKind::Io, "substitute length overflow"));
    };
    let Some(sub_bytes) = b.get(sub_start..sub_end) else {
        return Err(Error::new(ErrorKind::Io, "substitute name out of bounds"));
    };
    let sub: Vec<u16> = sub_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let is_rel = (flags & SYMLINK_FLAG_RELATIVE) != 0;
    Ok((is_rel, sub))
}

fn sanitize_windows_root_wide(wide: &[u16]) -> Result<Vec<u16>> {
    if wide.is_empty() || wide.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "root path must not be empty or contain NUL",
        ));
    }
    let is_sep = |c: u16| c == BACKSLASH || c == SLASH;
    let mut end = wide.len();
    while end > 1 && is_sep(wide[end - 1]) {
        if end == 3 && wide[1] == COLON {
            break;
        }
        end -= 1;
    }
    let trimmed = &wide[..end];
    let space = b' ' as u16;
    if trimmed != [DOT] && trimmed.last().is_some_and(|&ch| ch == DOT || ch == space) {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "root path must not end with dot/dot-dot segments or trailing dots/spaces",
        ));
    }
    Ok(trimmed.to_vec())
}

fn root_namespace_refused() -> Error {
    Error::policy_denied(
        PolicyReason::SpecialFile,
        "root path is not a disk directory spelling",
    )
}

fn ascii_eq_ignore_case(wide: &[u16], ascii: &str) -> bool {
    wide.len() == ascii.len()
        && wide
            .iter()
            .zip(ascii.bytes())
            .all(|(&w, a)| u8::try_from(w).is_ok_and(|b| b.eq_ignore_ascii_case(&a)))
}

/// `X:` with an ASCII drive letter.
fn is_drive_prefix(p: &[u16]) -> bool {
    p.len() >= 2 && u8::try_from(p[0]).is_ok_and(|b| b.is_ascii_alphabetic()) && p[1] == COLON
}

/// Validate a UNC tail `server\share[\...]` (after the leading `\\` or `\\?\UNC\`).
///
/// Refuses a missing server or share, a `.`/`?` server (the device namespace),
/// and the `pipe`, `mailslot` and `IPC$` shares, which name IPC objects rather
/// than disk directories.
fn check_unc_tail(tail: &[u16]) -> Result<()> {
    let mut parts = tail.split(|&c| c == BACKSLASH);
    let server = parts.next().unwrap_or(&[]);
    let share = parts.next().unwrap_or(&[]);
    if server.is_empty() || share.is_empty() || server == [DOT] || server == [QUESTION] {
        return Err(root_namespace_refused());
    }
    if ["pipe", "mailslot", "IPC$"]
        .iter()
        .any(|ipc| ascii_eq_ignore_case(share, ipc))
    {
        return Err(root_namespace_refused());
    }
    Ok(())
}

fn prefixed(prefix: &str, rest: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = prefix.encode_utf16().collect();
    out.extend_from_slice(rest);
    out
}

/// Map a verbatim or device-namespace spelling, if `p` is one.
///
/// Only the verbatim drive (`\\?\X:\…`) and verbatim UNC (`\\?\UNC\server\share…`)
/// forms are admitted; they map to `\??\` unchanged, as Win32 does. Every other
/// spelling whose first four units are `\\.\`, `\\?\` or `\??\` (with either
/// separator) is in the Win32 device namespace and is refused.
fn verbatim_nt_path(p: &[u16]) -> Result<Option<Vec<u16>>> {
    if p.len() < 4 {
        return Ok(None);
    }
    let sep = |c: u16| c == BACKSLASH || c == SLASH;
    let device_lead = sep(p[0]) && sep(p[1]) && (p[2] == DOT || p[2] == QUESTION) && sep(p[3]);
    let nt_lead = sep(p[0]) && p[1] == QUESTION && p[2] == QUESTION && sep(p[3]);
    if !device_lead && !nt_lead {
        return Ok(None);
    }
    let verbatim = p[..4] == [BACKSLASH, BACKSLASH, QUESTION, BACKSLASH];
    if !verbatim {
        return Err(root_namespace_refused());
    }
    let rest = &p[4..];
    if is_drive_prefix(rest) {
        if rest.len() == 2 {
            // `\\?\X:` would name the volume device; admit its root directory.
            let mut nt = prefixed("\\??\\", rest);
            nt.push(BACKSLASH);
            return Ok(Some(nt));
        }
        if rest[2] == BACKSLASH {
            return Ok(Some(prefixed("\\??\\", rest)));
        }
        return Err(root_namespace_refused());
    }
    if rest.len() > 4 && ascii_eq_ignore_case(&rest[..3], "UNC") && rest[3] == BACKSLASH {
        check_unc_tail(&rest[4..])?;
        return Ok(Some(prefixed("\\??\\", rest)));
    }
    Err(root_namespace_refused())
}

/// Convert a `GetFullPathNameW` result to an NT path, admitting only a drive
/// directory (`X:\…`) or a UNC share (`\\server\share…`).
///
/// Anything else, notably `\\.\NUL` for a reserved device name, is refused.
fn nt_path_from_full(full: &[u16]) -> Result<Vec<u16>> {
    if is_drive_prefix(full) && full.get(2) == Some(&BACKSLASH) {
        return Ok(prefixed("\\??\\", full));
    }
    if full.len() > 2 && full[0] == BACKSLASH && full[1] == BACKSLASH {
        let tail = &full[2..];
        check_unc_tail(tail)?;
        return Ok(prefixed("\\??\\UNC\\", tail));
    }
    Err(root_namespace_refused())
}

/// Map a sanitized Win32 root spelling to an NT path, refusing device-namespace
/// and IPC spellings before anything is opened.
fn root_nt_path(trimmed: &[u16]) -> Result<Vec<u16>> {
    if let Some(nt) = verbatim_nt_path(trimmed)? {
        return Ok(nt);
    }
    let mut nul_terminated = trimmed.to_vec();
    nul_terminated.push(0);
    let full = ffi::full_path_name(&nul_terminated)?;
    // The normalised form can land in the device namespace (`NUL` → `\\.\NUL`).
    if verbatim_nt_path(&full)?.is_some() {
        return Err(root_namespace_refused());
    }
    nt_path_from_full(&full)
}

/// Open the root directory itself (F2) and classify a refused open.
fn open_root_handle(nt_path: &[u16]) -> Result<OwnedHandle> {
    let map_root_status = |st: i32| match st {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => {
            Error::new(ErrorKind::NotFound, "root directory not found")
        }
        other => map_ntstatus(other),
    };
    let observed = match ffi::nt_create(
        None,
        nt_path,
        ffi::DIR_ACCESS,
        ffi::DISP_OPEN,
        ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => observe(h)?,
        Err(STATUS_NOT_A_DIRECTORY) => {
            let h = ffi::nt_create(
                None,
                nt_path,
                ffi::READ_ATTRIBUTES,
                ffi::DISP_OPEN,
                ffi::OPT_OPEN_REPARSE_POINT,
            )
            .map_err(map_root_status)?;
            match observe(h)? {
                Observed::Directory(_) => {
                    return Err(Error::new(
                        ErrorKind::WrongType,
                        "root path changed type during admission",
                    ));
                }
                other => other,
            }
        }
        Err(st) => return Err(map_root_status(st)),
    };
    match observed {
        Observed::Directory(Some(h)) => Ok(h),
        Observed::Directory(None) => Err(Error::new(
            ErrorKind::Io,
            "root directory observed without a handle",
        )),
        Observed::Symlink(_) => Err(Error::policy_denied(
            PolicyReason::LinkRefused,
            "root path is a symbolic link",
        )),
        Observed::OtherReparse => Err(Error::policy_denied(
            PolicyReason::ReparseRefused,
            "root path is a reparse point",
        )),
        Observed::Special => Err(Error::policy_denied(
            PolicyReason::SpecialFile,
            "root path does not name a disk directory",
        )),
        Observed::NonDirectory(_) => Err(Error::new(
            ErrorKind::WrongType,
            "root path is not a directory",
        )),
    }
}

fn map_ntstatus(status: i32) -> Error {
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_DELETE_PENDING => {
            Error::new(ErrorKind::NotFound, "entry not found")
        }
        STATUS_OBJECT_NAME_COLLISION => {
            Error::new(ErrorKind::AlreadyExists, "entry already exists")
        }
        STATUS_NOT_A_DIRECTORY | STATUS_FILE_IS_A_DIRECTORY => {
            Error::new(ErrorKind::WrongType, "object type does not match operation")
        }
        STATUS_STOPPED_ON_SYMLINK => {
            Error::policy_denied(PolicyReason::LinkRefused, "symbolic link refused")
        }
        STATUS_IO_REPARSE_TAG_NOT_HANDLED => {
            Error::policy_denied(PolicyReason::ReparseRefused, "reparse point refused")
        }
        _ => Error::new(ErrorKind::Io, "operating-system I/O failure"),
    }
}

#[allow(unsafe_code)]
mod ffi {
    use std::ffi::c_void;
    use std::mem::{size_of, size_of_val, zeroed};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};

    use fsprims_core::{Error, ErrorKind, ObjectId, Result};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FileFsDeviceInformation, NtCreateFile, NtQueryVolumeInformationFile, FILE_CREATE,
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE, NTSTATUS,
        OBJ_CASE_INSENSITIVE, UNICODE_STRING,
    };
    use windows_sys::Win32::Security::{SecurityIdentification, SECURITY_QUALITY_OF_SERVICE};
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, FileBasicInfo, FileIdBothDirectoryInfo,
        FileIdBothDirectoryRestartInfo, FileIdInfo, FileNormalizedNameInfo, FileStandardInfo,
        GetFileInformationByHandleEx, GetFileType, GetFullPathNameW, GetVolumeInformationByHandleW,
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_ID_128, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE,
        FILE_TYPE_DISK, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};

    /// Least access for a held or traversed directory: list, traverse, attributes.
    pub(super) const DIR_ACCESS: u32 =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub(super) const READ_ATTRIBUTES: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub(super) const READ_ACCESS: u32 = FILE_GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub(super) const WRITE_ACCESS: u32 = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    pub(super) const ATTRIBUTE_REPARSE_POINT: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
    pub(super) const ATTRIBUTE_DIRECTORY: u32 = FILE_ATTRIBUTE_DIRECTORY;
    pub(super) const ATTRIBUTE_DEVICE: u32 = FILE_ATTRIBUTE_DEVICE;
    pub(super) const DISP_OPEN: u32 = FILE_OPEN;
    pub(super) const DISP_CREATE: u32 = FILE_CREATE;
    pub(super) const OPT_DIRECTORY: u32 = FILE_DIRECTORY_FILE;
    pub(super) const OPT_NON_DIRECTORY: u32 = FILE_NON_DIRECTORY_FILE;
    pub(super) const OPT_OPEN_REPARSE_POINT: u32 = FILE_OPEN_REPARSE_POINT;

    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
    const STATUS_OBJECT_NAME_INVALID: NTSTATUS = 0xC000_0033_u32 as i32;

    fn raw(h: &impl AsRawHandle) -> HANDLE {
        h.as_raw_handle() as HANDLE
    }

    /// `NtCreateFile` of `name` (UTF-16, no NUL), relative to `root` when given.
    ///
    /// The handle is non-inheritable (`OBJ_INHERIT` is omitted) and the open
    /// carries a `SecurityIdentification` quality of service, so an IPC server
    /// reached by mistake cannot impersonate the caller.
    pub(super) fn nt_create(
        root: Option<&OwnedHandle>,
        name: &[u16],
        access: u32,
        disposition: u32,
        options: u32,
    ) -> std::result::Result<OwnedHandle, NTSTATUS> {
        nt_create_attributes(
            root,
            name,
            access,
            disposition,
            options,
            OBJ_CASE_INSENSITIVE,
        )
    }

    /// [`nt_create`] with the given `OBJECT_ATTRIBUTES` flags.
    fn nt_create_attributes(
        root: Option<&OwnedHandle>,
        name: &[u16],
        access: u32,
        disposition: u32,
        options: u32,
        attributes: u32,
    ) -> std::result::Result<OwnedHandle, NTSTATUS> {
        let bytes = name
            .len()
            .checked_mul(2)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(STATUS_OBJECT_NAME_INVALID)?;
        let us = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: if name.is_empty() {
                null_mut()
            } else {
                name.as_ptr().cast_mut()
            },
        };
        let sqos = SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
            ImpersonationLevel: SecurityIdentification,
            ContextTrackingMode: 0,
            EffectiveOnly: true,
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root.map_or(null_mut(), raw),
            ObjectName: &us,
            Attributes: attributes,
            SecurityDescriptor: null(),
            SecurityQualityOfService: &sqos,
        };
        let mut iosb = IO_STATUS_BLOCK {
            Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
            Information: 0,
        };
        let mut out: HANDLE = null_mut();
        // SAFETY: `out`, `oa`, `us`, `sqos` and `iosb` are live stack locals for the
        // call and `us.Buffer` points into `name` for `bytes` bytes; `root`, when
        // present, is a valid open handle; no EA buffer is passed.
        let status = unsafe {
            NtCreateFile(
                &mut out,
                access,
                &oa,
                &mut iosb,
                null(),
                FILE_ATTRIBUTE_NORMAL,
                SHARE_ALL,
                disposition,
                options | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if status < 0 {
            return Err(status);
        }
        // SAFETY: on a non-negative status `NtCreateFile` stored a newly opened
        // handle in `out` that nothing else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(out as _) })
    }

    /// Parent-relative `NtCreateFile` of a single UTF-8 component.
    pub(super) fn nt_open(
        parent: &OwnedHandle,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> std::result::Result<OwnedHandle, NTSTATUS> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        nt_create(Some(parent), &wide, access, disposition, options)
    }

    /// [`nt_open`] without `OBJ_CASE_INSENSITIVE`, for observation opens of
    /// an enumerated or requested name. The open does not request a
    /// case-insensitive match, but the name may still match case-insensitively:
    /// on a default Windows host (`obcaseinsensitive` = 1) the object manager
    /// folds case regardless, as does a case-insensitive directory.
    pub(super) fn nt_open_exact(
        parent: &OwnedHandle,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> std::result::Result<OwnedHandle, NTSTATUS> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        nt_create_attributes(Some(parent), &wide, access, disposition, options, 0)
    }

    /// `GetFullPathNameW` of a NUL-terminated spelling, without the trailing NUL.
    pub(super) fn full_path_name(nul_terminated: &[u16]) -> Result<Vec<u16>> {
        let failed = || Error::new(ErrorKind::Io, "failed to resolve root path");
        if nul_terminated.last() != Some(&0) {
            return Err(failed());
        }
        let mut capacity: u32 = 512;
        // The current directory can change between calls; retry a bounded number of times.
        for _ in 0..3 {
            let mut buf = vec![0u16; capacity as usize];
            // SAFETY: `nul_terminated` is NUL-terminated and `buf` is writable for
            // `capacity` units; the file-part out-parameter is null.
            let needed = unsafe {
                GetFullPathNameW(
                    nul_terminated.as_ptr(),
                    capacity,
                    buf.as_mut_ptr(),
                    null_mut(),
                )
            };
            if needed == 0 {
                return Err(failed());
            }
            if needed < capacity {
                buf.truncate(needed as usize);
                return Ok(buf);
            }
            capacity = needed;
        }
        Err(failed())
    }

    pub(super) fn is_disk_handle(h: &impl AsRawHandle) -> bool {
        // SAFETY: `h` is a valid open handle for the duration of the call.
        let file_type = unsafe { GetFileType(raw(h)) };
        file_type == FILE_TYPE_DISK
    }

    pub(super) fn tag_info(h: &impl AsRawHandle) -> Result<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO {
            FileAttributes: 0,
            ReparseTag: 0,
        };
        // SAFETY: `info` is a writable `FILE_ATTRIBUTE_TAG_INFO` of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileAttributeTagInfo,
                (&raw mut info).cast::<c_void>(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::new(
                ErrorKind::Io,
                "FileAttributeTagInfo query failed",
            ));
        }
        Ok((info.FileAttributes, info.ReparseTag))
    }

    pub(super) fn file_id(h: &impl AsRawHandle) -> Result<ObjectId> {
        let mut info = FILE_ID_INFO {
            VolumeSerialNumber: 0,
            FileId: FILE_ID_128 {
                Identifier: [0; 16],
            },
        };
        // SAFETY: `info` is a writable `FILE_ID_INFO` of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileIdInfo,
                (&raw mut info).cast::<c_void>(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::new(ErrorKind::Io, "FileIdInfo query failed"));
        }
        Ok(ObjectId::Windows {
            volume_serial: info.VolumeSerialNumber,
            file_id_128: info.FileId.Identifier,
        })
    }

    /// The last component of the handle's normalized name
    /// (`FileNormalizedNameInfo`: long names, stored case).
    pub(super) fn normalized_name_leaf(h: &impl AsRawHandle) -> Result<Vec<u16>> {
        let failed = || Error::new(ErrorKind::Io, "FileNormalizedNameInfo query failed");
        // A u32-aligned buffer for FILE_NAME_INFO plus a 32767-unit name.
        let mut words = vec![0u32; 1 + 32_768 / 2 + 1];
        let bytes = u32::try_from(words.len() * 4).map_err(|_| failed())?;
        // SAFETY: `words` is writable for `bytes` bytes and aligned for
        // `FILE_NAME_INFO`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileNormalizedNameInfo,
                words.as_mut_ptr().cast::<c_void>(),
                bytes,
            )
        };
        if ok == 0 {
            return Err(failed());
        }
        let name_bytes = words[0] as usize;
        let units: Vec<u16> = words[1..]
            .iter()
            .flat_map(|w| {
                let b = w.to_ne_bytes();
                [
                    u16::from_ne_bytes([b[0], b[1]]),
                    u16::from_ne_bytes([b[2], b[3]]),
                ]
            })
            .collect();
        if !name_bytes.is_multiple_of(2) || name_bytes / 2 > units.len() {
            return Err(failed());
        }
        let name = &units[..name_bytes / 2];
        let leaf = match name.iter().rposition(|&u| u == u16::from(b'\\')) {
            Some(i) => &name[i + 1..],
            None => name,
        };
        if leaf.is_empty() {
            return Err(failed());
        }
        Ok(leaf.to_vec())
    }

    pub(super) fn file_size(h: &impl AsRawHandle) -> Result<u64> {
        // SAFETY: `FILE_STANDARD_INFO` is plain data; all-zero is a valid value.
        let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
        // SAFETY: `standard` is a writable `FILE_STANDARD_INFO` of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileStandardInfo,
                (&raw mut standard).cast::<c_void>(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::new(ErrorKind::Io, "FileStandardInfo query failed"));
        }
        u64::try_from(standard.EndOfFile)
            .map_err(|_| Error::new(ErrorKind::Io, "negative EndOfFile from FileStandardInfo"))
    }

    /// `FileBasicInfo.LastWriteTime`: signed 100 ns ticks since 1601-01-01.
    pub(super) fn last_write_time(h: &impl AsRawHandle) -> Result<i64> {
        // SAFETY: `FILE_BASIC_INFO` is plain data; all-zero is a valid value.
        let mut basic: FILE_BASIC_INFO = unsafe { zeroed() };
        // SAFETY: `basic` is a writable `FILE_BASIC_INFO` of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileBasicInfo,
                (&raw mut basic).cast::<c_void>(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::new(ErrorKind::Io, "FileBasicInfo query failed"));
        }
        Ok(basic.LastWriteTime)
    }

    pub(super) fn fs_name(h: &impl AsRawHandle) -> Result<String> {
        let mut name = [0u16; 64];
        // SAFETY: `name` is writable for its stated capacity; optional out-params are null.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                raw(h),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::new(
                ErrorKind::Io,
                "GetVolumeInformationByHandleW failed",
            ));
        }
        let len = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        Ok(String::from_utf16_lossy(&name[..len]))
    }

    /// Whether the volume holding `h` is remote: the device reports
    /// `FILE_REMOTE_DEVICE` (or its VSMB form), or its device type is a
    /// network or DFS type.
    pub(super) fn is_remote_volume(h: &impl AsRawHandle) -> Result<bool> {
        /// `FILE_FS_DEVICE_INFORMATION`.
        #[repr(C)]
        struct DeviceInfo {
            device_type: u32,
            characteristics: u32,
        }
        const FILE_REMOTE_DEVICE: u32 = 0x10;
        const FILE_REMOTE_DEVICE_VSMB: u32 = 0x8_0000;
        /// `FILE_DEVICE_DFS`, `_NETWORK`, `_NETWORK_FILE_SYSTEM`,
        /// `_NETWORK_REDIRECTOR`, `_DFS_FILE_SYSTEM`, `_DFS_VOLUME`.
        const NETWORK_DEVICE_TYPES: [u32; 6] = [0x06, 0x12, 0x14, 0x28, 0x35, 0x36];

        let mut info = DeviceInfo {
            device_type: 0,
            characteristics: 0,
        };
        // SAFETY: `info` is a live, writable `FILE_FS_DEVICE_INFORMATION` of
        // the stated size; the status block is a live local.
        let status = unsafe {
            let mut iosb: IO_STATUS_BLOCK = zeroed();
            NtQueryVolumeInformationFile(
                raw(h),
                &mut iosb,
                (&raw mut info).cast::<c_void>(),
                size_of::<DeviceInfo>() as u32,
                FileFsDeviceInformation,
            )
        };
        if status < 0 {
            return Err(Error::new(
                ErrorKind::Io,
                "NtQueryVolumeInformationFile(FileFsDeviceInformation) failed",
            ));
        }
        Ok(
            info.characteristics & (FILE_REMOTE_DEVICE | FILE_REMOTE_DEVICE_VSMB) != 0
                || NETWORK_DEVICE_TYPES.contains(&info.device_type),
        )
    }

    pub(super) fn get_reparse_point(h: &impl AsRawHandle) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        let mut returned = 0u32;
        // SAFETY: `buf` is writable for `buf.len()` bytes; `returned` is a live
        // local; the call is synchronous (no OVERLAPPED).
        let ok = unsafe {
            DeviceIoControl(
                raw(h),
                FSCTL_GET_REPARSE_POINT,
                null(),
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(Error::new(
                ErrorKind::Io,
                "FSCTL_GET_REPARSE_POINT query failed",
            ));
        }
        buf.truncate(returned as usize);
        Ok(buf)
    }

    /// Fill `words` with the next `FileIdBothDirectoryInfo` batch.
    ///
    /// Returns `Ok(false)` once the enumeration is exhausted.
    pub(super) fn query_directory_batch(
        scan: &OwnedHandle,
        words: &mut [u64],
        restart: bool,
    ) -> Result<bool> {
        let class = if restart {
            FileIdBothDirectoryRestartInfo
        } else {
            FileIdBothDirectoryInfo
        };
        let byte_len = u32::try_from(size_of_val(words))
            .map_err(|_| Error::new(ErrorKind::Io, "directory buffer too large"))?;
        // SAFETY: `words` is writable for `byte_len` bytes and 8-byte aligned, which
        // satisfies `FILE_ID_BOTH_DIR_INFO` alignment.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(scan),
                class,
                words.as_mut_ptr().cast::<c_void>(),
                byte_len,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        // SAFETY: reads the calling thread's last-error value after the failed call.
        let code = unsafe { GetLastError() };
        if code == ERROR_NO_MORE_FILES || (restart && code == ERROR_FILE_NOT_FOUND) {
            return Ok(false);
        }
        Err(Error::new(
            ErrorKind::Io,
            "directory enumeration failed on Windows",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Swap `a/sub` for a file or a directory symlink after the walk listed
    /// `a`, just before its descent open: the walk is refused and names it.
    #[test]
    fn walk_descent_into_replaced_directory_is_refused() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let cases: [(&'static str, Profile, ErrorKind, Option<PolicyReason>); 3] = [
            ("file", Profile::NoLinks, ErrorKind::WrongType, None),
            (
                "symlink",
                Profile::NoLinks,
                ErrorKind::PolicyDenied,
                Some(PolicyReason::ReparseRefused),
            ),
            (
                "symlink",
                Profile::Containment,
                ErrorKind::PolicyDenied,
                Some(PolicyReason::LinkRefused),
            ),
        ];
        for (replacement, profile, kind, reason) in cases {
            let base = loop {
                let p = std::env::temp_dir().join(format!(
                    "fsp-w-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::create_dir(&p) {
                    Ok(()) => break p,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create {}: {e}", p.display()),
                }
            };
            let root_dir = base.join("root");
            std::fs::create_dir_all(root_dir.join("a").join("sub")).unwrap();
            std::fs::write(root_dir.join("a").join("sub").join("file.txt"), b"in").unwrap();
            std::fs::create_dir_all(base.join("outside")).unwrap();
            let root = crate::Root::open(&root_dir).unwrap();
            let sub = root_dir.join("a").join("sub");
            let outside = base.join("outside");
            walk_fault::arm(move |name| {
                if name == "sub" && sub.is_dir() && !sub.is_symlink() {
                    std::fs::remove_dir_all(&sub).unwrap();
                    if replacement == "file" {
                        std::fs::write(&sub, b"f").unwrap();
                    } else {
                        std::os::windows::fs::symlink_dir(&outside, &sub).unwrap();
                    }
                }
            });
            let got = root.walk(profile, "a", 16, 3);
            walk_fault::disarm();
            drop(root);
            let _ = std::fs::remove_dir_all(&base);
            let err = got.expect_err(replacement);
            assert_eq!((err.kind(), err.reason()), (kind, reason), "{replacement}");
            assert_eq!(
                err.observed_path(),
                Some(&["a".to_owned(), "sub".to_owned()][..]),
                "{profile:?} {replacement}"
            );
        }
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn assert_special(err: &Error) {
        assert_eq!(err.kind(), ErrorKind::PolicyDenied);
        assert_eq!(err.reason(), Some(PolicyReason::SpecialFile));
    }

    #[test]
    fn verbatim_drive_and_unc_map_to_nt_paths() {
        assert_eq!(
            verbatim_nt_path(&w(r"\\?\C:\data\root")).unwrap(),
            Some(w(r"\??\C:\data\root"))
        );
        assert_eq!(
            verbatim_nt_path(&w(r"\\?\C:")).unwrap(),
            Some(w(r"\??\C:\"))
        );
        assert_eq!(
            verbatim_nt_path(&w(r"\\?\UNC\server\share\dir")).unwrap(),
            Some(w(r"\??\UNC\server\share\dir"))
        );
        assert_eq!(verbatim_nt_path(&w(r"C:\data")).unwrap(), None);
        assert_eq!(verbatim_nt_path(&w(r"\\server\share")).unwrap(), None);
        assert_eq!(verbatim_nt_path(&w("rel")).unwrap(), None);
    }

    #[test]
    fn device_namespace_and_ipc_spellings_are_refused_lexically() {
        for spelling in [
            r"\\.\pipe\fsprims",
            "//./pipe/fsprims",
            r"\\.\C:\data",
            r"\\.\NUL",
            r"\??\C:\data",
            "/??/C:/data",
            r"\\?\pipe\fsprims",
            r"\\?\GLOBALROOT\Device\NamedPipe\fsprims",
            r"\\?\C:data",
            "//?/C:/data",
            r"\\?\UNC\server\pipe\fsprims",
            r"\\?\UNC\server",
        ] {
            let err = verbatim_nt_path(&w(spelling)).unwrap_err();
            assert_special(&err);
        }
        for full in [
            r"\\server\pipe\fsprims",
            r"\\server\PIPE",
            r"\\server\mailslot\x",
            r"\\server\ipc$\x",
            r"\\server",
            r"\\.\NUL",
            "NUL",
        ] {
            let err = nt_path_from_full(&w(full)).unwrap_err();
            assert_special(&err);
        }
        assert_eq!(
            nt_path_from_full(&w(r"C:\data")).unwrap(),
            w(r"\??\C:\data")
        );
        assert_eq!(
            nt_path_from_full(&w(r"\\server\share\d")).unwrap(),
            w(r"\??\UNC\server\share\d")
        );
    }

    #[test]
    fn reserved_device_name_root_is_refused_before_open() {
        let err = root_nt_path(&w("NUL")).unwrap_err();
        assert_special(&err);
        let err = root_nt_path(&w("CON")).unwrap_err();
        assert_special(&err);
    }

    #[test]
    fn create_failure_classification() {
        let never = || -> LeafState { panic!("definite statuses must not probe") };
        for st in [STATUS_OBJECT_NAME_COLLISION, STATUS_FILE_IS_A_DIRECTORY] {
            assert_eq!(
                classify_create_failure(st, never).kind(),
                ErrorKind::AlreadyExists
            );
        }
        assert_eq!(
            classify_create_failure(STATUS_DELETE_PENDING, never).kind(),
            ErrorKind::Io
        );
        for st in [STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND] {
            assert_eq!(
                classify_create_failure(st, never).kind(),
                ErrorKind::NotFound
            );
        }
        for st in [
            STATUS_ACCESS_DENIED,
            STATUS_OBJECT_NAME_INVALID,
            STATUS_OBJECT_PATH_SYNTAX_BAD,
            STATUS_NAME_TOO_LONG,
            STATUS_INVALID_PARAMETER,
        ] {
            assert_eq!(classify_create_failure(st, never).kind(), ErrorKind::Io);
        }

        // Ambiguous statuses: the leaf probe decides.
        let disk_full = 0xC000_007F_u32 as i32;
        let insufficient = 0xC000_009A_u32 as i32;
        for st in [disk_full, insufficient, 0xC000_0001_u32 as i32] {
            assert_eq!(
                classify_create_failure(st, || LeafState::Absent).kind(),
                ErrorKind::Io
            );
            assert_eq!(
                classify_create_failure(st, || LeafState::Present).kind(),
                ErrorKind::UnknownMutationOutcome
            );
            assert_eq!(
                classify_create_failure(st, || LeafState::Unknown).kind(),
                ErrorKind::UnknownMutationOutcome
            );
        }
    }

    #[test]
    fn dir_entry_kind_comes_from_attributes_and_ea_size() {
        let reparse = ffi::ATTRIBUTE_REPARSE_POINT;
        let dir = ffi::ATTRIBUTE_DIRECTORY;
        assert_eq!(
            classify_dir_entry(reparse, IO_REPARSE_TAG_SYMLINK),
            FileKind::Symlink
        );
        assert_eq!(
            classify_dir_entry(reparse | dir, IO_REPARSE_TAG_SYMLINK),
            FileKind::Symlink
        );
        // IO_REPARSE_TAG_MOUNT_POINT (junction) and a cloud-files tag.
        assert_eq!(
            classify_dir_entry(reparse | dir, 0xA000_0003),
            FileKind::ReparsePoint
        );
        assert_eq!(
            classify_dir_entry(reparse, 0x9000_601A),
            FileKind::ReparsePoint
        );
        // Without the reparse attribute, EaSize is an EA length, not a tag.
        assert_eq!(
            classify_dir_entry(0, IO_REPARSE_TAG_SYMLINK),
            FileKind::RegularFile
        );
        assert_eq!(classify_dir_entry(dir, 0), FileKind::Directory);
        assert_eq!(
            classify_dir_entry(ffi::ATTRIBUTE_DEVICE, 0),
            FileKind::Other
        );
    }

    fn record(next: u32, attrs: u32, ea: u32, name: &str) -> Vec<u8> {
        record_with_id(next, attrs, ea, name, 0)
    }

    fn record_with_id(next: u32, attrs: u32, ea: u32, name: &str, id: u64) -> Vec<u8> {
        let name_off = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let units = w(name);
        let mut rec = vec![0u8; name_off + units.len() * 2];
        let put = |rec: &mut Vec<u8>, off: usize, v: u32| {
            rec[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        };
        put(
            &mut rec,
            offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset),
            next,
        );
        put(
            &mut rec,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes),
            attrs,
        );
        put(
            &mut rec,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength),
            (units.len() * 2) as u32,
        );
        put(&mut rec, offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize), ea);
        let id_off = offset_of!(FILE_ID_BOTH_DIR_INFO, FileId);
        rec[id_off..id_off + 8].copy_from_slice(&id.to_ne_bytes());
        for (i, u) in units.iter().enumerate() {
            rec[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&u.to_ne_bytes());
        }
        rec
    }

    #[test]
    fn dir_record_decoder_reads_fields_and_bounds() {
        let first = record(
            0,
            ffi::ATTRIBUTE_REPARSE_POINT,
            IO_REPARSE_TAG_SYMLINK,
            "ab",
        );
        let mut padded = first.clone();
        padded.resize(first.len().next_multiple_of(8), 0);
        let next = u32::try_from(padded.len()).unwrap();
        let mut buf = record(
            next,
            ffi::ATTRIBUTE_REPARSE_POINT,
            IO_REPARSE_TAG_SYMLINK,
            "ab",
        );
        buf.resize(padded.len(), 0);
        buf.extend(record_with_id(
            0,
            ffi::ATTRIBUTE_DIRECTORY,
            0,
            "dir",
            0x0001_0000_0000_002a,
        ));

        let r0 = decode_dir_record(&buf, 0).unwrap();
        assert_eq!(r0.name, w("ab"));
        assert_eq!(r0.ea_size, IO_REPARSE_TAG_SYMLINK);
        assert_eq!(r0.next_offset, Some(padded.len()));
        let r1 = decode_dir_record(&buf, padded.len()).unwrap();
        assert_eq!(r1.name, w("dir"));
        assert_eq!(r1.attributes, ffi::ATTRIBUTE_DIRECTORY);
        assert_eq!(r1.file_id, 0x0001_0000_0000_002a);
        assert_eq!(r0.file_id, 0);
        assert_eq!(r1.next_offset, None);

        // A name running past the buffer, a misaligned offset, and a next offset
        // past the buffer are malformed, never out-of-bounds reads.
        let truncated = &buf[..buf.len() - 2];
        assert_eq!(
            decode_dir_record(truncated, padded.len())
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert_eq!(
            decode_dir_record(&buf, 4).unwrap_err().kind(),
            ErrorKind::Io
        );
        let bad_next = record(4096, 0, 0, "x");
        assert_eq!(
            decode_dir_record(&bad_next, 0).unwrap_err().kind(),
            ErrorKind::Io
        );
    }

    #[test]
    fn short_file_id_needs_a_zero_extended_nonzero_id() {
        let id = |bytes: [u8; 16]| ObjectId::Windows {
            volume_serial: 7,
            file_id_128: bytes,
        };
        let mut ntfs = [0u8; 16];
        ntfs[..8].copy_from_slice(&0x0001_0000_0000_002a_u64.to_le_bytes());
        assert_eq!(short_file_id(&id(ntfs)), Some(0x0001_0000_0000_002a));
        let mut wide = ntfs;
        wide[15] = 1;
        assert_eq!(short_file_id(&id(wide)), None);
        assert_eq!(short_file_id(&id([0; 16])), None);
    }

    #[test]
    fn enumerated_id_is_a_consistency_check() {
        let id = |bytes: [u8; 16]| ObjectId::Windows {
            volume_serial: 7,
            file_id_128: bytes,
        };
        let mut ntfs = [0u8; 16];
        ntfs[..8].copy_from_slice(&0x2a_u64.to_le_bytes());
        assert!(enumerated_id_consistent(0x2a, &id(ntfs)));
        assert!(!enumerated_id_consistent(0x2b, &id(ntfs)));
        assert!(enumerated_id_consistent(0, &id(ntfs)));
        let mut wide = ntfs;
        wide[15] = 1;
        assert!(enumerated_id_consistent(0x2b, &id(wide)));
    }

    #[test]
    fn kernel_mechanisms_fit_the_report_schema() {
        for m in [
            MECHANISM_OPEN_ROOT,
            MECHANISM_OPEN_READ,
            MECHANISM_CREATE,
            MECHANISM_READ_DIR,
            MECHANISM_STAT,
            MECHANISM_SAME_OBJECT,
        ] {
            assert!(!m.is_empty() && m.len() <= 256, "{m}");
            assert!(!m.contains("CreateFileW"), "{m}");
        }
        assert!(MECHANISM_OPEN_ROOT.contains("FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT"));
        for m in [MECHANISM_OPEN_READ, MECHANISM_CREATE, MECHANISM_READ_DIR] {
            assert!(m.starts_with(
                "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack"
            ));
        }
    }
}
