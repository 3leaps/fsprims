// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unix (`rustix`) implementation of held-root operations for `fsprims-root`.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use fsprims_core::{
    admitted_components, validate_observed_entry_name, AdversaryLevel, BackendId, Capabilities,
    CapabilityCell, DirEntry, DirListing, EnforcementMode, EntryMetadata, Error, ErrorKind,
    FileKind, Lookup, Mtime, ObjectId, ObservationPoint, Operation, PolicyReason, Profile,
    RequestCapabilities, Result, Stat, WalkDescent, WalkEntry,
};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;

use crate::fstype::{FsType, Guarantee};
use crate::{
    next_generation, CreateOptions, HeldFile, LookupOptions, OpenRegularOptions, ReadDirOptions,
    ReadOptions, RootOptions, Walk, WalkOptions,
};

/// Darwin `O_EXEC`; combined with `O_DIRECTORY` this is `O_SEARCH` (traverses `0o111` dirs).
#[cfg(target_vendor = "apple")]
const APPLE_O_EXEC: u32 = 0x4000_0000;

#[derive(Debug)]
pub(crate) struct OsRoot {
    fd: OwnedFd,
    identity: ObjectId,
    mount_id: Option<u64>,
    fstype: FsType,
    lifetime_generation: u64,
}

/// A directory handle on the resolution stack, with its identity and the
/// filesystem type it is on.
type StackEntry = (OwnedFd, ObjectId, FsType);

#[derive(Debug)]
pub(crate) struct OsHeldFile {
    file: File,
    identity: ObjectId,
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
        Ok(self.identity)
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        // `as_file_mut` can replace the file, so a live query classifies the
        // live handle rather than reusing the type recorded at acquisition.
        detect_fstype(self.file.as_fd()).require(Guarantee::Identity)?;
        let st = fs::fstat(&self.file).map_err(map_errno)?;
        Ok(Stat {
            kind: self.kind,
            identity: stat_object_id(&st),
            byte_length: regular_length(self.kind, &st)?,
            mtime: stat_mtime(&st)?,
        })
    }
}

impl OsRoot {
    pub(crate) fn open(path: &Path, opts: &RootOptions) -> Result<Self> {
        // F7: path validation precedes capability selection.
        let sanitized = sanitize_root_path(path)?;
        if opts.capabilities.no_xdev
            || opts.capabilities.adversary == AdversaryLevel::ConcurrentRenameResistant
        {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "requested capability is unsupported for open_root",
            ));
        }

        let open_flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let fd = match fs::openat(CWD, sanitized, open_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) => return Err(classify_root_open_error(sanitized, e)),
        };

        let st = fs::fstat(&fd).map_err(map_errno)?;
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {}
            FileType::Symlink => {
                return Err(Error::policy_denied(
                    PolicyReason::LinkRefused,
                    "root path is a symbolic link",
                ));
            }
            FileType::Fifo
            | FileType::Socket
            | FileType::CharacterDevice
            | FileType::BlockDevice => {
                return Err(Error::policy_denied(
                    PolicyReason::SpecialFile,
                    "root path is a special file",
                ));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::WrongType,
                    "root path is not a directory",
                ));
            }
        }
        let _ = fs::fcntl_setfl(&fd, OFlags::RDONLY);

        let identity = stat_object_id(&st);
        let fstype = detect_fstype(fd.as_fd());
        if let Some(expected) = &opts.expected_identity {
            // An expected-identity open is refused where identity is.
            fstype.require(Guarantee::Identity)?;
            if expected != &identity {
                return Err(Error::policy_denied(
                    PolicyReason::IdentityMismatch,
                    "opened root identity did not match expected_identity",
                ));
            }
        }

        let mount_id = query_fd_mount_id(&fd);

        Ok(Self {
            fd,
            identity,
            mount_id,
            fstype,
            lifetime_generation: next_generation(),
        })
    }

    pub(crate) fn identity(&self) -> Result<ObjectId> {
        self.fstype.require(Guarantee::Identity)?;
        Ok(self.identity)
    }

    pub(crate) fn lifetime_generation(&self) -> u64 {
        self.lifetime_generation
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        self.fstype.require(Guarantee::Identity)?;
        let st = fs::fstat(&self.fd).map_err(map_errno)?;
        Ok(Stat {
            kind: FileKind::Directory,
            identity: stat_object_id(&st),
            byte_length: None,
            mtime: stat_mtime(&st)?,
        })
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
        let os_name = if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_vendor = "apple") {
            "darwin"
        } else {
            "other"
        };
        let backend = if cfg!(target_os = "linux") {
            BackendId::LinuxOpenatWalk
        } else if cfg!(target_vendor = "apple") {
            BackendId::DarwinOpenatWalk
        } else {
            BackendId::OtherQualified
        };
        let mut cells = Vec::new();
        for &profile in crate::SUPPORTED_PROFILES {
            for &(operation, obs) in &[
                (Operation::OpenRoot, ObservationPoint::RootOpen),
                (Operation::OpenRead, ObservationPoint::FinalOpen),
                (Operation::OpenRegular, ObservationPoint::FinalOpen),
                (Operation::Lookup, ObservationPoint::FinalObservation),
                (
                    Operation::CreateExclusive,
                    ObservationPoint::ParentAdmission,
                ),
                (Operation::ReadDir, ObservationPoint::DirectoryEnumeration),
                (Operation::Stat, ObservationPoint::HeldHandleStat),
                (Operation::SameObject, ObservationPoint::IdentityComparison),
                (Operation::Walk, ObservationPoint::DirectoryEnumeration),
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
                    os: os_name.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    filesystem: self.fstype.name().to_owned(),
                    backend,
                    operation,
                    profile,
                    observation_point: obs,
                    adversary_level: AdversaryLevel::StableTree,
                    enforcement: EnforcementMode::ManualStepwise,
                    kernel_mechanism: kernel_mechanism(operation),
                    evidence_refs: vec!["evidence:ddr-0001-capprobe".to_owned()],
                    no_xdev: crate::NO_XDEV_QUALIFIED && self.mount_id.is_some(),
                    read_dir_entry_metadata: operation == Operation::ReadDir
                        && self.fstype.allows(Guarantee::Identity),
                });
            }
        }
        Capabilities {
            profiles: crate::SUPPORTED_PROFILES.to_vec(),
            no_xdev_supported: crate::NO_XDEV_QUALIFIED && self.mount_id.is_some(),
            filesystem: self.fstype.name().to_owned(),
            cells,
        }
    }

    fn check_traversal_capabilities(
        &self,
        profile: Profile,
        enabled: &[Profile],
        caps: RequestCapabilities,
    ) -> Result<Option<u64>> {
        crate::select_profile(profile, enabled)?;
        if caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "concurrent_rename_resistant is not supported by the manual walker",
            ));
        }
        if caps.no_xdev && !crate::NO_XDEV_QUALIFIED {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "mount-boundary no_xdev is not qualified in this release",
            ));
        }
        if caps.no_xdev {
            let Some(mnt_id) = self.mount_id else {
                return Err(Error::new(
                    ErrorKind::UnsupportedCapability,
                    "mount-boundary no_xdev is not available on this host",
                ));
            };
            Ok(Some(mnt_id))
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        let leaf = self.open_regular_leaf(
            components,
            profile,
            required_mnt_id,
            opts.max_symlink_hops,
            false,
        )?;
        let mut file = File::from(leaf.fd);
        let bytes = read_bounded(&mut file, opts.max_bytes)?;
        let held = HeldFile::new(OsHeldFile {
            file,
            identity: leaf.identity,
            kind: FileKind::RegularFile,
            fstype: leaf.fstype,
        });
        Ok((bytes, held))
    }

    /// `open_regular`: the `open_read` leaf sequence with no read, plus the
    /// identity of the held parent handle the leaf was opened from. Identity
    /// must be allowed on both the leaf's and the parent's filesystem.
    pub(crate) fn open_regular(
        &self,
        profile: Profile,
        name: &str,
        opts: &OpenRegularOptions,
        enabled: &[Profile],
    ) -> Result<(OsHeldFile, ObjectId)> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;
        let leaf = self.open_regular_leaf(
            components,
            profile,
            required_mnt_id,
            opts.max_symlink_hops,
            true,
        )?;
        leaf.fstype.require(Guarantee::Identity)?;
        let held = OsHeldFile {
            file: File::from(leaf.fd),
            identity: leaf.identity,
            kind: FileKind::RegularFile,
            fstype: leaf.fstype,
        };
        Ok((held, leaf.parent_identity))
    }

    /// Resolve `components` under `profile` and open the final regular file
    /// with the `open_read` leaf sequence: `O_NOFOLLOW | O_NONBLOCK |
    /// O_CLOEXEC`, `fstat` type check, then clear `O_NONBLOCK`. Nothing is read.
    ///
    /// With `parent_identity`, identity must be allowed on the filesystem of
    /// the parent the leaf is opened from; that is checked before the leaf is
    /// probed, except that a final symlink under `containment/v0` is followed
    /// first (its target may lie in another directory).
    fn open_regular_leaf(
        &self,
        components: Vec<&str>,
        profile: Profile,
        required_mnt_id: Option<u64>,
        max_hops: u8,
        parent_identity: bool,
    ) -> Result<RegularLeaf> {
        self.fstype.require(Guarantee::Resolve)?;
        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<StackEntry> = vec![(root_dup, self.identity, self.fstype.clone())];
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
                    required_mnt_id,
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

            let (current_fd, current_id, current_type) =
                stack.last().expect("root handle stays on stack");
            if parent_identity && !current_type.allows(Guarantee::Identity) {
                // Refused before the leaf is opened, unless the leaf is a
                // symlink that containment/v0 follows elsewhere.
                let is_link = profile == Profile::Containment
                    && fs::statat(current_fd, component.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
                if !is_link {
                    current_type.require(Guarantee::Identity)?;
                }
            }
            if let Some(want_mnt) = required_mnt_id {
                check_child_mount_id(current_fd, &component, want_mnt)?;
            }

            let leaf_flags = OFlags::RDONLY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY
                | OFlags::CLOEXEC;
            #[cfg(test)]
            leaf_fault::before_open(component.as_str());
            match fs::openat(current_fd, &component, leaf_flags, Mode::empty()) {
                Ok(fd) => {
                    if let Some(want_mnt) = required_mnt_id {
                        check_fd_mount_id(&fd, want_mnt)?;
                    }
                    let st = fs::fstat(&fd).map_err(map_errno)?;
                    match FileType::from_raw_mode(st.st_mode) {
                        FileType::RegularFile => {
                            // The leaf can be a file mount from another
                            // filesystem, and an overlayfs file can report its
                            // layer's device: read the type from the leaf's
                            // own handle before reading.
                            let id = stat_object_id(&st);
                            #[cfg(test)]
                            let leaf_type = fstype_fault::marked(&id)
                                .unwrap_or_else(|| detect_fstype(fd.as_fd()));
                            #[cfg(not(test))]
                            let leaf_type = detect_fstype(fd.as_fd());
                            leaf_type.require(Guarantee::Resolve)?;
                            if parent_identity {
                                current_type.require(Guarantee::Identity)?;
                                leaf_type.require(Guarantee::Identity)?;
                            }
                            fs::fcntl_setfl(&fd, OFlags::RDONLY).map_err(|_| {
                                Error::new(
                                    ErrorKind::Io,
                                    "failed to clear O_NONBLOCK on regular file",
                                )
                            })?;
                            return Ok(RegularLeaf {
                                fd,
                                identity: id,
                                fstype: leaf_type,
                                parent_identity: *current_id,
                            });
                        }
                        FileType::Directory => {
                            return Err(Error::new(
                                ErrorKind::WrongType,
                                "expected regular file, found directory",
                            ));
                        }
                        FileType::Symlink => {
                            return Err(Error::policy_denied(
                                PolicyReason::LinkRefused,
                                "symbolic link refused",
                            ));
                        }
                        _ => {
                            return Err(Error::policy_denied(
                                PolicyReason::SpecialFile,
                                "special file refused",
                            ));
                        }
                    }
                }
                Err(Errno::NOENT) => {
                    return Err(Error::new(ErrorKind::NotFound, "file not found"));
                }
                Err(e) => {
                    // Any other leaf-open failure is classified by a no-follow
                    // stat of the entry: a socket gives ENXIO (Linux) or
                    // EOPNOTSUPP (macOS), not a type-specific errno.
                    classify_open_failure(
                        current_fd,
                        &component,
                        e,
                        profile,
                        &mut pending,
                        &mut hops,
                        max_hops,
                        false,
                    )?;
                }
            }
        }

        Err(Error::new(
            ErrorKind::WrongType,
            "resolved object is a directory, not a regular file",
        ))
    }

    /// `lookup`: resolve every component but the last like `read_dir`
    /// resolves its directory, then observe the last relative to that held
    /// parent with `fstatat(AT_SYMLINK_NOFOLLOW)`. Nothing is opened for data
    /// I/O; a mount point is opened directory-only and no-follow only to read
    /// its filesystem type.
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        self.fstype.require(Guarantee::Resolve)?;
        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<StackEntry> = vec![(root_dup, self.identity, self.fstype.clone())];
        let mut pending: VecDeque<String> = parent_parts.iter().map(|s| (*s).to_owned()).collect();
        let mut hops: u8 = 0;
        while let Some(component) = pending.pop_front() {
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                required_mnt_id,
                &mut hops,
                opts.max_symlink_hops,
            )?;
        }

        let (parent_fd, _, parent_type) = stack.last().expect("root handle stays on stack");
        parent_type.require(Guarantee::Identity)?;
        // The parent identity actually used: read from the held handle now.
        let parent_st = fs::fstat(parent_fd).map_err(map_errno)?;
        let parent_id = stat_object_id(&parent_st);
        let (st, _) = observe_entry(
            parent_fd,
            &parent_id,
            parent_type,
            leaf,
            required_mnt_id,
            Some(profile),
        )?;
        let kind = file_kind(FileType::from_raw_mode(st.st_mode));
        Ok(Lookup {
            kind,
            identity: stat_object_id(&st),
            mtime: stat_mtime(&st)?,
            byte_length: regular_length(kind, &st)?,
            parent_identity: parent_id,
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let (leaf, parent_parts) = components
            .split_last()
            .expect("admitted_components never returns an empty slice");

        self.fstype.require(Guarantee::Resolve)?;
        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<StackEntry> = vec![(root_dup, self.identity, self.fstype.clone())];
        let mut pending: VecDeque<String> = parent_parts.iter().map(|s| (*s).to_owned()).collect();
        let mut hops: u8 = 0;

        while let Some(component) = pending.pop_front() {
            step_directory(
                &mut stack,
                &mut pending,
                &component,
                profile,
                required_mnt_id,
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

        let (parent_fd, _, parent_type) = stack.last().expect("root handle stays on stack");
        parent_type.require(Guarantee::Create)?;
        let create_flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match create_leaf(parent_fd, leaf, create_flags) {
            Ok(fd) => fd,
            Err(e) => return Err(classify_create_failure(parent_fd, leaf, e)),
        };

        let st = match post_create_fstat(&fd) {
            Ok(st) => st,
            Err(_) => {
                return Err(Error::new(
                    ErrorKind::UnknownMutationOutcome,
                    "file was created but post-create fstat failed",
                ));
            }
        };
        Ok(HeldFile::new(OsHeldFile {
            file: File::from(fd),
            identity: stat_object_id(&st),
            kind: FileKind::RegularFile,
            fstype: parent_type.clone(),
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        self.fstype.require(Guarantee::Resolve)?;
        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<StackEntry> = vec![(root_dup, self.identity, self.fstype.clone())];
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
                required_mnt_id,
                &mut hops,
                opts.max_symlink_hops,
            )?;
        }

        let (target_dir, _, target_type) = stack.last().expect("root handle stays on stack");
        if opts.wants_directory_identity() {
            target_type.require(Guarantee::Identity)?;
        }
        let stream_fd = fs::openat(
            target_dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        // The identity of the handle that is enumerated, read before
        // enumeration and compared with the expectation there.
        let directory_identity = if opts.wants_directory_identity() {
            let id = stat_object_id(&fs::fstat(&stream_fd).map_err(map_errno)?);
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
        let mut dir = Dir::new(stream_fd).map_err(map_errno)?;

        let mut entries = Vec::new();
        while let Some(item) = dir.read() {
            let entry = item.map_err(map_errno)?;
            let raw_name = entry.file_name().to_bytes();
            if raw_name == b"." || raw_name == b".." {
                continue;
            }
            let entry_name = std::str::from_utf8(raw_name).map_err(|_| {
                Error::new(
                    ErrorKind::InvalidName,
                    "non-UTF-8 directory entry encountered during read_dir",
                )
            })?;
            validate_observed_entry_name(entry_name)?;
            if entries.len() >= opts.max_entries {
                return Err(Error::new(
                    ErrorKind::BoundExceeded,
                    "directory entry count exceeds max_entries",
                ));
            }

            let (kind, metadata) = match &directory_identity {
                Some(dir_id) if opts.metadata => {
                    // An entry that vanished since it was listed fails the
                    // listing; it is not a missing requested name.
                    #[cfg(test)]
                    read_dir_fault::before_observe(entry_name);
                    let (st, _) = observe_entry(
                        target_dir,
                        dir_id,
                        target_type,
                        entry_name,
                        required_mnt_id,
                        None,
                    )
                    .map_err(|e| {
                        if e.kind() == ErrorKind::NotFound {
                            Error::new(
                                ErrorKind::Io,
                                "a listed entry vanished before its metadata was read",
                            )
                        } else {
                            e
                        }
                    })?;
                    let kind = file_kind(FileType::from_raw_mode(st.st_mode));
                    let metadata = EntryMetadata {
                        identity: stat_object_id(&st),
                        mtime: stat_mtime(&st)?,
                        byte_length: regular_length(kind, &st)?,
                    };
                    (kind, Some(metadata))
                }
                _ => {
                    let file_type = match entry.file_type() {
                        FileType::Unknown => {
                            let st = fs::statat(
                                target_dir,
                                entry.file_name(),
                                AtFlags::SYMLINK_NOFOLLOW,
                            )
                            .map_err(map_errno)?;
                            FileType::from_raw_mode(st.st_mode)
                        }
                        known => known,
                    };
                    (file_kind(file_type), None)
                }
            };
            entries.push(DirEntry {
                name: entry_name.to_owned(),
                kind,
                metadata,
            });
        }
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        self.fstype.require(Guarantee::Resolve)?;
        self.fstype.require(Guarantee::Walk)?;
        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<StackEntry> = vec![(root_dup, self.identity, self.fstype.clone())];
        // Physical names of the directories on the stack above the root:
        // pushed and popped with the stack, never taken from link targets.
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
                required_mnt_id,
                &mut hops,
                opts.max_symlink_hops,
            )?;
            match stack.len().cmp(&before) {
                std::cmp::Ordering::Greater => {
                    // Report the stored spelling, not the requested one: on a
                    // case- or normalization-insensitive directory they differ.
                    let n = stack.len();
                    resolved.push(stored_spelling(
                        &stack[n - 2].0,
                        &stack[n - 1].0,
                        &component,
                    )?);
                }
                std::cmp::Ordering::Less => {
                    resolved.pop();
                }
                std::cmp::Ordering::Equal => {}
            }
        }
        let (start_fd, start_id, start_type) = stack.pop().expect("root handle stays on stack");
        drop(stack);
        // The walk enumerates the start directory: its own type must allow it.
        start_type.require(Guarantee::Walk)?;

        let mut entries: Vec<WalkEntry> = Vec::new();
        let mut depth_pruned = false;
        // Directories still to enumerate. Each is opened only when it is taken
        // from the stack, relative to its parent's held handle; siblings share
        // that handle, so open handles stay bounded by depth, not by width.
        let mut work: Vec<WalkDir> = vec![WalkDir {
            parent: None,
            fd: Some((start_fd, start_id, start_type)),
            path: resolved.clone(),
            depth: 0,
        }];
        while let Some(item) = work.pop() {
            let (dir_fd, dir_id, dir_type) = match item.fd {
                Some(held) => held,
                None => {
                    let parent = item.parent.as_ref().expect("a child keeps its parent");
                    let leaf = item.path.last().expect("a child has a name");
                    open_walk_child(&parent.0, leaf, &parent.1, &parent.2, required_mnt_id)
                        .map_err(|e| e.with_observed_path(item.path.clone()))?
                }
            };
            let dir = Rc::new((dir_fd, dir_id, dir_type));
            let stream_fd = fs::openat(
                &dir.0,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| map_errno(e).with_observed_path(item.path.clone()))?;
            let mut stream = Dir::new(stream_fd)
                .map_err(|e| map_errno(e).with_observed_path(item.path.clone()))?;
            let depth = item.depth + 1;
            while let Some(read) = stream.read() {
                let entry = read.map_err(|e| map_errno(e).with_observed_path(item.path.clone()))?;
                let raw_name = entry.file_name().to_bytes();
                if raw_name == b"." || raw_name == b".." {
                    continue;
                }
                // A name that cannot be reported faithfully fails the walk;
                // the directory being enumerated is the verified observation.
                let entry_name = std::str::from_utf8(raw_name)
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::InvalidName,
                            "non-UTF-8 directory entry encountered during walk",
                        )
                    })
                    .and_then(|n| validate_observed_entry_name(n).map(|()| n))
                    .map_err(|e| e.with_observed_path(item.path.clone()))?;
                if entries.len() >= opts.max_entries {
                    return Err(Error::new(
                        ErrorKind::BoundExceeded,
                        "walk entry count exceeds max_entries",
                    ));
                }
                let file_type = match entry.file_type() {
                    FileType::Unknown => {
                        fs::statat(&dir.0, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                            .map(|st| FileType::from_raw_mode(st.st_mode))
                            .map_err(|e| map_errno(e).with_observed_path(item.path.clone()))?
                    }
                    known => known,
                };
                let kind = match file_type {
                    FileType::Directory => FileKind::Directory,
                    FileType::RegularFile => FileKind::RegularFile,
                    FileType::Symlink => FileKind::Symlink,
                    _ => FileKind::Other,
                };
                let mut path = item.path.clone();
                path.push(entry_name.to_owned());
                let descent = if kind != FileKind::Directory {
                    WalkDescent::NotApplicable
                } else if depth < opts.max_depth {
                    // A directory that must be descended needs an admissible
                    // name: it is never resolved through another spelling.
                    if admitted_components(entry_name, Profile::NoLinks, false)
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
                        fd: None,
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
            }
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
    parent: Option<Rc<StackEntry>>,
    fd: Option<StackEntry>,
    path: Vec<String>,
    depth: u32,
}

/// The stored spelling of the directory `child`, just opened from `parent`
/// by `requested`. On a case- or normalization-insensitive directory the two
/// can differ, and a walk reports observed spellings only. Only search
/// permission on `parent` is assumed, as for resolution itself:
///
/// - Apple: the leaf of the held handle's path (`F_GETPATH`), which carries
///   the stored name, accepted when a no-follow `statat` of it from `parent`
///   is the child.
/// - Otherwise, where `parent` can be listed: the entry that is the child
///   (no-follow `statat` device and inode), preferring the requested name.
/// - Where it cannot be listed: the requested spelling, only when lookup in
///   `parent` is shown to be exact for it ([`lookup_is_exact`]); otherwise
///   the walk is refused with `unsupported_capability`.
fn stored_spelling(parent: &OwnedFd, child: &OwnedFd, requested: &str) -> Result<String> {
    let want = fs::fstat(child).map_err(map_errno)?;
    let is_child = |name: &std::ffi::CStr| {
        fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|st| st.st_dev == want.st_dev && st.st_ino == want.st_ino)
    };
    let accept = |raw: &std::ffi::CStr| -> Result<String> {
        let name = std::str::from_utf8(raw.to_bytes()).map_err(|_| {
            Error::new(
                ErrorKind::InvalidName,
                "non-UTF-8 stored name for a resolved directory",
            )
        })?;
        validate_observed_entry_name(name)?;
        Ok(name.to_owned())
    };

    #[cfg(target_vendor = "apple")]
    if let Ok(path) = fs::getpath(child) {
        let bytes = path.to_bytes();
        let leaf = &bytes[bytes.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1)..];
        if let Ok(leaf) = std::ffi::CString::new(leaf) {
            if !leaf.as_bytes().is_empty() && is_child(&leaf) {
                return accept(&leaf);
            }
        }
    }

    let listing = fs::openat(
        parent,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let stream_fd = match listing {
        Ok(fd) => fd,
        Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
            return if lookup_is_exact(parent, requested, &want) {
                Ok(requested.to_owned())
            } else {
                Err(Error::new(
                    ErrorKind::UnsupportedCapability,
                    "the stored spelling of a resolved directory cannot be verified: its \
                     parent cannot be listed and may not compare names exactly",
                ))
            };
        }
        Err(e) => return Err(map_errno(e)),
    };
    let mut stream = Dir::new(stream_fd).map_err(map_errno)?;
    let mut names: Vec<std::ffi::CString> = Vec::new();
    while let Some(read) = stream.read() {
        let entry = read.map_err(map_errno)?;
        let raw = entry.file_name();
        if raw.to_bytes() == b"." || raw.to_bytes() == b".." {
            continue;
        }
        if raw.to_bytes() == requested.as_bytes() && is_child(raw) {
            return Ok(requested.to_owned());
        }
        names.push(raw.to_owned());
    }
    match names.iter().find(|raw| is_child(raw)) {
        Some(raw) => accept(raw),
        None => Err(Error::new(
            ErrorKind::Io,
            "a resolved directory is not in its parent's listing",
        )),
    }
}

/// Whether a successful lookup of `requested` in `parent` shows that
/// `requested` is the stored spelling, using lookups only (search
/// permission). Case-insensitive and normalizing directories (casefold,
/// FAT short names, normalization-insensitive datasets) can alias a name;
/// they are ruled out only for ASCII names:
///
/// - with letters: no other-case variant reaches the same object, so the
///   directory compares this name's case exactly, and an ASCII name has no
///   other normalization form;
/// - without letters: no casefold or normalization maps another name onto
///   it; a `~` is still refused, since a FAT short name can alias a long one.
fn lookup_is_exact(parent: &OwnedFd, requested: &str, want: &rustix::fs::Stat) -> bool {
    if !requested.is_ascii() {
        return false;
    }
    if !requested.bytes().any(|b| b.is_ascii_alphabetic()) {
        return !requested.contains('~');
    }
    [
        requested.to_ascii_lowercase(),
        requested.to_ascii_uppercase(),
    ]
    .iter()
    .filter(|v| v.as_str() != requested)
    .all(|v| {
        !fs::statat(parent, v.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|st| st.st_dev == want.st_dev && st.st_ino == want.st_ino)
    })
}

/// Open a directory observed during a walk for descent: directory-only and
/// no-follow relative to its parent's held handle. Whatever it is by now
/// decides the refusal: a link, a special file, or another non-directory.
fn open_walk_child(
    parent_fd: &OwnedFd,
    name: &str,
    parent_id: &ObjectId,
    parent_type: &FsType,
    required_mnt_id: Option<u64>,
) -> Result<StackEntry> {
    if let Some(want_mnt) = required_mnt_id {
        check_child_mount_id(parent_fd, name, want_mnt)?;
    }
    match walk_child_open(parent_fd, name) {
        Ok(child_fd) => {
            if let Some(want_mnt) = required_mnt_id {
                check_fd_mount_id(&child_fd, want_mnt)?;
            }
            let st = fs::fstat(&child_fd).map_err(map_errno)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    // A descended directory on another mount is checked
                    // before anything in it is listed.
                    let id = stat_object_id(&st);
                    let child_type = fstype_below(parent_id, parent_type, &id, child_fd.as_fd());
                    child_type.require(Guarantee::Walk)?;
                    Ok((child_fd, id, child_type))
                }
                other => Err(refusal_for_type(other)),
            }
        }
        Err(Errno::NOENT) => Err(Error::new(ErrorKind::NotFound, "directory not found")),
        Err(open_err) => match fs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => Err(map_errno(open_err)),
                other => Err(refusal_for_type(other)),
            },
            Err(Errno::NOENT) => Err(Error::new(ErrorKind::NotFound, "directory not found")),
            Err(_) => Err(map_errno(open_err)),
        },
    }
}

/// The refusal for a walk descent that met a non-directory.
fn refusal_for_type(file_type: FileType) -> Error {
    match file_type {
        FileType::Symlink => {
            Error::policy_denied(PolicyReason::LinkRefused, "symbolic link refused")
        }
        FileType::Fifo | FileType::Socket | FileType::CharacterDevice | FileType::BlockDevice => {
            Error::policy_denied(PolicyReason::SpecialFile, "special file refused")
        }
        _ => Error::new(ErrorKind::WrongType, "expected directory"),
    }
}

/// The descent open. Under `cfg(test)` a hook can replace the entry first, to
/// exercise a directory swapped between observation and descent.
fn walk_child_open(parent_fd: &OwnedFd, name: &str) -> rustix::io::Result<OwnedFd> {
    #[cfg(test)]
    walk_fault::before_open(parent_fd, name);
    fs::openat(parent_fd, name, traverse_dir_flags(), Mode::empty())
}

/// Test seam: classify the directory with a marked identity as an
/// unrecognised filesystem type, as a traversed mount of a refused type is.
#[cfg(test)]
pub(crate) mod fstype_fault {
    use std::cell::RefCell;

    use fsprims_core::ObjectId;

    use crate::fstype::FsType;

    thread_local! {
        static MARKED: RefCell<Vec<(ObjectId, FsType)>> = const { RefCell::new(Vec::new()) };
    }

    /// Classify only `id` (when set) as `unknown`, clearing other marks.
    pub(crate) fn mark(id: Option<ObjectId>) {
        MARKED
            .with(|m| *m.borrow_mut() = id.map(|id| (id, FsType::unknown())).into_iter().collect());
    }

    /// Also classify `id` as `fstype`, as a mount of that type would be.
    pub(crate) fn mark_as(id: ObjectId, fstype: FsType) {
        MARKED.with(|m| m.borrow_mut().push((id, fstype)));
    }

    /// The type a test assigned to `id`, if any.
    pub(super) fn marked(id: &ObjectId) -> Option<FsType> {
        MARKED.with(|m| {
            m.borrow()
                .iter()
                .find(|(marked, _)| marked == id)
                .map(|(_, t)| t.clone())
        })
    }
}

#[cfg(test)]
pub(crate) mod leaf_fault {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` before each `open_regular` leaf open on this thread.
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

#[cfg(test)]
pub(crate) mod read_dir_fault {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` before each metadata `read_dir` entry is observed on this
    /// thread.
    pub(crate) fn arm(hook: impl FnMut(&str) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn disarm() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn before_observe(name: &str) {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook(name);
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod walk_fault {
    use std::cell::RefCell;
    use std::os::fd::OwnedFd;

    type Hook = Box<dyn FnMut(&OwnedFd, &str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` before every walk descent open on this thread.
    pub(crate) fn arm(hook: impl FnMut(&OwnedFd, &str) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn disarm() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn before_open(parent_fd: &OwnedFd, name: &str) {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook(parent_fd, name);
            }
        });
    }
}

/// Directory-step open used by the walker (see [`traverse_dir_flags`]).
#[cfg(any(target_os = "linux", target_os = "android"))]
const WALK_DIR_OPEN: &str = "openat(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)";
#[cfg(target_vendor = "apple")]
const WALK_DIR_OPEN: &str = "openat(O_EXEC|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) (O_SEARCH)";
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
const WALK_DIR_OPEN: &str = "openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)";

/// Directory-stream read used by `read_dir` (rustix `Dir`).
#[cfg(any(target_os = "linux", target_os = "android"))]
const DIR_STREAM_READ: &str = "getdents64";
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const DIR_STREAM_READ: &str = "fdopendir/readdir";

/// The syscall sequence this backend actually issues for `operation`.
fn kernel_mechanism(operation: Operation) -> String {
    let walk = format!(
        "walk: dirs {WALK_DIR_OPEN}, '..' fstatat(AT_SYMLINK_NOFOLLOW) parent identity check"
    );
    match operation {
        Operation::OpenRoot => {
            "openat(AT_FDCWD, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC) + fstat"
                .to_owned()
        }
        Operation::OpenRead => format!(
            "{walk}; leaf openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC) + fstat"
        ),
        Operation::OpenRegular => format!(
            "{walk}; leaf openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC) + fstat, \
             clear O_NONBLOCK; no read"
        ),
        Operation::Lookup => format!(
            "{walk}; final fstatat(AT_SYMLINK_NOFOLLOW) from the held parent"
        ),
        Operation::CreateExclusive => {
            format!("{walk}; leaf openat(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC) + fstat")
        }
        Operation::ReadDir => format!(
            "{walk}; list openat('.', O_RDONLY|O_DIRECTORY|O_NOFOLLOW) + fstat + \
             {DIR_STREAM_READ}; entry fstatat(AT_SYMLINK_NOFOLLOW)"
        ),
        Operation::Stat => "fstat on the held handle".to_owned(),
        Operation::SameObject => "fstat on both live held handles; (st_dev, st_ino)".to_owned(),
        Operation::Walk => format!(
            "dirs {WALK_DIR_OPEN}, each from its parent's held handle; '..' parent identity \
             check; each listed via openat('.', O_RDONLY|O_DIRECTORY|O_NOFOLLOW) + {DIR_STREAM_READ}"
        ),
        _ => "openat handle walk".to_owned(),
    }
}

/// The exclusive-create open. Under `cfg(test)` a fault hook can replace the
/// outcome; release builds compile to the plain `openat`.
fn create_leaf(parent_fd: &OwnedFd, leaf: &str, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    #[cfg(test)]
    match fault::take(|f| {
        matches!(
            f,
            fault::CreateFault::ErrnoWithoutCreate(_) | fault::CreateFault::ErrnoAfterCreate(_)
        )
    }) {
        Some(fault::CreateFault::ErrnoWithoutCreate(e)) => return Err(e),
        Some(fault::CreateFault::ErrnoAfterCreate(e)) => {
            drop(fs::openat(
                parent_fd,
                leaf,
                flags,
                Mode::from_raw_mode(0o600),
            )?);
            return Err(e);
        }
        _ => {}
    }
    fs::openat(parent_fd, leaf, flags, Mode::from_raw_mode(0o600))
}

/// The post-create `fstat`. Under `cfg(test)` a fault hook can force a failure.
fn post_create_fstat(fd: &OwnedFd) -> rustix::io::Result<fs::Stat> {
    #[cfg(test)]
    if fault::take(|f| matches!(f, fault::CreateFault::PostCreateFstat)).is_some() {
        return Err(Errno::IO);
    }
    fs::fstat(fd)
}

/// Map a failed `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` to a result category (F4).
///
/// `unknown_mutation_outcome` is reserved for failures that cannot establish
/// whether the entry was created. Errnos the kernel returns before creating
/// anything (existence, lookup, permission, read-only, space, quota and
/// descriptor-limit failures) keep their definite category. Any other errno
/// (`EIO`, `EINTR`, `ETIMEDOUT`, `ESTALE`, ...) can follow a create that
/// happened, notably on network filesystems, so the leaf is inspected without
/// following links: absent means nothing was created (`io_error`); present, or
/// not inspectable, means the outcome is unknown. Blind retry is forbidden.
fn classify_create_failure(parent_fd: &OwnedFd, leaf: &str, err: Errno) -> Error {
    match err {
        Errno::EXIST => Error::new(ErrorKind::AlreadyExists, "target entry already exists"),
        Errno::NOENT
        | Errno::NOTDIR
        | Errno::LOOP
        | Errno::ISDIR
        | Errno::NAMETOOLONG
        | Errno::ACCESS
        | Errno::PERM
        | Errno::ROFS
        | Errno::INVAL
        | Errno::NOSPC
        | Errno::DQUOT
        | Errno::MFILE
        | Errno::NFILE => map_errno(err),
        _ => match fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Error::new(
                ErrorKind::Io,
                "exclusive create failed and no entry was created",
            ),
            _ => Error::new(
                ErrorKind::UnknownMutationOutcome,
                "exclusive create failed and the entry may have been created",
            ),
        },
    }
}

/// Test-only fault injection for `create_exclusive` (absent from release builds).
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    use rustix::io::Errno;

    /// One-shot fault armed on the current thread.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum CreateFault {
        /// The create succeeds, then the post-create `fstat` fails.
        PostCreateFstat,
        /// The create happens, then the open reports this errno.
        ErrnoAfterCreate(Errno),
        /// The open reports this errno without creating anything.
        ErrnoWithoutCreate(Errno),
    }

    thread_local! {
        static ARMED: Cell<Option<CreateFault>> = const { Cell::new(None) };
    }

    pub(crate) fn arm(fault: CreateFault) {
        ARMED.with(|c| c.set(Some(fault)));
    }

    pub(crate) fn disarm() {
        ARMED.with(|c| c.set(None));
    }

    /// Consume the armed fault if `want` matches it.
    pub(crate) fn take(want: impl Fn(CreateFault) -> bool) -> Option<CreateFault> {
        ARMED.with(|c| match c.get() {
            Some(f) if want(f) => {
                c.set(None);
                Some(f)
            }
            _ => None,
        })
    }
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

fn traverse_dir_flags() -> OFlags {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    }
    #[cfg(target_vendor = "apple")]
    {
        OFlags::from_bits_retain(APPLE_O_EXEC)
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
    }
}

fn step_directory(
    stack: &mut Vec<StackEntry>,
    pending: &mut VecDeque<String>,
    component: &str,
    profile: Profile,
    required_mnt_id: Option<u64>,
    hops: &mut u8,
    max_hops: u8,
) -> Result<()> {
    if component == "." {
        return Ok(());
    }
    if component == ".." {
        if stack.len() <= 1 {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "dot-dot step escapes held root",
            ));
        }
        let (current_fd, _, _) = stack.last().expect("non-empty stack");
        let expected_parent_id = stack[stack.len() - 2].1;
        let parent_st =
            fs::statat(current_fd, "..", AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
        if stat_object_id(&parent_st) != expected_parent_id {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "physical parent identity diverged from held root stack",
            ));
        }
        stack.pop();
        return Ok(());
    }

    let (current_fd, parent_id, parent_type) = stack.last().expect("root handle stays on stack");
    if let Some(want_mnt) = required_mnt_id {
        check_child_mount_id(current_fd, component, want_mnt)?;
    }

    match fs::openat(current_fd, component, traverse_dir_flags(), Mode::empty()) {
        Ok(child_fd) => {
            if let Some(want_mnt) = required_mnt_id {
                check_fd_mount_id(&child_fd, want_mnt)?;
            }
            let st = fs::fstat(&child_fd).map_err(map_errno)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    // A traversed mount is checked before anything is looked
                    // up in it.
                    let id = stat_object_id(&st);
                    let child_type = fstype_below(parent_id, parent_type, &id, child_fd.as_fd());
                    child_type.require(Guarantee::Resolve)?;
                    stack.push((child_fd, id, child_type));
                    Ok(())
                }
                FileType::Symlink => Err(Error::policy_denied(
                    PolicyReason::LinkRefused,
                    "symbolic link refused",
                )),
                FileType::Fifo
                | FileType::Socket
                | FileType::CharacterDevice
                | FileType::BlockDevice => Err(Error::policy_denied(
                    PolicyReason::SpecialFile,
                    "special file refused",
                )),
                _ => Err(Error::new(
                    ErrorKind::WrongType,
                    "component is not a directory",
                )),
            }
        }
        Err(Errno::NOENT) => Err(Error::new(ErrorKind::NotFound, "component not found")),
        Err(e) => classify_open_failure(
            current_fd, component, e, profile, pending, hops, max_hops, true,
        ),
    }
}

/// Classify a failed no-follow open (other than `ENOENT`) of `component` by a
/// no-follow stat of the entry.
///
/// A symlink is expanded (or refused) only when the errno is one the no-follow
/// guard produces (`ELOOP`, `ENOTDIR`, `EMLINK`); any other errno on a link is
/// not proof that guard fired. A special file, or an object of the wrong type
/// for the position, is refused by type. Otherwise the open errno is mapped,
/// which yields `io_error` when nothing above explains it.
#[allow(clippy::too_many_arguments)]
fn classify_open_failure(
    current_fd: &OwnedFd,
    component: &str,
    open_err: Errno,
    profile: Profile,
    pending: &mut VecDeque<String>,
    hops: &mut u8,
    max_hops: u8,
    require_directory: bool,
) -> Result<()> {
    let link_guard_errno = matches!(open_err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK);
    match fs::statat(current_fd, component, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink if link_guard_errno => {
                if profile == Profile::NoLinks {
                    return Err(Error::policy_denied(
                        PolicyReason::LinkRefused,
                        "symbolic link refused under no-links/v0",
                    ));
                }
                if *hops >= max_hops {
                    return Err(Error::policy_denied(
                        PolicyReason::HopLimit,
                        "symlink hop limit exceeded",
                    ));
                }
                *hops += 1;
                let raw_target =
                    fs::readlinkat(current_fd, component, Vec::new()).map_err(map_errno)?;
                let target_str = std::str::from_utf8(raw_target.to_bytes())
                    .map_err(|_| Error::new(ErrorKind::InvalidName, "non-UTF-8 symlink target"))?;
                let target_parts = admitted_components(target_str, profile, true)?;
                for part in target_parts.into_iter().rev() {
                    pending.push_front(part.to_owned());
                }
                return Ok(());
            }
            FileType::Fifo
            | FileType::Socket
            | FileType::CharacterDevice
            | FileType::BlockDevice => {
                return Err(Error::policy_denied(
                    PolicyReason::SpecialFile,
                    "special file refused",
                ));
            }
            FileType::RegularFile if require_directory => {
                return Err(Error::new(
                    ErrorKind::WrongType,
                    "expected directory, found regular file",
                ));
            }
            FileType::Directory if !require_directory => {
                return Err(Error::new(
                    ErrorKind::WrongType,
                    "expected regular file, found directory",
                ));
            }
            _ => {}
        },
        Err(Errno::NOENT) if link_guard_errno => {
            return Err(Error::new(ErrorKind::NotFound, "component not found"));
        }
        Err(other) if link_guard_errno => return Err(map_errno(other)),
        Err(_) => {}
    }
    Err(map_errno(open_err))
}

/// A regular file opened by [`OsRoot::open_regular_leaf`], in blocking mode.
struct RegularLeaf {
    fd: OwnedFd,
    identity: ObjectId,
    fstype: FsType,
    /// Identity of the held directory handle the leaf was opened from.
    parent_identity: ObjectId,
}

fn file_kind(file_type: FileType) -> FileKind {
    match file_type {
        FileType::Directory => FileKind::Directory,
        FileType::RegularFile => FileKind::RegularFile,
        FileType::Symlink => FileKind::Symlink,
        _ => FileKind::Other,
    }
}

/// `st_mtim` as an [`Mtime`], floor-normalized.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_mtime(st: &fs::Stat) -> Result<Mtime> {
    let nanos = i64::try_from(st.st_mtime_nsec)
        .map_err(|_| Error::new(ErrorKind::Io, "mtime nanoseconds out of range"))?;
    Mtime::from_unix(st.st_mtime as i64, nanos)
        .ok_or_else(|| Error::new(ErrorKind::Io, "mtime out of range"))
}

/// `st_size` for a regular file, `None` otherwise.
fn regular_length(kind: FileKind, st: &fs::Stat) -> Result<Option<u64>> {
    if kind != FileKind::RegularFile {
        return Ok(None);
    }
    u64::try_from(st.st_size)
        .map(Some)
        .map_err(|_| Error::new(ErrorKind::Io, "negative file size from fstat"))
}

/// Observe `name` in the held directory `parent_fd` without following it:
/// `fstatat(AT_SYMLINK_NOFOLLOW)`, which at a mount point reports the
/// mounted root, as `stat` of a handle to it would.
///
/// Identity must be allowed on the observed entry's filesystem. An entry on
/// another device than `parent_id` is a mount point (or a file mount); its
/// filesystem type is read from a no-follow handle to it whose identity must
/// match the observation, or the observation is refused. Under `no_xdev` a
/// mount crossing is `cross_device`. With `link_profile`
/// `Some(Profile::NoLinks)` a symlink is `link_refused`.
fn observe_entry(
    parent_fd: &OwnedFd,
    parent_id: &ObjectId,
    parent_type: &FsType,
    name: &str,
    required_mnt_id: Option<u64>,
    link_profile: Option<Profile>,
) -> Result<(fs::Stat, FsType)> {
    let st = match fs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Err(Error::new(ErrorKind::NotFound, "entry not found")),
        Err(e) => return Err(map_errno(e)),
    };
    if let Some(want_mnt) = required_mnt_id {
        check_child_mount_id(parent_fd, name, want_mnt)?;
    }
    let file_type = FileType::from_raw_mode(st.st_mode);
    if file_type == FileType::Symlink && link_profile == Some(Profile::NoLinks) {
        return Err(Error::policy_denied(
            PolicyReason::LinkRefused,
            "symbolic link refused under no-links/v0",
        ));
    }
    let id = stat_object_id(&st);
    let same_device = matches!(
        (parent_id, &id),
        (ObjectId::Unix { device: p, .. }, ObjectId::Unix { device: c, .. }) if p == c
    );
    #[cfg(test)]
    let test_type = fstype_fault::marked(&id);
    #[cfg(not(test))]
    let test_type: Option<FsType> = None;
    let entry_type = if let Some(t) = test_type {
        t
    } else if same_device {
        parent_type.clone()
    } else {
        mounted_entry_fstype(parent_fd, parent_id, parent_type, name, file_type, &id)?
    };
    entry_type.require(Guarantee::Resolve)?;
    entry_type.require(Guarantee::Identity)?;
    Ok((st, entry_type))
}

/// The filesystem type of an entry on another device than its parent, read
/// from a no-follow handle opened only to classify it (directory-only for a
/// directory; `O_PATH` for anything else on Linux). Elsewhere a
/// non-directory on another device cannot be classified without a data
/// open, so it is refused.
fn mounted_entry_fstype(
    parent_fd: &OwnedFd,
    parent_id: &ObjectId,
    parent_type: &FsType,
    name: &str,
    file_type: FileType,
    observed: &ObjectId,
) -> Result<FsType> {
    let flags = if file_type == FileType::Directory {
        traverse_dir_flags()
    } else {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "the filesystem type of a non-directory on another device cannot be read",
            ));
        }
    };
    let fd = fs::openat(parent_fd, name, flags, Mode::empty()).map_err(map_errno)?;
    let st = fs::fstat(&fd).map_err(map_errno)?;
    if stat_object_id(&st) != *observed {
        return Err(Error::new(
            ErrorKind::Io,
            "an observed entry changed while its filesystem type was read",
        ));
    }
    Ok(fstype_below(parent_id, parent_type, observed, fd.as_fd()))
}

#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_object_id(st: &fs::Stat) -> ObjectId {
    ObjectId::Unix {
        device: stat_device(st),
        inode: st.st_ino as u64,
    }
}

/// Darwin `st_dev` is a signed 32-bit `dev_t`; widen it unsigned so a high-bit
/// device number is not sign-extended into the 64-bit identity.
#[cfg(target_vendor = "apple")]
fn stat_device(st: &fs::Stat) -> u64 {
    widen_darwin_dev(st.st_dev)
}

#[cfg(target_vendor = "apple")]
#[allow(clippy::cast_sign_loss)]
const fn widen_darwin_dev(raw: i32) -> u64 {
    raw as u32 as u64
}

#[cfg(not(target_vendor = "apple"))]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_device(st: &fs::Stat) -> u64 {
    st.st_dev as u64
}

fn sanitize_root_path(path: &Path) -> Result<&OsStr> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "root path must not be empty or contain NUL",
        ));
    }
    let mut trimmed = raw;
    while trimmed.len() > 1 && trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed == b".." || trimmed.ends_with(b"/.") || trimmed.ends_with(b"/..") {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "root path must not end with dot or dot-dot segments",
        ));
    }
    Ok(OsStr::from_bytes(trimmed))
}

fn classify_root_open_error(path: &OsStr, open_err: Errno) -> Error {
    if open_err == Errno::NOENT {
        return Error::new(ErrorKind::NotFound, "root directory not found");
    }
    if matches!(open_err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK) {
        if let Ok(st) = fs::statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW) {
            return match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => {
                    Error::policy_denied(PolicyReason::LinkRefused, "root leaf is a symbolic link")
                }
                FileType::Fifo
                | FileType::Socket
                | FileType::CharacterDevice
                | FileType::BlockDevice => {
                    Error::policy_denied(PolicyReason::SpecialFile, "root leaf is a special file")
                }
                FileType::RegularFile => {
                    Error::new(ErrorKind::WrongType, "root leaf is a regular file")
                }
                _ => map_errno(open_err),
            };
        }
    }
    map_errno(open_err)
}

fn map_errno(err: Errno) -> Error {
    match err {
        Errno::NOENT => Error::new(ErrorKind::NotFound, "entry not found"),
        Errno::EXIST => Error::new(ErrorKind::AlreadyExists, "entry already exists"),
        Errno::NOTDIR | Errno::ISDIR => {
            Error::new(ErrorKind::WrongType, "object type does not match operation")
        }
        Errno::LOOP => Error::policy_denied(PolicyReason::LinkRefused, "symbolic link refused"),
        Errno::NAMETOOLONG => Error::new(ErrorKind::InvalidName, "name too long"),
        _ => Error::new(ErrorKind::Io, "operating-system I/O failure"),
    }
}

/// Mount id of the held root, used only to decide whether `no_xdev` is
/// available. `None` makes every `no_xdev` request `unsupported_capability`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn query_fd_mount_id(fd: impl AsFd) -> Option<u64> {
    use rustix::fs::{statx, StatxFlags};
    statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .ok()
        .and_then(|s| (s.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(s.stx_mnt_id))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn query_fd_mount_id(_fd: impl AsFd) -> Option<u64> {
    None
}

/// Compare a statx result's mount id with the held root's (`no_xdev`).
///
/// Fails closed: a result without `STATX_MNT_ID` is `io_error`, never a pass.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn compare_mount_id(stx: &rustix::fs::Statx, want_mnt: u64) -> Result<()> {
    use rustix::fs::StatxFlags;
    if stx.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(Error::new(
            ErrorKind::Io,
            "mount id unavailable under no_xdev",
        ));
    }
    if stx.stx_mnt_id != want_mnt {
        return Err(Error::policy_denied(
            PolicyReason::CrossDevice,
            "crossed mount boundary under no_xdev",
        ));
    }
    Ok(())
}

/// Post-open `no_xdev` check on an opened handle. Any statx failure is `io_error`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_fd_mount_id(fd: &OwnedFd, want_mnt: u64) -> Result<()> {
    use rustix::fs::{statx, StatxFlags};
    let stx = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|_| Error::new(ErrorKind::Io, "mount id query failed under no_xdev"))?;
    compare_mount_id(&stx, want_mnt)
}

/// Pre-open `no_xdev` check on a child entry. An absent entry is `not_found`;
/// any other statx failure is `io_error`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_child_mount_id(parent_fd: &OwnedFd, name: &str, want_mnt: u64) -> Result<()> {
    use rustix::fs::{statx, StatxFlags};
    let stx = statx(
        parent_fd,
        name,
        AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::MNT_ID,
    )
    .map_err(|e| match e {
        Errno::NOENT => Error::new(ErrorKind::NotFound, "component not found"),
        _ => Error::new(ErrorKind::Io, "mount id query failed under no_xdev"),
    })?;
    compare_mount_id(&stx, want_mnt)
}

// Without a mount-id mechanism the root reports no mount id, so `no_xdev` is
// refused before any walk; if a mount id were ever required here, fail closed.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn check_fd_mount_id(_fd: &OwnedFd, _want_mnt: u64) -> Result<()> {
    Err(Error::new(
        ErrorKind::Io,
        "mount id unavailable under no_xdev",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn check_child_mount_id(_parent_fd: &OwnedFd, _name: &str, _want_mnt: u64) -> Result<()> {
    Err(Error::new(
        ErrorKind::Io,
        "mount id unavailable under no_xdev",
    ))
}

/// The filesystem type of a directory opened below `parent`, read from the
/// child's own handle.
///
/// One FUSE lookup is reused: a FUSE child on the same device as a parent
/// already classified from the FUSE magic is on the same FUSE superblock, so
/// the mountinfo lookup is not repeated for every component.
fn fstype_below(
    parent: &ObjectId,
    parent_type: &FsType,
    child: &ObjectId,
    child_fd: BorrowedFd<'_>,
) -> FsType {
    #[cfg(test)]
    if let Some(t) = fstype_fault::marked(child) {
        return t;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(st) = fs::fstatfs(child_fd) else {
            return FsType::unknown();
        };
        #[allow(clippy::unnecessary_cast)]
        let magic = st.f_type as u64;
        let same_device = matches!(
            (parent, child),
            (ObjectId::Unix { device: p, .. }, ObjectId::Unix { device: c, .. }) if p == c
        );
        if magic == crate::fstype::FUSE_SUPER_MAGIC && same_device && parent_type.is_fuse() {
            return parent_type.clone();
        }
        FsType::from_linux_magic(magic, || fuse_mount_type(child_fd))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (parent, parent_type, child);
        detect_fstype(child_fd)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_fstype(fd: BorrowedFd<'_>) -> FsType {
    let Ok(st) = fs::fstatfs(fd) else {
        return FsType::unknown();
    };
    #[allow(clippy::unnecessary_cast)]
    let magic = st.f_type as u64;
    FsType::from_linux_magic(magic, || fuse_mount_type(fd))
}

/// Largest mountinfo read when telling virtiofs apart from other FUSE mounts.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MOUNTINFO_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The mountinfo type of the mount holding `fd`, keyed by the mount ID read
/// from `fd`. `None` (refused as FUSE) if the ID is unavailable, the file is
/// not procfs, it cannot be read within the bound, or no line has that ID.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fuse_mount_type(fd: BorrowedFd<'_>) -> Option<String> {
    const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    let mount_id = query_fd_mount_id(fd)?;
    let info_fd = fs::openat(
        CWD,
        "/proc/self/mountinfo",
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    #[allow(clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&info_fd).ok()?.f_type as u64;
    if magic != PROC_SUPER_MAGIC {
        return None;
    }
    let mut text = Vec::new();
    let read = File::from(info_fd)
        .take(MOUNTINFO_MAX_BYTES + 1)
        .read_to_end(&mut text)
        .ok()?;
    if read as u64 > MOUNTINFO_MAX_BYTES {
        return None;
    }
    crate::fstype::mountinfo_fstype(&text, mount_id)
}

#[cfg(target_vendor = "apple")]
fn detect_fstype(fd: BorrowedFd<'_>) -> FsType {
    /// `MNT_LOCAL` from `<sys/mount.h>`.
    const MNT_LOCAL: u32 = 0x0000_1000;
    let Ok(st) = fs::fstatfs(fd) else {
        return FsType::unknown();
    };
    #[allow(clippy::cast_sign_loss)]
    let name: String = st
        .f_fstypename
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| char::from(*c as u8))
        .collect();
    #[allow(clippy::unnecessary_cast)]
    let local = (st.f_flags as u32) & MNT_LOCAL != 0;
    FsType::from_darwin(&name, local)
}

/// Other Unix hosts are not graded: every filesystem type is refused there.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn detect_fstype(_fd: BorrowedFd<'_>) -> FsType {
    FsType::ungraded_host()
}

#[cfg(test)]
mod tests {
    use super::fault;
    use crate::{
        AdversaryLevel, ErrorKind, Operation, PolicyReason, Profile, RequestCapabilities, Root,
        RootOptions,
    };
    use rustix::io::Errno;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Short temp root: Unix socket paths are limited to ~104 bytes on macOS.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            // Claim a fresh directory exclusively; never adopt (and later
            // erase) one that already exists.
            loop {
                let dir = std::env::temp_dir().join(format!(
                    "fsp-u-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::create_dir(&dir) {
                    Ok(()) => return Self(dir),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create {}: {e}", dir.display()),
                }
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A walk fixture: `root/a/sub/file.txt`, with `outside/sentinel` beside
    /// the root.
    fn walk_fixture(s: &Scratch) -> (PathBuf, Root) {
        let root_dir = s.0.join("root");
        std::fs::create_dir_all(root_dir.join("a/sub")).unwrap();
        std::fs::write(root_dir.join("a/sub/file.txt"), b"in").unwrap();
        std::fs::write(root_dir.join("a/top.txt"), b"top").unwrap();
        std::fs::create_dir_all(s.0.join("outside")).unwrap();
        std::fs::write(s.0.join("outside/sentinel"), b"out").unwrap();
        let root = Root::open(&root_dir).unwrap();
        (root_dir, root)
    }

    #[test]
    fn walk_descent_into_replaced_directory_is_refused() {
        use super::walk_fault;
        let cases: [(&'static str, ErrorKind, Option<PolicyReason>); 3] = [
            (
                "symlink",
                ErrorKind::PolicyDenied,
                Some(PolicyReason::LinkRefused),
            ),
            ("file", ErrorKind::WrongType, None),
            (
                "fifo",
                ErrorKind::PolicyDenied,
                Some(PolicyReason::SpecialFile),
            ),
        ];
        for profile in [Profile::NoLinks, Profile::Containment] {
            for (replacement, kind, reason) in cases {
                let s = Scratch::new();
                let (root_dir, root) = walk_fixture(&s);
                let sub = root_dir.join("a/sub");
                let outside = s.0.join("outside");
                // Swap a/sub after the listing of a observed it as a
                // directory, just before its descent open.
                walk_fault::arm(move |_, name| {
                    if name == "sub" && sub.is_dir() {
                        std::fs::remove_dir_all(&sub).unwrap();
                        match replacement {
                            "symlink" => std::os::unix::fs::symlink(&outside, &sub).unwrap(),
                            "file" => std::fs::write(&sub, b"f").unwrap(),
                            _ => assert!(std::process::Command::new("mkfifo")
                                .arg(&sub)
                                .status()
                                .unwrap()
                                .success()),
                        }
                    }
                });
                let got = root.walk(profile, "a", 16, 3);
                walk_fault::disarm();
                let err = got.expect_err(replacement);
                assert_eq!((err.kind(), err.reason()), (kind, reason), "{replacement}");
                assert_eq!(
                    err.observed_path(),
                    Some(&["a".to_owned(), "sub".to_owned()][..]),
                    "{profile:?} {replacement}"
                );
            }
        }
    }

    fn object_id_of(path: &std::path::Path) -> crate::ObjectId {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).unwrap();
        crate::ObjectId::Unix {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }

    /// Clears the filesystem-type marks when dropped.
    struct Unmark;

    impl Drop for Unmark {
        fn drop(&mut self) {
            super::fstype_fault::mark(None);
        }
    }

    /// A tree where `o` and `r` are on a filesystem type that refuses
    /// identity (as overlayfs does) and `t` and `o/m` on one that allows it.
    fn identity_split_fixture(s: &Scratch) -> (Root, Unmark) {
        use super::fstype_fault;
        use crate::fstype::FsType;
        let root_dir = s.0.join("root");
        for d in ["o/m", "r", "t"] {
            std::fs::create_dir_all(root_dir.join(d)).unwrap();
        }
        std::fs::write(root_dir.join("t/f"), b"target").unwrap();
        std::fs::write(root_dir.join("r/g"), b"refused").unwrap();
        std::fs::write(root_dir.join("o/plain"), b"plain").unwrap();
        std::os::unix::fs::symlink("../t/f", root_dir.join("o/ln")).unwrap();
        std::os::unix::fs::symlink("../r/g", root_dir.join("o/bad")).unwrap();
        let root = Root::open(&root_dir).unwrap();
        fstype_fault::mark(None);
        for d in ["o", "r"] {
            fstype_fault::mark_as(
                object_id_of(&root_dir.join(d)),
                FsType::for_test("overlayfs", false),
            );
        }
        for d in ["t", "o/m"] {
            fstype_fault::mark_as(
                object_id_of(&root_dir.join(d)),
                FsType::for_test("ext4", true),
            );
        }
        (root, Unmark)
    }

    #[test]
    fn open_regular_applies_identity_to_a_followed_links_target_parent() {
        let s = Scratch::new();
        let (root, _unmark) = identity_split_fixture(&s);
        let root_dir = s.0.join("root");
        // A final link in an identity-refused parent, into an
        // identity-capable directory: the target's parent is the one used.
        let opened = root
            .open_regular(Profile::Containment, "o/ln")
            .expect("link into an identity-capable directory");
        assert_eq!(opened.parent_identity, object_id_of(&root_dir.join("t")));
        // A link into an identity-refused directory is refused.
        let err = root
            .open_regular(Profile::Containment, "o/bad")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability, "{err}");
        // A non-link leaf (or a missing one) in the refused parent is refused
        // before it is opened.
        for name in ["o/plain", "o/missing"] {
            let err = root.open_regular(Profile::Containment, name).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::UnsupportedCapability,
                "{name}: {err}"
            );
        }
        // Lookup never follows the final link: its parent is refused.
        let err = root.lookup(Profile::Containment, "o/ln").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability, "{err}");
    }

    #[test]
    fn open_regular_rechecks_the_parent_after_a_link_is_swapped_for_a_file() {
        use super::leaf_fault;
        let s = Scratch::new();
        let (root, _unmark) = identity_split_fixture(&s);
        let link = s.0.join("root/o/ln");
        let swapped = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = swapped.clone();
        // The final link is replaced by a regular file after it was seen as a
        // link and before the leaf open: the opened leaf sits directly in the
        // identity-refused parent.
        leaf_fault::arm(move |name| {
            if name == "ln" && !flag.replace(true) {
                std::fs::remove_file(&link).unwrap();
                std::fs::write(&link, b"swapped").unwrap();
            }
        });
        let got = root.open_regular(Profile::Containment, "o/ln");
        leaf_fault::disarm();
        assert!(swapped.get(), "the leaf-open hook never ran");
        let Err(err) = got else {
            panic!("swapped leaf in a refused parent was opened");
        };
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability, "{err}");
        assert_eq!(err.filesystem(), Some("overlayfs"), "{err}");
    }

    #[test]
    fn lookup_refuses_an_identity_refused_parent_even_over_a_capable_mount() {
        let s = Scratch::new();
        let (root, _unmark) = identity_split_fixture(&s);
        // o/m is classified identity-capable, as a mount point would be, but
        // its parent o is not: the lookup is refused on the parent.
        for profile in [Profile::NoLinks, Profile::Containment] {
            let err = root.lookup(profile, "o/m").unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::UnsupportedCapability,
                "{profile:?}: {err}"
            );
            assert_eq!(err.filesystem(), Some("overlayfs"), "{profile:?}: {err}");
        }
        // The same mount point seen from a capable parent is observed.
        assert!(root.lookup(Profile::NoLinks, "t/f").is_ok());
    }

    #[test]
    fn read_dir_metadata_vanished_entry_is_io_error() {
        use super::read_dir_fault;
        use crate::ReadDirOptions;
        let s = Scratch::new();
        let root_dir = s.0.join("root");
        std::fs::create_dir_all(root_dir.join("d")).unwrap();
        std::fs::write(root_dir.join("d/a"), b"a").unwrap();
        std::fs::write(root_dir.join("d/b"), b"b").unwrap();
        let root = Root::open(&root_dir).unwrap();
        let dir = root_dir.join("d");
        let removed = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = removed.clone();
        read_dir_fault::arm(move |name| {
            if !flag.replace(true) {
                std::fs::remove_file(dir.join(name)).unwrap();
            }
        });
        let opts = ReadDirOptions {
            metadata: true,
            ..ReadDirOptions::default()
        };
        let got = root.read_dir_listing(Profile::NoLinks, "d", &opts);
        read_dir_fault::disarm();
        assert!(removed.get(), "the metadata hook never ran");
        let err = got.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io, "{err}");
    }

    #[test]
    fn walk_refuses_a_traversed_directory_of_a_refused_type() {
        use super::fstype_fault;
        use std::os::unix::fs::MetadataExt;
        let s = Scratch::new();
        let (root_dir, root) = walk_fixture(&s);
        let meta = std::fs::metadata(root_dir.join("a/sub")).unwrap();
        fstype_fault::mark(Some(crate::ObjectId::Unix {
            device: meta.dev(),
            inode: meta.ino(),
        }));
        let refused = root.walk(Profile::NoLinks, "a", 16, 3);
        // At max_depth the directory is reported, never opened: no refusal.
        let pruned = root.walk(Profile::NoLinks, "a", 16, 1);
        fstype_fault::mark(None);
        let err = refused.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
        assert_eq!(err.filesystem(), Some("unknown"));
        assert_eq!(
            err.observed_path(),
            None,
            "unsupported_capability never names a path"
        );
        let pruned = pruned.unwrap();
        assert!(pruned.depth_pruned);
        assert_eq!(pruned.entries.len(), 2);
        // The unmarked tree walks completely.
        let all = root.walk(Profile::NoLinks, "a", 16, 3).unwrap();
        assert_eq!(all.entries.len(), 3);
    }

    #[test]
    fn socket_leaf_and_intermediate_are_special_file() {
        let s = Scratch::new();
        let _listener = std::os::unix::net::UnixListener::bind(s.0.join("sock")).unwrap();
        let root = Root::open(&s.0).unwrap();

        let leaf = root
            .open_read(Profile::Containment, "sock", 16)
            .unwrap_err();
        assert_eq!(leaf.kind(), ErrorKind::PolicyDenied);
        assert_eq!(leaf.reason(), Some(PolicyReason::SpecialFile));

        let mid = root
            .open_read(Profile::Containment, "sock/x", 16)
            .unwrap_err();
        assert_eq!(mid.kind(), ErrorKind::PolicyDenied);
        assert_eq!(mid.reason(), Some(PolicyReason::SpecialFile));
    }

    #[test]
    fn root_path_validation_precedes_capability_selection() {
        let no_xdev = RootOptions {
            capabilities: RequestCapabilities {
                no_xdev: true,
                adversary: AdversaryLevel::StableTree,
            },
            expected_identity: None,
        };
        for bad in ["", "a/..", "a/.", ".."] {
            let err = Root::open_with(bad, &no_xdev).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidName, "{bad:?}");
        }
        let s = Scratch::new();
        let err = Root::open_with(&s.0, &no_xdev).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability);
    }

    #[test]
    fn create_post_fstat_failure_is_unknown_mutation_outcome() {
        let s = Scratch::new();
        let root = Root::open(&s.0).unwrap();
        fault::arm(fault::CreateFault::PostCreateFstat);
        let err = root
            .create_exclusive(Profile::Containment, "f")
            .unwrap_err();
        fault::disarm();
        assert_eq!(err.kind(), ErrorKind::UnknownMutationOutcome);
        assert!(s.0.join("f").exists());
    }

    #[test]
    fn create_nondefinite_errno_after_create_is_unknown_mutation_outcome() {
        let s = Scratch::new();
        let root = Root::open(&s.0).unwrap();
        for (i, errno) in [Errno::IO, Errno::INTR, Errno::TIMEDOUT, Errno::STALE]
            .into_iter()
            .enumerate()
        {
            let name = format!("f{i}");
            fault::arm(fault::CreateFault::ErrnoAfterCreate(errno));
            let err = root
                .create_exclusive(Profile::Containment, &name)
                .unwrap_err();
            fault::disarm();
            assert_eq!(err.kind(), ErrorKind::UnknownMutationOutcome, "{errno:?}");
            assert!(s.0.join(&name).exists());
        }
    }

    #[test]
    fn create_nondefinite_errno_without_create_is_io_error() {
        let s = Scratch::new();
        let root = Root::open(&s.0).unwrap();
        fault::arm(fault::CreateFault::ErrnoWithoutCreate(Errno::IO));
        let err = root
            .create_exclusive(Profile::Containment, "f")
            .unwrap_err();
        fault::disarm();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert!(!s.0.join("f").exists());
    }

    #[test]
    fn create_definite_errno_keeps_its_category() {
        let s = Scratch::new();
        let root = Root::open(&s.0).unwrap();
        // Definite errnos are not re-inspected even if the entry is present.
        for (errno, want) in [
            (Errno::EXIST, ErrorKind::AlreadyExists),
            (Errno::NOSPC, ErrorKind::Io),
            (Errno::ACCESS, ErrorKind::Io),
            (Errno::NOENT, ErrorKind::NotFound),
        ] {
            let name = format!("d{}", errno.raw_os_error());
            fault::arm(fault::CreateFault::ErrnoAfterCreate(errno));
            let err = root
                .create_exclusive(Profile::Containment, &name)
                .unwrap_err();
            fault::disarm();
            assert_eq!(err.kind(), want, "{errno:?}");
        }
    }

    #[test]
    fn capability_cells_name_the_issued_flags() {
        let s = Scratch::new();
        let root = Root::open(&s.0).unwrap();
        let caps = root.capabilities();
        let mech = |op: Operation| {
            caps.cells
                .iter()
                .find(|c| c.operation == op)
                .unwrap()
                .kernel_mechanism
                .clone()
        };
        assert!(mech(Operation::OpenRoot).contains("O_NOCTTY"));
        let read = mech(Operation::OpenRead);
        assert!(read.contains("O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC"));
        if cfg!(target_os = "linux") {
            assert!(read.contains("O_PATH|O_DIRECTORY|O_NOFOLLOW"));
        }
        if cfg!(target_vendor = "apple") {
            assert!(read.contains("O_EXEC|O_DIRECTORY|O_NOFOLLOW"));
        }
        assert!(mech(Operation::CreateExclusive).contains("O_CREAT|O_EXCL|O_NOFOLLOW"));
        for cell in &caps.cells {
            assert!(!cell.kernel_mechanism.is_empty() && cell.kernel_mechanism.len() <= 256);
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn darwin_device_widens_unsigned() {
        assert_eq!(super::widen_darwin_dev(-1), 0xFFFF_FFFF);
        assert_eq!(super::widen_darwin_dev(i32::MIN), 0x8000_0000);
        assert_eq!(super::widen_darwin_dev(0x0100_0004), 0x0100_0004);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn mount_id_checks_fail_closed() {
        let s = Scratch::new();
        let fd = rustix::fs::open(
            &s.0,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let Some(mnt) = super::query_fd_mount_id(&fd) else {
            return;
        };
        assert!(super::check_fd_mount_id(&fd, mnt).is_ok());
        let cross = super::check_fd_mount_id(&fd, mnt.wrapping_add(1)).unwrap_err();
        assert_eq!(cross.reason(), Some(PolicyReason::CrossDevice));
        let missing = super::check_child_mount_id(&fd, "absent", mnt).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
        // A statx result without STATX_MNT_ID never passes.
        let mut stx = rustix::fs::statx(
            &fd,
            "",
            rustix::fs::AtFlags::EMPTY_PATH,
            rustix::fs::StatxFlags::MNT_ID,
        )
        .unwrap();
        stx.stx_mask &= !rustix::fs::StatxFlags::MNT_ID.bits();
        let err = super::compare_mount_id(&stx, mnt).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
    }

    /// The search-only spelling rule: an ASCII name with letters is accepted
    /// only where no other-case variant reaches the same object; an ASCII
    /// name without letters unless it has a `~`; never a non-ASCII name.
    #[test]
    fn lookup_is_exact_needs_case_exact_ascii_lookup() {
        use rustix::fs::{self, Mode, OFlags};
        let s = Scratch::new();
        for name in ["StartFolder", "2026-12", "abc~1", "12~1", "Caf\u{e9}"] {
            std::fs::create_dir(s.0.join(name)).unwrap();
        }
        let insensitive = std::fs::symlink_metadata(s.0.join("startfolder")).is_ok();
        let parent = fs::open(&s.0, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let stat = |name: &str| fs::stat(s.0.join(name)).unwrap();
        assert_eq!(
            super::lookup_is_exact(&parent, "StartFolder", &stat("StartFolder")),
            !insensitive,
            "a case-insensitive directory must not verify a name with letters"
        );
        assert!(super::lookup_is_exact(&parent, "2026-12", &stat("2026-12")));
        // A FAT short name has a `~`: with letters, the case check decides;
        // without, it is refused.
        assert_eq!(
            super::lookup_is_exact(&parent, "abc~1", &stat("abc~1")),
            !insensitive
        );
        assert!(!super::lookup_is_exact(&parent, "12~1", &stat("12~1")));
        assert!(!super::lookup_is_exact(
            &parent,
            "Caf\u{e9}",
            &stat("Caf\u{e9}")
        ));
        // Another object under the other-case name does not alias this one.
        if !insensitive {
            std::fs::create_dir(s.0.join("startfolder")).unwrap();
            assert!(super::lookup_is_exact(
                &parent,
                "StartFolder",
                &stat("StartFolder")
            ));
        }
    }

    /// A spelling is accepted only when it names the child in `parent` now:
    /// a directory moved under another parent after it was opened is refused,
    /// not reported by its new name.
    #[test]
    fn stored_spelling_refuses_a_child_moved_away() {
        use rustix::fs::{self, Mode, OFlags};
        let s = Scratch::new();
        std::fs::create_dir_all(s.0.join("p/A")).unwrap();
        std::fs::create_dir(s.0.join("q")).unwrap();
        let dir = OFlags::RDONLY | OFlags::DIRECTORY;
        let parent = fs::open(s.0.join("p"), dir, Mode::empty()).unwrap();
        let child = fs::open(s.0.join("p/A"), dir, Mode::empty()).unwrap();
        assert_eq!(super::stored_spelling(&parent, &child, "A").unwrap(), "A");
        std::fs::rename(s.0.join("p/A"), s.0.join("q/B")).unwrap();
        let err = super::stored_spelling(&parent, &child, "A").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io, "{err}");
    }
}
