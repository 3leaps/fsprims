// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unix (`rustix`) implementation of held-root operations for `fsprims-root`.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use fsprims_core::{
    admitted_components, validate_observed_entry_name, AdversaryLevel, BackendId, Capabilities,
    CapabilityCell, DirEntry, EnforcementMode, Error, ErrorKind, FileKind, ObjectId,
    ObservationPoint, Operation, PolicyReason, Profile, RequestCapabilities, Result, Stat,
};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;

use crate::{next_generation, CreateOptions, HeldFile, ReadDirOptions, ReadOptions, RootOptions};

/// Darwin `O_EXEC`; combined with `O_DIRECTORY` this is `O_SEARCH` (traverses `0o111` dirs).
#[cfg(target_vendor = "apple")]
const APPLE_O_EXEC: u32 = 0x4000_0000;

#[derive(Debug)]
pub(crate) struct OsRoot {
    fd: OwnedFd,
    identity: ObjectId,
    mount_id: Option<u64>,
    filesystem: String,
    lifetime_generation: u64,
}

#[derive(Debug)]
pub(crate) struct OsHeldFile {
    file: File,
    identity: ObjectId,
    kind: FileKind,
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

    pub(crate) fn identity(&self) -> ObjectId {
        self.identity
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        let st = fs::fstat(&self.file).map_err(map_errno)?;
        let byte_length = if self.kind == FileKind::RegularFile {
            Some(
                u64::try_from(st.st_size)
                    .map_err(|_| Error::new(ErrorKind::Io, "negative file size from fstat"))?,
            )
        } else {
            None
        };
        Ok(Stat {
            kind: self.kind,
            identity: stat_object_id(&st),
            byte_length,
        })
    }
}

impl OsRoot {
    pub(crate) fn open(path: &Path, opts: &RootOptions) -> Result<Self> {
        if opts.capabilities.no_xdev
            || opts.capabilities.adversary == AdversaryLevel::ConcurrentRenameResistant
        {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "requested capability is unsupported for open_root",
            ));
        }

        let sanitized = sanitize_root_path(path)?;
        let open_flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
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
        if let Some(expected) = &opts.expected_identity {
            if expected != &identity {
                return Err(Error::new(
                    ErrorKind::Io,
                    "opened root identity did not match expected_identity",
                ));
            }
        }

        let mount_id = query_fd_mount_id(&fd);
        let filesystem = detect_filesystem_name(&fd);

        Ok(Self {
            fd,
            identity,
            mount_id,
            filesystem,
            lifetime_generation: next_generation(),
        })
    }

    pub(crate) fn identity(&self) -> ObjectId {
        self.identity
    }

    pub(crate) fn lifetime_generation(&self) -> u64 {
        self.lifetime_generation
    }

    pub(crate) fn stat(&self) -> Result<Stat> {
        let st = fs::fstat(&self.fd).map_err(map_errno)?;
        Ok(Stat {
            kind: FileKind::Directory,
            identity: stat_object_id(&st),
            byte_length: None,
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
                (
                    Operation::CreateExclusive,
                    ObservationPoint::ParentAdmission,
                ),
                (Operation::ReadDir, ObservationPoint::DirectoryEnumeration),
                (Operation::Stat, ObservationPoint::HeldHandleStat),
                (Operation::SameObject, ObservationPoint::IdentityComparison),
            ] {
                cells.push(CapabilityCell {
                    os: os_name.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    filesystem: self.filesystem.clone(),
                    backend,
                    operation,
                    profile,
                    observation_point: obs,
                    adversary_level: AdversaryLevel::StableTree,
                    enforcement: EnforcementMode::ManualStepwise,
                    kernel_mechanism: "openat(O_NOFOLLOW|O_CLOEXEC) handle stack".to_owned(),
                    evidence_refs: vec!["evidence:ddr-0001-capprobe".to_owned()],
                    no_xdev: crate::NO_XDEV_QUALIFIED && self.mount_id.is_some(),
                });
            }
        }
        Capabilities {
            profiles: crate::SUPPORTED_PROFILES.to_vec(),
            no_xdev_supported: crate::NO_XDEV_QUALIFIED && self.mount_id.is_some(),
            filesystem: self.filesystem.clone(),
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
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<(OwnedFd, ObjectId)> = vec![(root_dup, self.identity)];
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
                    opts.max_symlink_hops,
                )?;
                if pending.is_empty() {
                    return Err(Error::new(
                        ErrorKind::WrongType,
                        "resolved object is a directory, not a regular file",
                    ));
                }
                continue;
            }

            let (current_fd, _) = stack.last().expect("root handle stays on stack");
            if let Some(want_mnt) = required_mnt_id {
                check_child_mount_id(current_fd, &component, want_mnt)?;
            }

            let leaf_flags = OFlags::RDONLY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY
                | OFlags::CLOEXEC;
            match fs::openat(current_fd, &component, leaf_flags, Mode::empty()) {
                Ok(fd) => {
                    if let Some(want_mnt) = required_mnt_id {
                        if let Some(actual_mnt) = query_fd_mount_id(&fd) {
                            if actual_mnt != want_mnt {
                                return Err(Error::policy_denied(
                                    PolicyReason::CrossDevice,
                                    "crossed mount boundary under no_xdev",
                                ));
                            }
                        }
                    }
                    let st = fs::fstat(&fd).map_err(map_errno)?;
                    match FileType::from_raw_mode(st.st_mode) {
                        FileType::RegularFile => {
                            fs::fcntl_setfl(&fd, OFlags::RDONLY).map_err(|_| {
                                Error::new(
                                    ErrorKind::Io,
                                    "failed to clear O_NONBLOCK on regular file",
                                )
                            })?;
                            let id = stat_object_id(&st);
                            let mut file = File::from(fd);
                            let bytes = read_bounded(&mut file, opts.max_bytes)?;
                            let held = HeldFile::new(OsHeldFile {
                                file,
                                identity: id,
                                kind: FileKind::RegularFile,
                            });
                            return Ok((bytes, held));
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
                Err(Errno::ISDIR) => {
                    return Err(Error::new(
                        ErrorKind::WrongType,
                        "expected regular file, found directory",
                    ));
                }
                Err(Errno::NOENT) => {
                    return Err(Error::new(ErrorKind::NotFound, "file not found"));
                }
                Err(e) => {
                    expand_or_refuse_non_dir(
                        current_fd,
                        &component,
                        e,
                        profile,
                        &mut pending,
                        &mut hops,
                        opts.max_symlink_hops,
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

        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<(OwnedFd, ObjectId)> = vec![(root_dup, self.identity)];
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

        let (parent_fd, _) = stack.last().expect("root handle stays on stack");
        let create_flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match fs::openat(parent_fd, *leaf, create_flags, Mode::from_raw_mode(0o600)) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "target entry already exists",
                ));
            }
            Err(e) => return Err(map_errno(e)),
        };

        let st = match fs::fstat(&fd) {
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
        }))
    }

    pub(crate) fn read_dir(
        &self,
        profile: Profile,
        name: &str,
        opts: &ReadDirOptions,
        enabled: &[Profile],
    ) -> Result<Vec<DirEntry>> {
        let components = admitted_components(name, profile, false)?;
        validate_hop_budget(opts.max_symlink_hops)?;
        crate::validate_entry_bound(opts.max_entries)?;
        let required_mnt_id =
            self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let root_dup = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0).map_err(map_errno)?;
        let mut stack: Vec<(OwnedFd, ObjectId)> = vec![(root_dup, self.identity)];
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

        let (target_dir, _) = stack.last().expect("root handle stays on stack");
        let stream_fd = fs::openat(
            target_dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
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

            let file_type = match entry.file_type() {
                FileType::Unknown => {
                    let st = fs::statat(target_dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(map_errno)?;
                    FileType::from_raw_mode(st.st_mode)
                }
                known => known,
            };
            let kind = match file_type {
                FileType::Directory => FileKind::Directory,
                FileType::RegularFile => FileKind::RegularFile,
                FileType::Symlink => FileKind::Symlink,
                _ => FileKind::Other,
            };
            entries.push(DirEntry {
                name: entry_name.to_owned(),
                kind,
            });
            if entries.len() > opts.max_entries {
                return Err(Error::new(
                    ErrorKind::BoundExceeded,
                    "directory entry count exceeds max_entries",
                ));
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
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
    stack: &mut Vec<(OwnedFd, ObjectId)>,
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
        let (current_fd, _) = stack.last().expect("non-empty stack");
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

    let (current_fd, _) = stack.last().expect("root handle stays on stack");
    if let Some(want_mnt) = required_mnt_id {
        check_child_mount_id(current_fd, component, want_mnt)?;
    }

    match fs::openat(current_fd, component, traverse_dir_flags(), Mode::empty()) {
        Ok(child_fd) => {
            if let Some(want_mnt) = required_mnt_id {
                if let Some(actual_mnt) = query_fd_mount_id(&child_fd) {
                    if actual_mnt != want_mnt {
                        return Err(Error::policy_denied(
                            PolicyReason::CrossDevice,
                            "crossed mount boundary under no_xdev",
                        ));
                    }
                }
            }
            let st = fs::fstat(&child_fd).map_err(map_errno)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    stack.push((child_fd, stat_object_id(&st)));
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
        Err(e) => expand_or_refuse_non_dir(
            current_fd, component, e, profile, pending, hops, max_hops, true,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_or_refuse_non_dir(
    current_fd: &OwnedFd,
    component: &str,
    open_err: Errno,
    profile: Profile,
    pending: &mut VecDeque<String>,
    hops: &mut u8,
    max_hops: u8,
    require_directory: bool,
) -> Result<()> {
    if matches!(open_err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK) {
        match fs::statat(current_fd, component, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => {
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
                    let target_str = std::str::from_utf8(raw_target.to_bytes()).map_err(|_| {
                        Error::new(ErrorKind::InvalidName, "non-UTF-8 symlink target")
                    })?;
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
                FileType::RegularFile => {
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
            Err(Errno::NOENT) => {
                return Err(Error::new(ErrorKind::NotFound, "component not found"));
            }
            Err(other) => return Err(map_errno(other)),
        }
    }
    Err(map_errno(open_err))
}

#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn stat_object_id(st: &fs::Stat) -> ObjectId {
    ObjectId::Unix {
        device: st.st_dev as u64,
        inode: st.st_ino as u64,
    }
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

#[cfg(any(target_os = "linux", target_os = "android"))]
fn query_fd_mount_id(fd: &OwnedFd) -> Option<u64> {
    use rustix::fs::{statx, StatxFlags};
    statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .ok()
        .and_then(|s| (s.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(s.stx_mnt_id))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn query_fd_mount_id(_fd: &OwnedFd) -> Option<u64> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_child_mount_id(parent_fd: &OwnedFd, name: &str, want_mnt: u64) -> Result<()> {
    use rustix::fs::{statx, StatxFlags};
    if let Ok(s) = statx(
        parent_fd,
        name,
        AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::MNT_ID,
    ) {
        if (s.stx_mask & StatxFlags::MNT_ID.bits() != 0) && s.stx_mnt_id != want_mnt {
            return Err(Error::policy_denied(
                PolicyReason::CrossDevice,
                "crossed mount boundary under no_xdev",
            ));
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn check_child_mount_id(_parent_fd: &OwnedFd, _name: &str, _want_mnt: u64) -> Result<()> {
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_filesystem_name(fd: &OwnedFd) -> String {
    let Ok(st) = fs::fstatfs(fd) else {
        return "unknown".to_owned();
    };
    #[allow(clippy::unnecessary_cast)]
    let magic = st.f_type as u64;
    match magic {
        0x794c_7630 => "overlayfs".to_owned(),
        0xef53 => "ext4".to_owned(),
        0x0102_1994 => "tmpfs".to_owned(),
        0x9123_683e => "btrfs".to_owned(),
        0x5846_5342 => "xfs".to_owned(),
        _ => format!("0x{magic:x}"),
    }
}

#[cfg(target_vendor = "apple")]
fn detect_filesystem_name(fd: &OwnedFd) -> String {
    let Ok(st) = fs::fstatfs(fd) else {
        return "unknown".to_owned();
    };
    let name: String = st
        .f_fstypename
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| char::from(*c as u8))
        .collect();
    if name.is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn detect_filesystem_name(_fd: &OwnedFd) -> String {
    "unix".to_owned()
}
