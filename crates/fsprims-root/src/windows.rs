// SPDX-License-Identifier: MIT OR Apache-2.0

//! Windows (`windows-sys` / `NtCreateFile`) implementation of held-root operations.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::OwnedHandle;
use std::path::Path;

use fsprims_core::{
    admitted_components, validate_observed_entry_name, AdversaryLevel, BackendId, Capabilities,
    CapabilityCell, DirEntry, EnforcementMode, Error, ErrorKind, FileKind, ObjectId,
    ObservationPoint, Operation, PolicyReason, Profile, RequestCapabilities, Result, Stat,
};

use crate::{next_generation, CreateOptions, HeldFile, ReadDirOptions, ReadOptions, RootOptions};

const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const SYMLINK_FLAG_RELATIVE: u32 = 0x1;

const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
const STATUS_STOPPED_ON_SYMLINK: i32 = 0x8000_002D_u32 as i32;
const STATUS_IO_REPARSE_TAG_NOT_HANDLED: i32 = 0xC000_0279_u32 as i32;

#[derive(Debug)]
pub(crate) struct OsRoot {
    handle: OwnedHandle,
    identity: ObjectId,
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

        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let mut wide = sanitize_windows_root_wide(&raw_wide)?;
        wide.push(0);

        let handle = ffi::open_root_handle(&wide)?;
        if !ffi::is_disk_handle(&handle) {
            return Err(Error::policy_denied(
                PolicyReason::SpecialFile,
                "root path does not reside on a disk filesystem",
            ));
        }
        let (attrs, tag) = ffi::tag_info(&handle)?;
        if (attrs & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
            let reason = if tag == IO_REPARSE_TAG_SYMLINK {
                PolicyReason::LinkRefused
            } else {
                PolicyReason::ReparseRefused
            };
            return Err(Error::policy_denied(
                reason,
                "root path is a symlink or reparse point",
            ));
        }
        if (attrs & ffi::ATTRIBUTE_DEVICE) != 0 {
            return Err(Error::policy_denied(
                PolicyReason::SpecialFile,
                "root path is a device",
            ));
        }
        if (attrs & ffi::ATTRIBUTE_DIRECTORY) == 0 {
            return Err(Error::new(
                ErrorKind::WrongType,
                "root path is not a directory",
            ));
        }

        let identity = ffi::file_id(&handle)?;
        if let Some(expected) = &opts.expected_identity {
            if expected != &identity {
                return Err(Error::new(
                    ErrorKind::Io,
                    "opened root identity did not match expected_identity",
                ));
            }
        }

        let filesystem = ffi::fs_name(&handle).unwrap_or_else(|_| "unknown".to_owned());

        Ok(Self {
            handle,
            identity,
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
        let id = ffi::file_id(&self.handle)?;
        Ok(Stat {
            kind: FileKind::Directory,
            identity: id,
            byte_length: None,
        })
    }

    pub(crate) fn capabilities(&self) -> Capabilities {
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
                    os: "windows".to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    filesystem: self.filesystem.clone(),
                    backend: BackendId::WindowsNtCreateFileWalk,
                    operation,
                    profile,
                    observation_point: obs,
                    adversary_level: AdversaryLevel::StableTree,
                    enforcement: EnforcementMode::ManualStepwise,
                    kernel_mechanism: "NtCreateFile(FILE_OPEN_REPARSE_POINT) handle stack"
                        .to_owned(),
                    evidence_refs: vec!["evidence:ddr-0001-capprobe".to_owned()],
                    no_xdev: false,
                });
            }
        }
        Capabilities {
            profiles: crate::SUPPORTED_PROFILES.to_vec(),
            no_xdev_supported: false,
            filesystem: self.filesystem.clone(),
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
        if caps.no_xdev || caps.adversary == AdversaryLevel::ConcurrentRenameResistant {
            return Err(Error::new(
                ErrorKind::UnsupportedCapability,
                "requested capability is unsupported on Windows",
            ));
        }
        Ok(())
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
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let root_dup = self
            .handle
            .try_clone()
            .map_err(|_| Error::new(ErrorKind::Io, "failed to duplicate root handle"))?;
        let mut stack: Vec<(OwnedHandle, ObjectId)> = vec![(root_dup, self.identity)];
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

            let (current_dir, _) = stack.last().expect("root handle stays on stack");
            match ffi::nt_open(
                current_dir,
                &component,
                ffi::READ_ACCESS,
                ffi::DISP_OPEN,
                ffi::OPT_OPEN_REPARSE_POINT,
            ) {
                Ok(h) => {
                    if !ffi::is_disk_handle(&h) {
                        return Err(Error::policy_denied(
                            PolicyReason::SpecialFile,
                            "special file refused",
                        ));
                    }
                    let (attrs, tag) = ffi::tag_info(&h)?;
                    if (attrs & ffi::ATTRIBUTE_DEVICE) != 0 {
                        return Err(Error::policy_denied(
                            PolicyReason::SpecialFile,
                            "device file refused",
                        ));
                    }
                    if (attrs & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
                        handle_reparse_point(
                            &h,
                            tag,
                            profile,
                            &mut pending,
                            &mut hops,
                            opts.max_symlink_hops,
                        )?;
                        continue;
                    }
                    if (attrs & ffi::ATTRIBUTE_DIRECTORY) != 0 {
                        return Err(Error::new(
                            ErrorKind::WrongType,
                            "expected regular file, found directory",
                        ));
                    }
                    let id = ffi::file_id(&h)?;
                    let mut file = File::from(h);
                    let bytes = read_bounded(&mut file, opts.max_bytes)?;
                    let held = HeldFile::new(OsHeldFile {
                        file,
                        identity: id,
                        kind: FileKind::RegularFile,
                    });
                    return Ok((bytes, held));
                }
                Err(st) => return Err(map_ntstatus(st)),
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
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let (leaf, parent_parts) = components
            .split_last()
            .expect("admitted_components never returns an empty slice");

        let root_dup = self
            .handle
            .try_clone()
            .map_err(|_| Error::new(ErrorKind::Io, "failed to duplicate root handle"))?;
        let mut stack: Vec<(OwnedHandle, ObjectId)> = vec![(root_dup, self.identity)];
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

        let (parent_dir, _) = stack.last().expect("root handle stays on stack");
        let h = match ffi::nt_open(
            parent_dir,
            leaf,
            ffi::WRITE_ACCESS,
            ffi::DISP_CREATE,
            ffi::OPT_NON_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        ) {
            Ok(h) => h,
            Err(STATUS_OBJECT_NAME_COLLISION) => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "target entry already exists",
                ));
            }
            Err(st) => return Err(map_ntstatus(st)),
        };

        let id = ffi::file_id(&h).map_err(|_| {
            Error::new(
                ErrorKind::UnknownMutationOutcome,
                "file was created but post-create FileIdInfo query failed",
            )
        })?;
        Ok(HeldFile::new(OsHeldFile {
            file: File::from(h),
            identity: id,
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
        self.check_traversal_capabilities(profile, enabled, opts.capabilities)?;

        let root_dup = self
            .handle
            .try_clone()
            .map_err(|_| Error::new(ErrorKind::Io, "failed to duplicate root handle"))?;
        let mut stack: Vec<(OwnedHandle, ObjectId)> = vec![(root_dup, self.identity)];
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

        let (target_dir, _) = stack.last().expect("root handle stays on stack");
        let scan_handle = ffi::nt_open(
            target_dir,
            "",
            ffi::DIR_ACCESS,
            ffi::DISP_OPEN,
            ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        )
        .map_err(map_ntstatus)?;

        let raw_entries = ffi::read_directory_entries(&scan_handle, target_dir)?;
        let mut entries = Vec::new();
        for (entry_name, kind) in raw_entries {
            validate_observed_entry_name(&entry_name)?;
            entries.push(DirEntry {
                name: entry_name,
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

fn step_directory(
    stack: &mut Vec<(OwnedHandle, ObjectId)>,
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
        if stack.len() <= 1 {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "dot-dot step escapes held root",
            ));
        }
        let (current_dir, _) = stack.last().expect("non-empty stack");
        let expected_parent_id = stack[stack.len() - 2].1;
        let parent_h = ffi::nt_open(
            current_dir,
            "..",
            ffi::READ_ATTRIBUTES,
            ffi::DISP_OPEN,
            ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        )
        .map_err(map_ntstatus)?;
        if ffi::file_id(&parent_h)? != expected_parent_id {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "physical parent identity diverged from held root stack",
            ));
        }
        stack.pop();
        return Ok(());
    }

    let (current_dir, _) = stack.last().expect("root handle stays on stack");
    let h = ffi::nt_open(
        current_dir,
        component,
        ffi::DIR_ACCESS,
        ffi::DISP_OPEN,
        ffi::OPT_OPEN_REPARSE_POINT,
    )
    .map_err(map_ntstatus)?;

    if !ffi::is_disk_handle(&h) {
        return Err(Error::policy_denied(
            PolicyReason::SpecialFile,
            "special file refused",
        ));
    }
    let (attrs, tag) = ffi::tag_info(&h)?;
    if (attrs & ffi::ATTRIBUTE_DEVICE) != 0 {
        return Err(Error::policy_denied(
            PolicyReason::SpecialFile,
            "device file refused",
        ));
    }
    if (attrs & ffi::ATTRIBUTE_REPARSE_POINT) != 0 {
        return handle_reparse_point(&h, tag, profile, pending, hops, max_hops);
    }
    if (attrs & ffi::ATTRIBUTE_DIRECTORY) == 0 {
        return Err(Error::new(
            ErrorKind::WrongType,
            "expected directory, found regular file",
        ));
    }
    let id = ffi::file_id(&h)?;
    stack.push((h, id));
    Ok(())
}

fn handle_reparse_point(
    handle: &OwnedHandle,
    tag: u32,
    profile: Profile,
    pending: &mut VecDeque<String>,
    hops: &mut u8,
    max_hops: u8,
) -> Result<()> {
    if tag != IO_REPARSE_TAG_SYMLINK {
        return Err(Error::policy_denied(
            PolicyReason::ReparseRefused,
            "Windows reparse point refused",
        ));
    }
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
    // Windows CreateSymbolicLinkW stores relative component separators as '\' in
    // SubstituteName; normalize separator to '/' for F1/F3 component admission.
    let normalized = target_raw.replace('\\', "/");
    let target_parts = admitted_components(&normalized, profile, true)?;
    for part in target_parts.into_iter().rev() {
        pending.push_front(part.to_owned());
    }
    Ok(())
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
    let is_sep = |c: u16| c == b'\\' as u16 || c == b'/' as u16;
    let mut end = wide.len();
    while end > 1 && is_sep(wide[end - 1]) {
        if end == 3 && wide[1] == b':' as u16 {
            break;
        }
        end -= 1;
    }
    let trimmed = &wide[..end];
    let dot = b'.' as u16;
    let space = b' ' as u16;
    if trimmed != [dot] && trimmed.last().is_some_and(|&ch| ch == dot || ch == space) {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "root path must not end with dot/dot-dot segments or trailing dots/spaces",
        ));
    }
    Ok(trimmed.to_vec())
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
    use std::mem::{align_of, offset_of, size_of, zeroed};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};

    use fsprims_core::{Error, ErrorKind, FileKind, ObjectId, Result};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES,
        ERROR_PATH_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE,
        UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
        FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx, GetFileType,
        GetVolumeInformationByHandleW, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DEVICE,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_128, FILE_ID_BOTH_DIR_INFO, FILE_ID_INFO,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE, FILE_TYPE_DISK, OPEN_EXISTING,
        SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};

    use super::IO_REPARSE_TAG_SYMLINK;

    pub(super) const DIR_ACCESS: u32 =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const DIR_MUTATE_ACCESS: u32 = DIR_ACCESS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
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

    fn raw(h: &impl AsRawHandle) -> HANDLE {
        h.as_raw_handle() as HANDLE
    }

    pub(super) fn open_root_handle(nul_terminated_wide: &[u16]) -> Result<OwnedHandle> {
        // SAFETY: `nul_terminated_wide` is NUL-terminated and live for the call.
        let handle = unsafe {
            CreateFileW(
                nul_terminated_wide.as_ptr(),
                DIR_MUTATE_ACCESS,
                SHARE_ALL,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: `CreateFileW` returned a valid owned handle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) });
        }
        // SAFETY: reads thread-local last error after failed Win32 call.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            // SAFETY: `nul_terminated_wide` is NUL-terminated and live for the call.
            let ro = unsafe {
                CreateFileW(
                    nul_terminated_wide.as_ptr(),
                    DIR_ACCESS,
                    SHARE_ALL,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if ro != INVALID_HANDLE_VALUE {
                // SAFETY: `CreateFileW` returned a valid owned handle.
                return Ok(unsafe { OwnedHandle::from_raw_handle(ro as _) });
            }
        }
        if matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Err(Error::new(ErrorKind::NotFound, "root directory not found"));
        }
        Err(Error::new(ErrorKind::Io, "failed to open root directory"))
    }

    pub(super) fn is_disk_handle(h: &impl AsRawHandle) -> bool {
        // SAFETY: `h` is a valid open handle.
        unsafe { GetFileType(raw(h)) == FILE_TYPE_DISK }
    }

    pub(super) fn nt_open(
        parent: &impl AsRawHandle,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> std::result::Result<OwnedHandle, NTSTATUS> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(wide.len() * 2).map_err(|_| 0xC000_000D_u32 as i32)?;
        let us = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: if wide.is_empty() {
                null_mut()
            } else {
                wide.as_ptr().cast_mut()
            },
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: raw(parent),
            ObjectName: &us,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
            Information: 0,
        };
        let mut out: HANDLE = null_mut();
        // SAFETY: all pointers reference live stack locals for the call; `parent`
        // is a valid open handle; `OBJ_INHERIT` is omitted so `out` is non-inheritable.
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
        // SAFETY: on non-negative status `NtCreateFile` returned a newly opened handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(out as _) })
    }

    pub(super) fn tag_info(h: &impl AsRawHandle) -> Result<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO {
            FileAttributes: 0,
            ReparseTag: 0,
        };
        // SAFETY: `info` is a writable `FILE_ATTRIBUTE_TAG_INFO` buffer.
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
        // SAFETY: `info` is a writable `FILE_ID_INFO` buffer.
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

    pub(super) fn file_size(h: &impl AsRawHandle) -> Result<u64> {
        // SAFETY: zero-initialized POD struct `FILE_STANDARD_INFO`.
        let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
        // SAFETY: `standard` is a writable `FILE_STANDARD_INFO` buffer.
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

    pub(super) fn get_reparse_point(h: &impl AsRawHandle) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        let mut returned = 0u32;
        // SAFETY: `buf` is writable for `buf.len()` bytes; `returned` is a live local.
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

    pub(super) fn read_directory_entries(
        scan_handle: &OwnedHandle,
        parent_dir: &OwnedHandle,
    ) -> Result<Vec<(String, FileKind)>> {
        let mut buffer = vec![0u64; 2048];
        let byte_len = std::mem::size_of_val(buffer.as_slice());
        let mut first_call = true;
        let mut out = Vec::new();

        loop {
            let class = if first_call {
                first_call = false;
                FileIdBothDirectoryRestartInfo
            } else {
                FileIdBothDirectoryInfo
            };
            // SAFETY: `buffer` is writable for `byte_len` bytes and 8-byte aligned.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    raw(scan_handle),
                    class,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    byte_len as u32,
                )
            };
            if ok == 0 {
                // SAFETY: reads thread-local error after failed Win32 call.
                let code = unsafe { GetLastError() };
                if code == ERROR_NO_MORE_FILES {
                    break;
                }
                return Err(Error::new(
                    ErrorKind::Io,
                    "directory enumeration failed on Windows",
                ));
            }

            let mut cursor = Some(0usize);
            while let Some(offset) = cursor {
                let (attrs, name_u16, next_offset) = decode_dir_record(&buffer, byte_len, offset)?;
                cursor = next_offset;
                if name_u16 == [b'.' as u16] || name_u16 == [b'.' as u16, b'.' as u16] {
                    continue;
                }
                let name = String::from_utf16(name_u16).map_err(|_| {
                    Error::new(
                        ErrorKind::InvalidName,
                        "ill-formed UTF-16 directory entry name",
                    )
                })?;
                let kind = if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    let is_symlink = nt_open(
                        parent_dir,
                        &name,
                        READ_ATTRIBUTES,
                        DISP_OPEN,
                        OPT_OPEN_REPARSE_POINT,
                    )
                    .ok()
                    .and_then(|h| tag_info(&h).ok())
                    .is_some_and(|(_, tag)| tag == IO_REPARSE_TAG_SYMLINK);
                    if is_symlink {
                        FileKind::Symlink
                    } else {
                        FileKind::ReparsePoint
                    }
                } else if (attrs & FILE_ATTRIBUTE_DEVICE) != 0 {
                    FileKind::Other
                } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    FileKind::Directory
                } else {
                    FileKind::RegularFile
                };
                out.push((name, kind));
            }
        }
        Ok(out)
    }

    fn decode_dir_record(
        buffer: &[u64],
        bound: usize,
        offset: usize,
    ) -> Result<(u32, &[u16], Option<usize>)> {
        let align = align_of::<FILE_ID_BOTH_DIR_INFO>();
        let name_field_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        if bound < name_field_offset || !offset.is_multiple_of(align) {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        }
        let Some(header_end) = offset.checked_add(name_field_offset) else {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        };
        if header_end > bound {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        }
        // SAFETY: `buffer` is `u64`-aligned, `offset` is aligned, and `header_end <= bound`.
        let base_ptr = buffer.as_ptr().cast::<u8>();
        let rec_ptr = unsafe { base_ptr.add(offset).cast::<FILE_ID_BOTH_DIR_INFO>() };
        let next_entry_offset = unsafe { (*rec_ptr).NextEntryOffset } as usize;
        let file_attributes = unsafe { (*rec_ptr).FileAttributes };
        let name_bytes = unsafe { (*rec_ptr).FileNameLength } as usize;

        let (record_bound, next_offset) = if next_entry_offset == 0 {
            (bound, None)
        } else {
            let Some(next_off) = offset.checked_add(next_entry_offset) else {
                return Err(Error::new(ErrorKind::Io, "malformed directory record"));
            };
            if next_off <= offset || next_off > bound || !next_off.is_multiple_of(align) {
                return Err(Error::new(ErrorKind::Io, "malformed directory record"));
            }
            (next_off, Some(next_off))
        };

        if !name_bytes.is_multiple_of(size_of::<u16>()) {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        }
        let Some(name_end) = header_end.checked_add(name_bytes) else {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        };
        if name_end > record_bound {
            return Err(Error::new(ErrorKind::Io, "malformed directory record"));
        }
        let name_u16_len = name_bytes / size_of::<u16>();
        let name_ptr = unsafe { (&raw const (*rec_ptr).FileName).cast::<u16>() };
        let name_u16 = if name_u16_len == 0 {
            &[][..]
        } else {
            // SAFETY: `name_ptr` is `u16`-aligned and `[name_ptr .. name_ptr + name_u16_len]`
            // lies inside `buffer[..record_bound]`.
            unsafe { std::slice::from_raw_parts(name_ptr, name_u16_len) }
        };
        Ok((file_attributes, name_u16, next_offset))
    }
}
