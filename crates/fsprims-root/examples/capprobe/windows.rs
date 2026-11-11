// SPDX-License-Identifier: MIT OR Apache-2.0

//! Windows body of the capability probe.
//!
//! Fixture layout, relative to `<scratch>\capprobe-<unique>\`:
//!
//! ```text
//! outside\secret.txt          target outside the held root
//! root\                       the held root
//!   dir\file.txt
//!   regular.txt
//!   link_file    -> dir\file.txt   relative file symlink
//!   linkdir      -> dir            relative directory symlink
//!   link_escape  -> ..\outside     escaping relative directory symlink
//!   link_abs     -> <abs>\root\dir absolute directory symlink
//!   junction     => <abs>\root\dir directory junction (mount point)
//!   dangling     -> missing_target dangling file symlink
//! ```

use std::fs;
use std::os::windows::fs::{symlink_dir, symlink_file, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::emit;

const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const SYMLINK_FLAG_RELATIVE: u32 = 0x1;

const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;

fn status_name(status: i32) -> String {
    let name = match status as u32 {
        0x0000_0000 => "STATUS_SUCCESS",
        0x0000_0104 => "STATUS_REPARSE",
        0x8000_002D => "STATUS_STOPPED_ON_SYMLINK",
        0xC000_0022 => "STATUS_ACCESS_DENIED",
        0xC000_0034 => "STATUS_OBJECT_NAME_NOT_FOUND",
        0xC000_0035 => "STATUS_OBJECT_NAME_COLLISION",
        0xC000_003A => "STATUS_OBJECT_PATH_NOT_FOUND",
        0xC000_0103 => "STATUS_NOT_A_DIRECTORY",
        0xC000_00BA => "STATUS_FILE_IS_A_DIRECTORY",
        0xC000_0279 => "STATUS_IO_REPARSE_TAG_NOT_HANDLED",
        0xC000_0275 => "STATUS_NOT_A_REPARSE_POINT",
        _ => "",
    };
    if name.is_empty() {
        format!("0x{:08X}", status as u32)
    } else {
        format!("{name} (0x{:08X})", status as u32)
    }
}

fn tag_name(tag: u32) -> String {
    match tag {
        0 => "none".to_owned(),
        IO_REPARSE_TAG_SYMLINK => "IO_REPARSE_TAG_SYMLINK".to_owned(),
        IO_REPARSE_TAG_MOUNT_POINT => "IO_REPARSE_TAG_MOUNT_POINT".to_owned(),
        t => format!("0x{t:08X}"),
    }
}

fn os_err(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(code) => format!("os error {code}"),
        None => e.kind().to_string(),
    }
}

struct Fixture {
    top: PathBuf,
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Remove links first so nothing is followed; remove_dir_all does not
        // follow directory symlinks or junctions, but be explicit.
        for name in ["linkdir", "link_escape", "link_abs", "junction"] {
            let _ = fs::remove_dir(self.root.join(name));
        }
        let _ = fs::remove_dir_all(&self.top);
    }
}

/// Which optional fixture entries could be created.
struct Made {
    file_links: bool,
    dir_links: bool,
    junction: bool,
}

fn build(base: &Path) -> std::io::Result<(Fixture, Made)> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let top = base.join(format!("capprobe-{}-{nanos}", std::process::id()));
    let root = top.join("root");
    fs::create_dir_all(top.join("outside"))?;
    fs::write(top.join("outside").join("secret.txt"), b"outside")?;
    fs::create_dir_all(root.join("dir"))?;
    fs::write(root.join("dir").join("file.txt"), b"inside")?;
    fs::write(root.join("regular.txt"), b"regular")?;
    let fx = Fixture { top, root };
    let root = &fx.root;

    let file_links = symlink_file("dir\\file.txt", root.join("link_file"))
        .and_then(|()| symlink_file("missing_target", root.join("dangling")));
    let dir_links = symlink_dir("dir", root.join("linkdir"))
        .and_then(|()| symlink_dir("..\\outside", root.join("link_escape")))
        .and_then(|()| symlink_dir(root.join("dir"), root.join("link_abs")));
    let junction = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(root.join("junction"))
        .arg(root.join("dir"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    for (what, r) in [
        ("file symlinks", &file_links),
        ("directory symlinks", &dir_links),
    ] {
        match r {
            Ok(()) => emit("fixture_symlink", "supported", &format!("created {what}")),
            Err(e) => emit(
                "fixture_symlink",
                "unsupported",
                &format!(
                    "creating {what} failed: {} (needs admin or Developer Mode)",
                    os_err(e)
                ),
            ),
        }
    }
    emit(
        "fixture_junction",
        if junction { "supported" } else { "unsupported" },
        if junction {
            "created junction with mklink /J"
        } else {
            "mklink /J failed"
        },
    );
    let made = Made {
        file_links: file_links.is_ok(),
        dir_links: dir_links.is_ok(),
        junction,
    };
    Ok((fx, made))
}

pub(super) fn run(base: &Path) -> std::io::Result<()> {
    let ver = std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|e| format!("ver failed: {}", os_err(&e)));
    emit(
        "os",
        "supported",
        &format!(
            "os={} arch={} ver={ver}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    );

    let (fx, made) = build(base)?;
    let root = open_dir(&fx.root)?;

    match ffi::fs_name(&root) {
        Ok(name) => emit(
            "fstype",
            "supported",
            &format!("GetVolumeInformationByHandleW file system name={name}"),
        ),
        Err(e) => emit(
            "fstype",
            "error",
            &format!("GetVolumeInformationByHandleW: {}", os_err(&e)),
        ),
    }

    let mut links: Vec<(&str, u32)> = Vec::new();
    if made.dir_links {
        links.extend([
            ("linkdir", IO_REPARSE_TAG_SYMLINK),
            ("link_escape", IO_REPARSE_TAG_SYMLINK),
            ("link_abs", IO_REPARSE_TAG_SYMLINK),
        ]);
    }
    if made.junction {
        links.push(("junction", IO_REPARSE_TAG_MOUNT_POINT));
    }
    if made.file_links {
        links.push(("link_file", IO_REPARSE_TAG_SYMLINK));
    }

    createfile_leaf(&fx.root, &links);
    nt_relative(&root, &made);
    follow_without_reparse_flag(&root, &fx, &made);
    reparse_data(&fx.root, &links);
    if made.file_links {
        exclusive_create(&root, &fx.root);
    }
    identity(&fx.root);
    Ok(())
}

/// Opens a directory as a traversal handle (std, no follow of a final link).
fn open_dir(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .access_mode(ffi::DIR_ACCESS)
        .share_mode(ffi::SHARE_ALL)
        .custom_flags(ffi::FLAG_BACKUP_SEMANTICS | ffi::FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Opens any object as the link itself (FILE_FLAG_OPEN_REPARSE_POINT).
fn open_reparse(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .access_mode(ffi::READ_ATTRIBUTES)
        .share_mode(ffi::SHARE_ALL)
        .custom_flags(ffi::FLAG_BACKUP_SEMANTICS | ffi::FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Root-leaf acquisition: CreateFileW with BACKUP_SEMANTICS|OPEN_REPARSE_POINT
/// on a link yields the link itself, and the tag says which kind it is.
fn createfile_leaf(root_path: &Path, links: &[(&str, u32)]) {
    let control = open_reparse(&root_path.join("dir")).and_then(|f| ffi::tag_info(&f));
    match control {
        Ok((attrs, tag)) => emit(
            "createfile_reparse_leaf",
            if attrs & ffi::ATTRIBUTE_REPARSE_POINT == 0 {
                "supported"
            } else {
                "error"
            },
            &format!(
                "dir: REPARSE_POINT={} tag={}",
                attrs & ffi::ATTRIBUTE_REPARSE_POINT != 0,
                tag_name(tag)
            ),
        ),
        Err(e) => emit(
            "createfile_reparse_leaf",
            "error",
            &format!("dir: {}", os_err(&e)),
        ),
    }
    for (name, want) in links {
        match open_reparse(&root_path.join(name)).and_then(|f| ffi::tag_info(&f)) {
            Ok((attrs, tag)) => {
                let reparse = attrs & ffi::ATTRIBUTE_REPARSE_POINT != 0;
                emit(
                    "createfile_reparse_leaf",
                    if reparse && tag == *want {
                        "supported"
                    } else {
                        "error"
                    },
                    &format!(
                        "{name}: REPARSE_POINT={reparse} tag={} (expected {})",
                        tag_name(tag),
                        tag_name(*want)
                    ),
                );
            }
            Err(e) => emit(
                "createfile_reparse_leaf",
                "error",
                &format!("{name}: {}", os_err(&e)),
            ),
        }
    }
}

/// The extracted walker's primitive: NtCreateFile relative to the parent
/// handle with FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT opens a link as
/// itself; the tag check then refuses it.
fn nt_relative(root: &fs::File, made: &Made) {
    let mut names = vec!["dir"];
    if made.dir_links {
        names.extend(["linkdir", "link_escape", "link_abs"]);
    }
    if made.junction {
        names.push("junction");
    }
    for name in names {
        let r = ffi::nt_open(
            root,
            name,
            ffi::DIR_ACCESS,
            ffi::DISP_OPEN,
            ffi::OPT_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
        );
        let is_link = name != "dir";
        match r {
            Ok(h) => match ffi::tag_info(&h) {
                Ok((attrs, tag)) => {
                    let reparse = attrs & ffi::ATTRIBUTE_REPARSE_POINT != 0;
                    emit(
                        "nt_relative_open_reparse_point",
                        if reparse == is_link {
                            "supported"
                        } else {
                            "error"
                        },
                        &format!(
                            "NtCreateFile(<root>, {name}, FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT): opened; REPARSE_POINT={reparse} tag={}{}",
                            tag_name(tag),
                            if reparse { " (walker would refuse)" } else { "" }
                        ),
                    );
                }
                Err(e) => emit(
                    "nt_relative_open_reparse_point",
                    "error",
                    &format!("{name}: tag query {}", os_err(&e)),
                ),
            },
            Err(st) => emit(
                "nt_relative_open_reparse_point",
                "error",
                &format!(
                    "NtCreateFile(<root>, {name}, FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT): {}",
                    status_name(st)
                ),
            ),
        }
    }
}

/// Without FILE_OPEN_REPARSE_POINT the relative open follows the link; for
/// the escaping link this lands outside the root. Identity is compared with
/// FileIdInfo.
fn follow_without_reparse_flag(root: &fs::File, fx: &Fixture, made: &Made) {
    if !made.dir_links {
        emit(
            "nt_relative_follow_escape",
            "unsupported",
            "directory symlinks unavailable",
        );
        return;
    }
    let outside = open_dir(&fx.top.join("outside"))
        .and_then(|f| ffi::file_id(&f))
        .ok();
    let inside = open_dir(&fx.root.join("dir"))
        .and_then(|f| ffi::file_id(&f))
        .ok();
    let mut cases = vec![
        ("link_escape", "outside"),
        ("linkdir", "dir"),
        ("link_abs", "dir"),
    ];
    if made.junction {
        cases.push(("junction", "dir"));
    }
    for (name, expect) in cases {
        let r = ffi::nt_open(
            root,
            name,
            ffi::DIR_ACCESS,
            ffi::DISP_OPEN,
            ffi::OPT_DIRECTORY,
        );
        match r {
            Ok(h) => {
                let id = ffi::file_id(&h).ok();
                let landed = if id.is_some() && id == outside {
                    "outside the root"
                } else if id.is_some() && id == inside {
                    "root\\dir"
                } else {
                    "an unidentified object"
                };
                let want = if expect == "outside" {
                    outside
                } else {
                    inside
                };
                emit(
                    "nt_relative_follow_without_reparse_flag",
                    if id.is_some() && id == want {
                        "supported"
                    } else {
                        "error"
                    },
                    &format!(
                        "NtCreateFile(<root>, {name}, FILE_DIRECTORY_FILE) without FILE_OPEN_REPARSE_POINT: opened, landed in {landed}"
                    ),
                );
            }
            Err(st) => emit(
                "nt_relative_follow_without_reparse_flag",
                "supported",
                &format!(
                    "NtCreateFile(<root>, {name}, FILE_DIRECTORY_FILE) without FILE_OPEN_REPARSE_POINT: {} (not followed)",
                    status_name(st)
                ),
            ),
        }
    }
}

/// FSCTL_GET_REPARSE_POINT: decode the reparse buffer and report the kind,
/// the relative flag and name lengths. No names are printed.
fn reparse_data(root_path: &Path, links: &[(&str, u32)]) {
    for (name, _) in links {
        let r = open_reparse(&root_path.join(name)).and_then(|f| ffi::get_reparse_point(&f));
        let buf = match r {
            Ok(b) => b,
            Err(e) => {
                emit(
                    "fsctl_get_reparse_point",
                    "error",
                    &format!("{name}: {}", os_err(&e)),
                );
                continue;
            }
        };
        emit(
            "fsctl_get_reparse_point",
            decode_ok(&buf),
            &format!("{name}: {}", decode(&buf)),
        );
    }
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// REPARSE_DATA_BUFFER: tag u32, data length u16, reserved u16, then for
/// symlinks four u16 name offsets/lengths, u32 flags and the path buffer at
/// byte 20; for mount points the four u16 fields and the buffer at byte 16.
fn decode(b: &[u8]) -> String {
    let Some(tag) = u32_at(b, 0) else {
        return "short buffer".to_owned();
    };
    let (path_off, flags) = match tag {
        IO_REPARSE_TAG_SYMLINK => (20, u32_at(b, 16)),
        IO_REPARSE_TAG_MOUNT_POINT => (16, None),
        _ => return format!("tag={}", tag_name(tag)),
    };
    let (Some(so), Some(sl), Some(_po), Some(pl)) =
        (u16_at(b, 8), u16_at(b, 10), u16_at(b, 12), u16_at(b, 14))
    else {
        return "short buffer".to_owned();
    };
    let sub: Vec<u16> = b
        .get(path_off + so as usize..path_off + so as usize + sl as usize)
        .unwrap_or(&[])
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let nt_prefix = sub.starts_with(&[b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16]);
    let rel = match flags {
        Some(f) => format!(
            "SYMLINK_FLAG_RELATIVE={} ({})",
            f & SYMLINK_FLAG_RELATIVE != 0,
            if f & SYMLINK_FLAG_RELATIVE != 0 {
                "relative"
            } else {
                "absolute"
            }
        ),
        None => "no flags field (junction targets are always absolute)".to_owned(),
    };
    format!(
        "tag={} {rel}; substitute name {} chars (NT \\\\??\\\\ prefix={nt_prefix}); print name {} chars",
        tag_name(tag),
        sl / 2,
        pl / 2
    )
}

fn decode_ok(b: &[u8]) -> &'static str {
    match u32_at(b, 0) {
        Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT) => "supported",
        _ => "error",
    }
}

/// FILE_CREATE|FILE_OPEN_REPARSE_POINT on an existing dangling symlink must
/// collide and must not create the target.
fn exclusive_create(root: &fs::File, root_path: &Path) {
    let r = ffi::nt_open(
        root,
        "dangling",
        ffi::WRITE_ACCESS,
        ffi::DISP_CREATE,
        ffi::OPT_NON_DIRECTORY | ffi::OPT_OPEN_REPARSE_POINT,
    );
    let created = fs::symlink_metadata(root_path.join("missing_target")).is_ok();
    let observed = match &r {
        Ok(_) => "created".to_owned(),
        Err(st) => status_name(*st),
    };
    let ok = matches!(r, Err(STATUS_OBJECT_NAME_COLLISION)) && !created;
    emit(
        "excl_create_dangling_link",
        if ok { "supported" } else { "error" },
        &format!(
            "NtCreateFile(<root>, dangling, FILE_CREATE|FILE_OPEN_REPARSE_POINT): expected STATUS_OBJECT_NAME_COLLISION and no target, observed {observed}; target created={created}"
        ),
    );
}

/// FileIdInfo: (volume serial, 128-bit file id) is equal for two handles to
/// one file and differs between files.
fn identity(root_path: &Path) {
    let id = |p: &Path| fs::File::open(p).and_then(|f| ffi::file_id(&f));
    let a1 = id(&root_path.join("dir").join("file.txt"));
    let a2 = id(&root_path.join("dir").join("file.txt"));
    let b = id(&root_path.join("regular.txt"));
    match (a1, a2, b) {
        (Ok(a1), Ok(a2), Ok(b)) => emit(
            "identity_file_id_info",
            if a1 == a2 && a1 != b {
                "supported"
            } else {
                "error"
            },
            &format!(
                "FileIdInfo: two handles to dir\\file.txt equal={}; dir\\file.txt vs regular.txt equal={}; same volume={}",
                a1 == a2,
                a1 == b,
                a1.0 == b.0
            ),
        ),
        (a1, a2, b) => emit(
            "identity_file_id_info",
            "error",
            &format!(
                "FileIdInfo failed: {:?} {:?} {:?}",
                a1.err().map(|e| os_err(&e)),
                a2.err().map(|e| os_err(&e)),
                b.err().map(|e| os_err(&e))
            ),
        ),
    }
}

/// The only place the probe uses `unsafe`: thin wrappers over NT and Win32
/// calls with caller-owned buffers.
#[allow(unsafe_code)]
mod ffi {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, FileIdInfo, GetFileInformationByHandleEx,
        GetVolumeInformationByHandleW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_ID_128,
        FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};

    pub(super) const DIR_ACCESS: u32 =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub(super) const READ_ATTRIBUTES: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub(super) const WRITE_ACCESS: u32 = FILE_GENERIC_WRITE | SYNCHRONIZE;
    pub(super) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    pub(super) const FLAG_BACKUP_SEMANTICS: u32 = FILE_FLAG_BACKUP_SEMANTICS;
    pub(super) const FLAG_OPEN_REPARSE_POINT: u32 = FILE_FLAG_OPEN_REPARSE_POINT;
    pub(super) const ATTRIBUTE_REPARSE_POINT: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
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

    /// NtCreateFile relative to `parent` (OBJECT_ATTRIBUTES.RootDirectory).
    pub(super) fn nt_open(
        parent: &impl AsRawHandle,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> Result<OwnedHandle, NTSTATUS> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(wide.len() * 2).map_err(|_| 0xC000_000D_u32 as i32)?;
        let us = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: wide.as_ptr().cast_mut(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: raw(parent),
            ObjectName: &us,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
            Information: 0,
        };
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: every pointer refers to a live local (`out`, `oa`, `us`,
        // `wide`, `iosb`) for the duration of the call; `parent` is a valid
        // open handle borrowed for the call; no EA buffer is passed.
        let status = unsafe {
            NtCreateFile(
                &mut out,
                access,
                &oa,
                &mut iosb,
                std::ptr::null(),
                0,
                SHARE_ALL,
                disposition,
                options | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            return Err(status);
        }
        // SAFETY: on success NtCreateFile returned a new handle we now own.
        Ok(unsafe { OwnedHandle::from_raw_handle(out as _) })
    }

    /// (FileAttributes, ReparseTag) via FileAttributeTagInfo.
    pub(super) fn tag_info(h: &impl AsRawHandle) -> std::io::Result<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO {
            FileAttributes: 0,
            ReparseTag: 0,
        };
        // SAFETY: `info` is a correctly sized, writable buffer for this class.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileAttributeTagInfo,
                (&raw mut info).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((info.FileAttributes, info.ReparseTag))
    }

    /// (VolumeSerialNumber, FileId) via FileIdInfo.
    pub(super) fn file_id(h: &impl AsRawHandle) -> std::io::Result<(u64, [u8; 16])> {
        let mut info = FILE_ID_INFO {
            VolumeSerialNumber: 0,
            FileId: FILE_ID_128 {
                Identifier: [0; 16],
            },
        };
        // SAFETY: `info` is a correctly sized, writable buffer for this class.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileIdInfo,
                (&raw mut info).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((info.VolumeSerialNumber, info.FileId.Identifier))
    }

    /// File system name (NTFS, ReFS, ...) of the volume holding `h`.
    pub(super) fn fs_name(h: &impl AsRawHandle) -> std::io::Result<String> {
        let mut name = [0u16; 64];
        // SAFETY: `name` is writable for its stated length; all other out
        // parameters are optional and passed as null.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                raw(h),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let len = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        Ok(String::from_utf16_lossy(&name[..len]))
    }

    /// Raw REPARSE_DATA_BUFFER bytes via FSCTL_GET_REPARSE_POINT.
    pub(super) fn get_reparse_point(h: &impl AsRawHandle) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        let mut returned = 0u32;
        // SAFETY: `buf` is writable for its stated length, `returned` is a
        // live local, and the call is synchronous (no OVERLAPPED).
        let ok = unsafe {
            DeviceIoControl(
                raw(h),
                FSCTL_GET_REPARSE_POINT,
                std::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.truncate(returned as usize);
        Ok(buf)
    }
}
