// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native controls for the Windows `NtCreateFile` backend.

#![cfg(windows)]

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fsprims_root::{
    AdversaryLevel, Error, ErrorKind, FileKind, Operation, PolicyReason, Profile,
    RequestCapabilities, Root, RootOptions,
};

struct Workspace {
    top: PathBuf,
    root: PathBuf,
}

impl Workspace {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let top = std::env::temp_dir().join(format!(
            "fsprims-win-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let root = top.join("root");
        fs::create_dir_all(&root).unwrap();
        Self { top, root }
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.root.join(rel)).unwrap();
    }

    fn write(&self, rel: &str, data: &[u8]) {
        fs::write(self.root.join(rel), data).unwrap();
    }

    fn symlink_file(&self, target: &str, rel: &str) {
        std::os::windows::fs::symlink_file(target.replace('/', "\\"), self.root.join(rel)).unwrap();
    }

    fn symlink_dir(&self, target: &str, rel: &str) {
        std::os::windows::fs::symlink_dir(target.replace('/', "\\"), self.root.join(rel)).unwrap();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

// `mklink` reads a `/` inside an argument as a switch, so both paths are
// passed with backslashes only.
fn junction(target: &Path, link: &Path) {
    let native = |p: &Path| p.as_os_str().to_string_lossy().replace('/', "\\");
    let out = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(native(link))
        .arg(native(target))
        .output()
        .expect("invoke mklink /J");
    assert!(
        out.status.success(),
        "mklink /J failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_denied(err: &Error, reason: PolicyReason) {
    assert_eq!(err.kind(), ErrorKind::PolicyDenied, "{err}");
    assert_eq!(err.reason(), Some(reason), "{err}");
}

const C: Profile = Profile::Containment;

#[test]
fn upward_relative_sibling_link_is_readable() {
    let ws = Workspace::new("sibling");
    ws.mkdir("a");
    ws.mkdir("b");
    ws.write("b/file.txt", b"sibling");
    ws.symlink_file("../b/file.txt", "a/link");
    let root = Root::open(&ws.root).unwrap();

    assert_eq!(root.open_read(C, "a/link", 64).unwrap(), b"sibling");
    assert_eq!(
        root.open_read(C, "a/../b/file.txt", 64).unwrap(),
        b"sibling"
    );
    assert_eq!(
        root.open_read(C, "a/./../b/./file.txt", 64).unwrap(),
        b"sibling"
    );

    root.create_exclusive(C, "a/../b/new.txt").unwrap();
    assert!(ws.root.join("b/new.txt").is_file());

    let names: Vec<String> = root
        .read_dir(C, "a/..", 16)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn dotdot_after_directory_link_is_the_targets_physical_parent() {
    let ws = Workspace::new("linkparent");
    ws.mkdir("a");
    ws.mkdir("sub/dir");
    ws.write("sub/marker.txt", b"m");
    // Directory-flagged and file-flagged links take different open paths.
    ws.symlink_dir("../sub/dir", "a/dirlink");
    ws.symlink_file("../sub/dir", "a/filelink");
    let root = Root::open(&ws.root).unwrap();

    for link in ["dirlink", "filelink"] {
        let names: Vec<String> = root
            .read_dir(C, &format!("a/{link}/.."), 16)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, ["dir", "marker.txt"], "{link}");
        assert_eq!(
            root.open_read(C, &format!("a/{link}/../marker.txt"), 8)
                .unwrap(),
            b"m"
        );
    }
}

#[test]
fn dotdot_above_the_root_is_an_escape() {
    let ws = Workspace::new("escape");
    ws.mkdir("a/b");
    ws.write("a/b/file", b"x");
    fs::write(ws.top.join("outside.txt"), b"secret").unwrap();
    ws.symlink_dir("../..", "a/up");
    ws.symlink_file("../../outside.txt", "a/out");
    let root = Root::open(&ws.root).unwrap();

    for name in [
        "..",
        "../outside.txt",
        "a/../..",
        "a/../../outside.txt",
        "a/b/../../..",
        "a/../../root/a/b/file",
        "a/up",
        "a/out",
    ] {
        assert_denied(
            &root.open_read(C, name, 64).unwrap_err(),
            PolicyReason::Escape,
        );
    }
    for name in ["..", "a/../..", "a/up"] {
        assert_denied(
            &root.read_dir(C, name, 16).unwrap_err(),
            PolicyReason::Escape,
        );
    }
    assert_denied(
        &root.create_exclusive(C, "a/../../new.txt").unwrap_err(),
        PolicyReason::Escape,
    );
    assert!(!ws.top.join("new.txt").exists());
}

#[test]
fn regular_file_in_a_directory_position_is_wrong_type() {
    let ws = Workspace::new("filedir");
    ws.mkdir("a");
    ws.write("a/file", b"data");
    let root = Root::open(&ws.root).unwrap();

    let err = root.open_read(C, "a/file/x", 64).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
    // F3: `file/..` cannot skip opening the non-directory.
    let err = root.open_read(C, "a/file/../file", 64).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
    let err = root.read_dir(C, "a/file", 16).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
    let err = root.create_exclusive(C, "a/file/x").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
}

#[test]
fn non_directory_in_a_directory_position_gets_no_data_access_open() {
    let ws = Workspace::new("locked");
    ws.mkdir("a");
    ws.write("a/locked", b"data");
    // Deny every share mode: a data-access open of the intermediate would fail
    // with a sharing violation (`io_error`); the directory-only open and the
    // attribute-only classification open do not request data access.
    let _hold = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(ws.root.join("a/locked"))
        .unwrap();
    let root = Root::open(&ws.root).unwrap();

    let err = root.open_read(C, "a/locked/x", 64).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
    let err = root.read_dir(C, "a/locked", 16).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
}

#[test]
fn no_links_refuses_symlinks_and_junctions_as_reparse_points() {
    let ws = Workspace::new("nolinks");
    ws.mkdir("a/sub");
    ws.write("a/sub/file.txt", b"data");
    ws.write("a/file.txt", b"data");
    ws.symlink_dir("sub", "a/dir_link");
    ws.symlink_file("file.txt", "a/file_link");
    junction(&ws.root.join("a/sub"), &ws.root.join("a/junction"));
    let root = Root::open(&ws.root).unwrap();
    let nl = Profile::NoLinks;

    // The link-free names resolve.
    assert_eq!(root.open_read(nl, "a/sub/file.txt", 16).unwrap(), b"data");
    assert_eq!(root.read_dir(nl, "a/sub", 16).unwrap().len(), 1);

    // A leaf symlink, an intermediate directory symlink and an intermediate junction.
    for name in ["a/file_link", "a/dir_link/file.txt", "a/junction/file.txt"] {
        assert_denied(
            &root.open_read(nl, name, 16).unwrap_err(),
            PolicyReason::ReparseRefused,
        );
    }
    for name in ["a/dir_link", "a/junction"] {
        assert_denied(
            &root.read_dir(nl, name, 16).unwrap_err(),
            PolicyReason::ReparseRefused,
        );
    }
    for name in ["a/dir_link/new.txt", "a/junction/new.txt"] {
        assert_denied(
            &root.create_exclusive(nl, name).unwrap_err(),
            PolicyReason::ReparseRefused,
        );
    }
    assert!(!ws.root.join("a/sub/new.txt").exists());

    // Exclusive create's existing-final-entry rule takes precedence (F4), under
    // both profiles and whatever the entry's type.
    for profile in [nl, C] {
        for name in ["a/sub", "a/file_link", "a/dir_link", "a/junction"] {
            let err = root.create_exclusive(profile, name).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{name}: {err}");
        }
    }

    // containment/v0 still follows the relative symlink; the junction stays refused.
    assert_eq!(
        root.open_read(C, "a/dir_link/file.txt", 16).unwrap(),
        b"data"
    );
    assert_denied(
        &root.open_read(C, "a/junction/file.txt", 16).unwrap_err(),
        PolicyReason::ReparseRefused,
    );
}

#[test]
fn root_leaf_links_reparse_points_and_files_are_refused() {
    let ws = Workspace::new("rootleaf");
    let real = ws.top.join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(ws.top.join("plain"), b"x").unwrap();
    std::os::windows::fs::symlink_dir("real", ws.top.join("link_dir")).unwrap();
    std::os::windows::fs::symlink_file("real", ws.top.join("link_file")).unwrap();
    junction(&real, &ws.top.join("junction"));

    assert!(Root::open(&real).is_ok());
    for (leaf, reason) in [
        ("link_dir", PolicyReason::LinkRefused),
        ("link_dir\\", PolicyReason::LinkRefused),
        ("link_file", PolicyReason::LinkRefused),
        ("junction", PolicyReason::ReparseRefused),
        ("junction\\", PolicyReason::ReparseRefused),
    ] {
        let path = format!("{}\\{leaf}", ws.top.display());
        assert_denied(&Root::open(&path).unwrap_err(), reason);
    }
    let err = Root::open(ws.top.join("plain")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongType, "{err}");
    let err = Root::open(ws.top.join("missing")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
}

#[test]
fn verbatim_root_spelling_opens_the_same_directory() {
    let ws = Workspace::new("verbatim");
    let canonical = fs::canonicalize(&ws.root).unwrap();
    assert!(canonical.as_os_str().to_string_lossy().starts_with(r"\\?\"));
    let plain = Root::open(&ws.root).unwrap();
    let verbatim = Root::open(&canonical).unwrap();
    assert_eq!(plain.identity(), verbatim.identity());
    let with_sep = format!("{}\\", canonical.display());
    assert_eq!(Root::open(&with_sep).unwrap().identity(), plain.identity());
}

#[test]
fn reserved_device_names_are_refused_as_roots() {
    for name in ["NUL", "CON", "nul", "COM1"] {
        assert_denied(&Root::open(name).unwrap_err(), PolicyReason::SpecialFile);
    }
    for name in [
        r"\\.\NUL",
        r"\\.\C:\",
        r"\??\C:\",
        r"\\?\GLOBALROOT\Device\Null",
    ] {
        assert_denied(&Root::open(name).unwrap_err(), PolicyReason::SpecialFile);
    }
}

#[allow(unsafe_code)]
mod pipe {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::ptr::null;

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    /// Create a single-instance named-pipe server; the instance listens at once.
    pub(super) fn server(name: &str) -> OwnedHandle {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated and live for the call; default security.
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                0,
                0,
                null(),
            )
        };
        assert!(h != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed");
        // SAFETY: `CreateNamedPipeW` returned a valid handle that nothing else owns.
        unsafe { OwnedHandle::from_raw_handle(h as _) }
    }
}

#[test]
fn pipe_root_is_refused_without_connecting() {
    let pipe_name = format!(
        "fsprims-root-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let local = format!(r"\\.\pipe\{pipe_name}");
    let _server = pipe::server(&local);

    for spelling in [
        local.clone(),
        format!("//./pipe/{pipe_name}"),
        format!(r"\\?\pipe\{pipe_name}"),
        format!(r"\\?\GLOBALROOT\Device\NamedPipe\{pipe_name}"),
        format!(r"\\localhost\pipe\{pipe_name}"),
        format!(r"\\127.0.0.1\PIPE\{pipe_name}"),
        format!(r"\\?\UNC\localhost\pipe\{pipe_name}"),
    ] {
        assert_denied(
            &Root::open(&spelling).unwrap_err(),
            PolicyReason::SpecialFile,
        );
    }

    // The single listening instance is still free only if no open above connected.
    let client = fs::OpenOptions::new().read(true).write(true).open(&local);
    assert!(client.is_ok(), "a root open connected to the pipe server");
}

#[test]
fn root_spelling_validation_precedes_capability_selection() {
    let no_xdev = RootOptions {
        capabilities: RequestCapabilities {
            no_xdev: true,
            adversary: AdversaryLevel::StableTree,
        },
        expected_identity: None,
    };
    let concurrent = RootOptions {
        capabilities: RequestCapabilities {
            no_xdev: false,
            adversary: AdversaryLevel::ConcurrentRenameResistant,
        },
        expected_identity: None,
    };
    for opts in [&no_xdev, &concurrent] {
        for bad in ["", "dir.", "dir ", "a\0b"] {
            let err = Root::open_with(bad, opts).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidName, "{bad:?}: {err}");
        }
        let ws = Workspace::new("f7");
        let err = Root::open_with(&ws.root, opts).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability, "{err}");
        // Capability selection precedes root admission.
        let err = Root::open_with(r"\\.\pipe\fsprims-unused", opts).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedCapability, "{err}");
    }
}

#[test]
fn read_dir_kinds_come_from_the_listing_and_the_bound_is_enforced() {
    let ws = Workspace::new("readdir");
    ws.mkdir("d/sub");
    ws.write("d/file", b"x");
    ws.symlink_file("file", "d/file_link");
    ws.symlink_dir("sub", "d/dir_link");
    ws.symlink_file("../../../outside", "d/escaping_link");
    junction(&ws.root.join("d/sub"), &ws.root.join("d/junction"));
    let root = Root::open(&ws.root).unwrap();

    let entries = root.read_dir(C, "d", 6).unwrap();
    let kinds: Vec<(&str, FileKind)> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("dir_link", FileKind::Symlink),
            ("escaping_link", FileKind::Symlink),
            ("file", FileKind::RegularFile),
            ("file_link", FileKind::Symlink),
            ("junction", FileKind::ReparsePoint),
            ("sub", FileKind::Directory),
        ]
    );
    for max in [0, 1, 5] {
        let err = root.read_dir(C, "d", max).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BoundExceeded, "{max}");
    }

    // Several enumeration batches.
    ws.mkdir("many");
    for i in 0..400 {
        ws.write(&format!("many/entry-with-a-longer-name-{i:04}"), b"");
    }
    assert_eq!(root.read_dir(C, "many", 400).unwrap().len(), 400);
    let err = root.read_dir(C, "many", 399).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BoundExceeded);
    let err = root.read_dir(C, "many", 10).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BoundExceeded);
}

#[test]
fn capability_report_names_the_actual_sequences() {
    let ws = Workspace::new("caps");
    let caps = Root::open(&ws.root).unwrap().capabilities();
    assert!(!caps.no_xdev_supported);
    assert!(!caps.cells.is_empty());
    for cell in &caps.cells {
        assert!(!cell.no_xdev);
        assert!(!cell.kernel_mechanism.contains("CreateFileW"));
        assert!(cell.kernel_mechanism.len() <= 256);
        match cell.operation {
            Operation::OpenRoot => assert!(cell
                .kernel_mechanism
                .contains("NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT")),
            Operation::OpenRead | Operation::CreateExclusive | Operation::ReadDir => {
                assert!(cell.kernel_mechanism.starts_with(
                    "NtCreateFile(FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) handle stack"
                ));
            }
            _ => {}
        }
    }
}
