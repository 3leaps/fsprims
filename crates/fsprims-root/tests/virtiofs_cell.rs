//! Native virtiofs cell.
//!
//! Runs only when `FSPRIMS_VIRTIOFS_ROOT` names a prepared fixture directory
//! on a virtiofs mount (see `scripts/virtiofs-cell.sh`); otherwise the test
//! returns at once. The mount is checked by `statfs` and by its type in
//! mountinfo. The script requires the completion line, so a skipped run
//! cannot pass for a graded one.
//!
//! Fixture (made by the script on the host side of the export):
//! - `root/a/file.txt`, `root/a/sub/inner.txt`
//! - `root/a/file_link -> file.txt` (leaf link)
//! - `root/a/dir_link -> sub` (intermediate directory link)
//! - `root/a/escape_link -> ../../outside.txt` (escapes the root)
//! - `root/a/escape_dir -> ../../outside_dir` (directory link that escapes)
//! - `outside.txt`, `outside_dir/secret.txt` beside the root
//!
//! The cell also checks that `create_exclusive`, `stat`, identity and `walk`
//! are refused there, before acting and naming the type.
//!
//! With `FSPRIMS_VIRTIOFS_CASE_VARIANTS=1` (a case-insensitive host export),
//! every check is repeated with the link component spelled in a different
//! ASCII case from the stored name.
#![cfg(target_os = "linux")]

use std::path::PathBuf;

use fsprims_root::{ErrorKind, PolicyReason, Profile, Root};

/// virtiofs is a FUSE transport, so `statfs` reports `FUSE_SUPER_MAGIC`;
/// the mount's type name in mountinfo is what tells it apart from other FUSE
/// filesystems.
const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

fn statfs_magic(path: &std::path::Path) -> u64 {
    let st = rustix::fs::statfs(path).expect("statfs");
    #[allow(clippy::unnecessary_cast)]
    let magic = st.f_type as u64;
    magic
}

/// The filesystem type mountinfo gives for the mount that holds `path`,
/// matched by the mount ID from `statx`.
fn mount_fstype(path: &std::path::Path) -> String {
    use rustix::fs::{statx, AtFlags, StatxFlags, CWD};
    let st = statx(CWD, path, AtFlags::empty(), StatxFlags::MNT_ID).expect("statx");
    assert_ne!(
        st.stx_mask & StatxFlags::MNT_ID.bits(),
        0,
        "statx did not return a mount ID"
    );
    let id = st.stx_mnt_id.to_string();
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let line = info
        .lines()
        .find(|l| l.split(' ').next() == Some(id.as_str()))
        .unwrap_or_else(|| panic!("no mountinfo line for mount ID {id}"));
    let fstype = line
        .split(" - ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .expect("mountinfo fstype")
        .to_owned();
    println!("virtiofs cell: fixture mount {id} fstype={fstype}");
    fstype
}

fn denied(err: &fsprims_root::Error, reason: PolicyReason, what: &str) {
    assert_eq!(err.kind(), ErrorKind::PolicyDenied, "{what}: {err}");
    assert_eq!(err.reason(), Some(reason), "{what}: {err}");
}

#[test]
fn virtiofs_read_cell() {
    let Some(root_dir) = std::env::var_os("FSPRIMS_VIRTIOFS_ROOT").map(PathBuf::from) else {
        eprintln!("virtiofs cell: not configured, skipped");
        return;
    };
    let case_variants = std::env::var_os("FSPRIMS_VIRTIOFS_CASE_VARIANTS").is_some();
    assert_eq!(
        statfs_magic(&root_dir),
        FUSE_SUPER_MAGIC,
        "the fixture is not on a FUSE transport"
    );
    assert_eq!(
        mount_fstype(&root_dir),
        "virtiofs",
        "the fixture is not on virtiofs"
    );
    let root = Root::open(&root_dir).unwrap();

    let spellings: Vec<(&str, &str, &str, &str)> = if case_variants {
        vec![
            ("a/file_link", "a/dir_link", "a/escape_link", "a/escape_dir"),
            ("a/FILE_LINK", "a/Dir_Link", "a/ESCAPE_link", "a/Escape_Dir"),
        ]
    } else {
        vec![("a/file_link", "a/dir_link", "a/escape_link", "a/escape_dir")]
    };

    // Control: link-free names resolve under both profiles.
    for profile in [Profile::Containment, Profile::NoLinks] {
        assert_eq!(root.open_read(profile, "a/file.txt", 64).unwrap(), b"file");
        assert_eq!(root.read_dir(profile, "a/sub", 16).unwrap().len(), 1);
    }

    // Only open_read and read_dir are allowed on virtiofs: create, identity
    // and walk are refused before acting, naming the type.
    let refused_on_virtiofs = |err: fsprims_root::Error, what: &str| {
        assert_eq!(
            err.kind(),
            ErrorKind::UnsupportedCapability,
            "{what}: {err}"
        );
        assert_eq!(err.filesystem(), Some("virtiofs"), "{what}: {err}");
    };
    for profile in [Profile::Containment, Profile::NoLinks] {
        refused_on_virtiofs(
            root.create_exclusive(profile, "a/new.txt").unwrap_err(),
            "create_exclusive",
        );
        assert!(
            !root_dir.join("a/new.txt").exists(),
            "a refused create must not create"
        );
        let (_, held) = root
            .open_read_with(profile, "a/file.txt", &fsprims_root::ReadOptions::new(64))
            .unwrap();
        refused_on_virtiofs(held.identity().unwrap_err(), "held identity");
        refused_on_virtiofs(held.stat().unwrap_err(), "held stat");
        refused_on_virtiofs(root.walk(profile, "a", 64, 4).unwrap_err(), "walk");
    }
    refused_on_virtiofs(root.identity().unwrap_err(), "root identity");
    refused_on_virtiofs(root.stat().unwrap_err(), "root stat");
    refused_on_virtiofs(
        root.walk(Profile::Containment, ".", 64, 4).unwrap_err(),
        "root walk",
    );

    for (leaf, dir, esc, esc_dir) in spellings {
        let nl = Profile::NoLinks;
        // no-links/v0 follows no leaf link and no intermediate directory link,
        // and does not list a directory link's target.
        denied(
            &root.open_read(nl, leaf, 64).unwrap_err(),
            PolicyReason::LinkRefused,
            leaf,
        );
        let through = format!("{dir}/inner.txt");
        denied(
            &root.open_read(nl, &through, 64).unwrap_err(),
            PolicyReason::LinkRefused,
            &through,
        );
        denied(
            &root.read_dir(nl, dir, 16).unwrap_err(),
            PolicyReason::LinkRefused,
            dir,
        );

        // containment/v0 follows in-root links but never escapes the root.
        let c = Profile::Containment;
        assert_eq!(root.open_read(c, leaf, 64).unwrap(), b"file", "{leaf}");
        assert_eq!(
            root.open_read(c, &through, 64).unwrap(),
            b"inner",
            "{through}"
        );
        denied(
            &root.open_read(c, esc, 64).unwrap_err(),
            PolicyReason::Escape,
            esc,
        );
        let esc_through = format!("{esc_dir}/secret.txt");
        denied(
            &root.open_read(c, &esc_through, 64).unwrap_err(),
            PolicyReason::Escape,
            &esc_through,
        );
        denied(
            &root.read_dir(c, esc_dir, 16).unwrap_err(),
            PolicyReason::Escape,
            esc_dir,
        );
    }

    println!(
        "virtiofs cell: read passed (case variants: {})",
        if case_variants { "yes" } else { "no" }
    );
}
