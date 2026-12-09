//! Filesystem-type policy on real host mounts that need no privileges.
//!
//! An unrecognised type refuses every operation with `unsupported_capability`
//! naming the type, including when it is only traversed on the way to the
//! target; capability reports carry no cells for it.
#![cfg(any(target_os = "linux", target_vendor = "apple"))]

use fsprims_root::{Error, ErrorKind, Profile, Root};

/// A directory on a filesystem type the policy does not allow, the type name
/// it reports, and a name below `/` that crosses into it.
#[cfg(target_os = "linux")]
const REFUSED: (&str, &str, &str) = ("/proc", "0x9fa0", "proc/version");
#[cfg(target_vendor = "apple")]
const REFUSED: (&str, &str, &str) = ("/dev", "devfs", "dev/null");

fn refused(err: &Error, fs_name: &str, what: &str) {
    assert_eq!(
        err.kind(),
        ErrorKind::UnsupportedCapability,
        "{what}: {err}"
    );
    assert_eq!(err.filesystem(), Some(fs_name), "{what}: {err}");
    assert!(
        err.to_string()
            .contains(&format!("(filesystem type {fs_name})")),
        "{what}: {err}"
    );
}

#[test]
fn unrecognised_root_refuses_every_operation() {
    let (dir, fs_name, _) = REFUSED;
    // Opening the root is allowed; every operation on it is refused.
    let root = Root::open(dir).unwrap();
    let caps = root.capabilities();
    assert_eq!(caps.filesystem, fs_name);
    assert!(
        caps.cells.is_empty(),
        "no cell is claimed: {:?}",
        caps.cells
    );
    for profile in [Profile::Containment, Profile::NoLinks] {
        refused(
            &root.open_read(profile, "anything", 64).unwrap_err(),
            fs_name,
            "open_read",
        );
        refused(
            &root.read_dir(profile, "anything", 16).unwrap_err(),
            fs_name,
            "read_dir",
        );
        refused(
            &root.create_exclusive(profile, "fsprims-never").unwrap_err(),
            fs_name,
            "create_exclusive",
        );
    }
    refused(&root.stat().unwrap_err(), fs_name, "stat");
    refused(&root.identity().unwrap_err(), fs_name, "identity");
}

#[test]
fn traversed_unrecognised_mount_is_refused() {
    let (_, fs_name, through) = REFUSED;
    let root = Root::open("/").unwrap();
    refused(
        &root
            .open_read(Profile::Containment, through, 64)
            .unwrap_err(),
        fs_name,
        "open_read through a traversed mount",
    );
    let parent = through.split('/').next().unwrap();
    refused(
        &root.read_dir(Profile::Containment, parent, 16).unwrap_err(),
        fs_name,
        "read_dir of a mounted directory",
    );
}

#[test]
fn expected_identity_open_is_refused_where_identity_is() {
    let (dir, fs_name, _) = REFUSED;
    // Any expected identity: the refusal comes before the compare.
    let opts = fsprims_root::RootOptions {
        expected_identity: Some(fsprims_root::ObjectId::Unix {
            device: 0,
            inode: 0,
        }),
        ..fsprims_root::RootOptions::default()
    };
    refused(
        &Root::open_with(dir, &opts).unwrap_err(),
        fs_name,
        "expected-identity open_root",
    );
}

#[test]
fn live_stat_classifies_the_live_handle() {
    #[cfg(target_os = "linux")]
    let (other, fs_name) = ("/proc/version", "0x9fa0");
    #[cfg(target_vendor = "apple")]
    let (other, fs_name) = ("/dev/null", "devfs");
    // Claim a fresh directory exclusively; never adopt (and later erase)
    // one that already exists.
    let dir = (0u32..)
        .map(|n| {
            std::env::temp_dir().join(format!("fsprims-fstype-live-{}-{n}", std::process::id()))
        })
        .find(|d| match std::fs::create_dir(d) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("create {}: {e}", d.display()),
        })
        .unwrap();
    std::fs::write(dir.join("f"), b"x").unwrap();
    let root = Root::open(&dir).unwrap();
    let (_, mut held) = root
        .open_read_with(
            Profile::Containment,
            "f",
            &fsprims_root::ReadOptions::new(8),
        )
        .unwrap();
    let acquired = held.identity();
    // Replace the file with one on a refused type: live stat follows it,
    // while identity() keeps describing the acquisition.
    *held.as_file_mut() = std::fs::File::open(other).unwrap();
    refused(
        &held.stat().unwrap_err(),
        fs_name,
        "stat of the replaced file",
    );
    assert_eq!(held.identity().ok(), acquired.ok());
    drop(held);
    std::fs::remove_dir_all(&dir).unwrap();
}
