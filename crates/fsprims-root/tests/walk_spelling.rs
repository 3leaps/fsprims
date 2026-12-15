//! `walk` reports stored spellings, never the caller's.
//!
//! The start `name` is resolved under the profile, and on a case- or
//! normalization-insensitive directory it can reach a directory whose stored
//! name is spelled differently. The result's `resolved_path` and every
//! entry's `observed_path` prefix carry the stored spelling. Where the host
//! directory is case-sensitive, the other spelling is simply not found.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use fsprims_root::{ErrorKind, Profile, Root, WalkDescent};

const PROFILES: [Profile; 2] = [Profile::Containment, Profile::NoLinks];

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("fsprims-spelling-{tag}-{}-{n}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{}: {e}", p.display()),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whether `alias` reaches the same directory as `stored` under `dir`.
fn aliases(dir: &Path, stored: &str, alias: &str) -> bool {
    fs::symlink_metadata(dir.join(alias)).is_ok_and(|m| m.is_dir())
        && fs::read_dir(dir)
            .unwrap()
            .all(|e| e.unwrap().file_name().to_str() != Some(alias))
        && fs::symlink_metadata(dir.join(stored)).is_ok()
}

fn path(s: &str) -> Vec<String> {
    s.split('/').map(str::to_owned).collect()
}

/// Walks `requested` under both profiles and checks that the result uses
/// `stored` for the start, or that `requested` is not found when the host
/// directory does not alias it.
fn check(root_dir: &Path, requested: &str, stored: &str, insensitive: bool) {
    let root = Root::open(root_dir).unwrap();
    for profile in PROFILES {
        let result = root.walk(profile, requested, 8, 2);
        if !insensitive {
            let err = result.expect_err("a case-sensitive host must not alias the spelling");
            assert_eq!(err.kind(), ErrorKind::NotFound, "{profile}: {err}");
            continue;
        }
        let w = result.unwrap_or_else(|e| panic!("{profile} {requested}: {e}"));
        assert_eq!(w.resolved_path, path(stored), "{profile}: {requested}");
        let mut got: Vec<_> = w
            .entries
            .iter()
            .map(|e| (e.observed_path.clone(), e.depth, e.descent))
            .collect();
        got.sort();
        let mut want = vec![
            (
                path(&format!("{stored}/Child.txt")),
                1,
                WalkDescent::NotApplicable,
            ),
            (path(&format!("{stored}/Sub")), 1, WalkDescent::Descended),
            (
                path(&format!("{stored}/Sub/Leaf.txt")),
                2,
                WalkDescent::NotApplicable,
            ),
        ];
        want.sort();
        assert_eq!(got, want, "{profile}: {requested}");
    }
}

fn fixture(root_dir: &Path, start: &str) {
    let dir = start
        .split('/')
        .fold(root_dir.to_path_buf(), |p, c| p.join(c));
    fs::create_dir_all(dir.join("Sub")).unwrap();
    fs::write(dir.join("Child.txt"), b"child").unwrap();
    fs::write(dir.join("Sub/Leaf.txt"), b"leaf").unwrap();
}

#[test]
fn walk_start_reports_stored_case() {
    let s = Scratch::new("case");
    fixture(&s.0, "StartFolder/Inner");
    let insensitive = aliases(&s.0, "StartFolder", "startfolder");
    println!("walk spelling: case-insensitive host directory: {insensitive}");

    // The exact spelling is reported as is.
    check(&s.0, "StartFolder/Inner", "StartFolder/Inner", true);
    // Another case reports the stored one, on every component.
    check(&s.0, "startfolder/inner", "StartFolder/Inner", insensitive);
    check(&s.0, "STARTFOLDER/Inner", "StartFolder/Inner", insensitive);
}

/// On a normalization-insensitive directory (APFS), a name stored precomposed
/// and requested decomposed reports the precomposed bytes.
#[test]
fn walk_start_reports_stored_normalization() {
    let s = Scratch::new("nfc");
    let nfc = "Caf\u{e9}";
    let nfd = "Cafe\u{301}";
    fixture(&s.0, nfc);
    let insensitive = aliases(&s.0, nfc, nfd);
    println!("walk spelling: normalization-insensitive host directory: {insensitive}");
    check(&s.0, nfc, nfc, true);
    check(&s.0, nfd, nfc, insensitive);
}

/// Under containment, a link whose target spells the directory in another
/// case still reports the stored spelling.
#[cfg(unix)]
#[test]
fn walk_start_through_link_reports_stored_case() {
    let s = Scratch::new("link");
    fixture(&s.0, "StartFolder/Inner");
    let insensitive = aliases(&s.0, "StartFolder", "startfolder");
    std::os::unix::fs::symlink("startfolder/inner", s.0.join("via")).unwrap();
    let root = Root::open(&s.0).unwrap();
    let result = root.walk(Profile::Containment, "via", 8, 1);
    if insensitive {
        let w = result.unwrap();
        assert_eq!(w.resolved_path, path("StartFolder/Inner"));
        assert!(w
            .entries
            .iter()
            .all(|e| e.observed_path.starts_with(&path("StartFolder/Inner"))));
    } else {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
    }
}

/// Walks `requested` under both profiles and checks that it is refused
/// before enumeration with `unsupported_capability` and no `observed_path`.
#[cfg(unix)]
fn refused(root_dir: &Path, requested: &str) {
    let root = Root::open(root_dir).unwrap();
    for profile in PROFILES {
        let err = root
            .walk(profile, requested, 8, 2)
            .expect_err("an unverifiable start spelling must be refused");
        assert_eq!(
            err.kind(),
            ErrorKind::UnsupportedCapability,
            "{profile} {requested}: {err}"
        );
        assert_eq!(err.observed_path(), None, "{profile} {requested}");
    }
}

/// Start resolution needs only search permission on an ancestor; reporting
/// stored spellings must not add a read requirement. Where the platform
/// cannot read a stored spelling without listing (Unix other than Apple),
/// a start component below an ancestor that cannot be listed is kept only
/// when lookups prove it exact (an ASCII name in a case-exact directory);
/// otherwise the walk is refused with `unsupported_capability`, even for a
/// correctly spelled non-ASCII name. The same names below a listable
/// ancestor resolve. Skipped as root, which bypasses directory permissions.
#[cfg(unix)]
#[test]
fn walk_start_below_a_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        println!("walk spelling: search-only ancestor skipped as root");
        return;
    }
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    let s = Scratch::new("search");
    let nfc = "Caf\u{e9}";
    fixture(&s.0, "Locked/StartFolder");
    fixture(&s.0, "Locked/2026");
    fixture(&s.0, &format!("Locked/{nfc}"));
    fixture(&s.0, "Open/StartFolder");
    fixture(&s.0, &format!("Open/{nfc}"));
    let insensitive = aliases(&s.0.join("Locked"), "StartFolder", "startfolder");
    let locked = s.0.join("Locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o111)).unwrap();
    let _restore = Restore(locked.clone());
    assert!(
        fs::read_dir(&locked).is_err(),
        "the ancestor must not be listable"
    );

    // ASCII controls: proven exact by lookups, on every Unix.
    check(&s.0, "Locked/2026", "Locked/2026", true);
    let locked_nfc = format!("Locked/{nfc}");
    if cfg!(target_vendor = "apple") {
        // F_GETPATH reads the stored spelling with search permission only.
        check(&s.0, "Locked/StartFolder", "Locked/StartFolder", true);
        check(&s.0, &locked_nfc, &locked_nfc, true);
        check(
            &s.0,
            "Locked/startfolder",
            "Locked/StartFolder",
            insensitive,
        );
    } else {
        // Lookups prove an ASCII name exact only in a case-exact directory;
        // no other spelling of a non-ASCII name can be ruled out.
        if insensitive {
            refused(&s.0, "Locked/StartFolder");
            refused(&s.0, "Locked/startfolder");
        } else {
            check(&s.0, "Locked/StartFolder", "Locked/StartFolder", true);
            check(&s.0, "Locked/startfolder", "Locked/StartFolder", false);
        }
        refused(&s.0, &locked_nfc);
    }
    // Listable-ancestor controls: the listing supplies the stored spelling.
    check(&s.0, "Open/StartFolder", "Open/StartFolder", true);
    let open_nfc = format!("Open/{nfc}");
    check(&s.0, &open_nfc, &open_nfc, true);
    println!(
        "walk spelling: search-only ancestor checked (case-insensitive: {insensitive}, \
         stored spelling read without listing: {})",
        cfg!(target_vendor = "apple")
    );
}
