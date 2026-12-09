//! Native overlayfs cell.
//!
//! Runs only when `scripts/overlayfs-cell.sh` has mounted a prepared overlay
//! and exported its layout; otherwise every test returns at once. The script
//! checks that each test printed its completion line, so a skipped run cannot
//! pass for a graded one.
//!
//! Environment (set by the script):
//! - `FSPRIMS_OVERLAY_MERGED`: the overlay mount, used as the held root.
//! - `FSPRIMS_OVERLAY_UPPER`: the upper directory.
//! - `FSPRIMS_OVERLAY_LOWERS`: the lower directories, `:`-separated, top first.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

use fsprims_root::{ErrorKind, FileKind, ObjectId, Profile, ReadOptions, Root, WalkDescent};

const PROFILES: [Profile; 2] = [Profile::Containment, Profile::NoLinks];
const RACERS: usize = 8;

struct Layout {
    merged: PathBuf,
    upper: PathBuf,
    lowers: Vec<PathBuf>,
}

fn layout() -> Option<Layout> {
    let merged = std::env::var_os("FSPRIMS_OVERLAY_MERGED")?;
    let upper = std::env::var_os("FSPRIMS_OVERLAY_UPPER").expect("FSPRIMS_OVERLAY_UPPER");
    let lowers = std::env::var("FSPRIMS_OVERLAY_LOWERS").expect("FSPRIMS_OVERLAY_LOWERS");
    Some(Layout {
        merged: merged.into(),
        upper: upper.into(),
        lowers: lowers.split(':').map(PathBuf::from).collect(),
    })
}

fn absent(p: &Path) -> bool {
    matches!(fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

fn lower_bytes(l: &Layout, name: &str) -> Vec<u8> {
    for lower in &l.lowers {
        if let Ok(b) = fs::read(lower.join(name)) {
            return b;
        }
    }
    panic!("{name}: not in any lower layer");
}

/// Every entry under `dir`: regular files with their bytes, directories,
/// links with their targets, and other objects (an upper layer's whiteouts)
/// with their device numbers.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.insert(rel, format!("link {}", target.display()));
            } else if meta.is_dir() {
                out.insert(rel, "dir".to_owned());
                walk(base, &path, out);
            } else if !meta.is_file() {
                use std::os::unix::fs::MetadataExt;
                out.insert(rel, format!("other {:o} {}", meta.mode(), meta.rdev()));
            } else {
                let bytes = fs::read(&path).unwrap();
                out.insert(rel, format!("file {}", String::from_utf8_lossy(&bytes)));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn read(root: &Root, name: &str) -> Vec<u8> {
    root.open_read(Profile::Containment, name, 1 << 16)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The raw `(st_dev, st_ino)` of `name`, read from the held handle. The
/// product refuses identity on overlayfs, so this asserts that refusal and
/// then measures the raw values for the report.
fn identity(root: &Root, name: &str) -> ObjectId {
    use std::os::unix::fs::MetadataExt;
    let (_, held) = root
        .open_read_with(Profile::Containment, name, &ReadOptions::new(1 << 16))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let refused = held
        .identity()
        .expect_err("identity must be refused on overlayfs");
    assert_eq!(
        refused.kind(),
        ErrorKind::UnsupportedCapability,
        "{refused}"
    );
    assert_eq!(refused.filesystem(), Some("overlayfs"), "{refused}");
    let meta = held.as_file().metadata().unwrap();
    ObjectId::Unix {
        device: meta.dev(),
        inode: meta.ino(),
    }
}

/// `walk` on overlayfs: the merged view, graded against an independent
/// no-follow walk of the mount. Entries from every layer and from a
/// copied-up directory appear; whited-out names and an opaque directory's
/// hidden lower entries do not; links are reported, not descended; nothing is
/// copied up. Runs before the create cell, which reuses the whited-out names.
#[test]
fn overlay_walk_cell() {
    let Some(l) = layout() else {
        eprintln!("overlayfs cell: not configured, skipped");
        return;
    };
    let root = Root::open(&l.merged).unwrap();
    assert_eq!(root.capabilities().filesystem, "overlayfs");
    let upper_before = snapshot(&l.upper);
    let lowers_before: Vec<_> = l.lowers.iter().map(|d| snapshot(d)).collect();

    // Independent walk of the mount: std, no link followed, every directory
    // descended (the fixture is shallower than the bound).
    fn host_rows(
        base: &Path,
        dir: &[String],
        depth: u32,
        out: &mut Vec<(Vec<String>, FileKind, u32)>,
    ) {
        let host = dir.iter().fold(base.to_path_buf(), |p, c| p.join(c));
        for e in fs::read_dir(&host).unwrap() {
            let e = e.unwrap();
            let ft = fs::symlink_metadata(e.path()).unwrap().file_type();
            let mut path = dir.to_vec();
            path.push(e.file_name().into_string().unwrap());
            let kind = if ft.is_symlink() {
                FileKind::Symlink
            } else if ft.is_dir() {
                FileKind::Directory
            } else if ft.is_file() {
                FileKind::RegularFile
            } else {
                FileKind::Other
            };
            if kind == FileKind::Directory {
                host_rows(base, &path, depth + 1, out);
            }
            out.push((path, kind, depth + 1));
        }
    }
    let mut expected = Vec::new();
    host_rows(&l.merged, &["a".to_owned()], 0, &mut expected);
    expected.sort();

    let p = |s: &str| -> Vec<String> { s.split('/').map(str::to_owned).collect() };
    for profile in PROFILES {
        let w = root
            .walk(profile, "a", 4096, 8)
            .unwrap_or_else(|e| panic!("{profile}: {e}"));
        assert_eq!(w.resolved_path, p("a"), "{profile}");
        assert!(!w.depth_pruned, "{profile}");
        let mut got: Vec<_> = w
            .entries
            .iter()
            .map(|e| (e.observed_path.clone(), e.kind, e.depth))
            .collect();
        got.sort();
        assert_eq!(
            got, expected,
            "{profile}: walk differs from the merged view"
        );
        for e in &w.entries {
            let want = if e.kind == FileKind::Directory {
                WalkDescent::Descended
            } else {
                WalkDescent::NotApplicable
            };
            assert_eq!(e.descent, want, "{profile}: {:?}", e.observed_path);
        }

        let kind_of = |name: &str| {
            w.entries
                .iter()
                .find(|e| e.observed_path == p(name))
                .map(|e| e.kind)
        };
        for (name, kind) in [
            ("a/upper_file", FileKind::RegularFile),
            ("a/deep_lower", FileKind::RegularFile),
            ("a/existing", FileKind::RegularFile),
            ("a/dir/inner", FileKind::RegularFile),
            ("a/opaque", FileKind::Directory),
            ("a/walk_merged/lower_entry", FileKind::RegularFile),
            ("a/walk_merged/upper_entry", FileKind::RegularFile),
            ("a/walk_merged/sub/deep", FileKind::RegularFile),
            ("a/link", FileKind::Symlink),
            ("a/dangling", FileKind::Symlink),
            ("a/escape_link", FileKind::Symlink),
        ] {
            assert_eq!(kind_of(name), Some(kind), "{profile}: {name}");
        }
        for name in [
            "a/gone_c",
            "a/gone_n",
            "a/gone_dir_c",
            "a/gone_dir_n",
            "a/gone_dir_c/inner",
            "a/opaque/old_c",
            "a/opaque/old_n",
            "a/walk_merged/gone",
            "a/race_lower_0",
        ] {
            assert_eq!(kind_of(name), None, "{profile}: {name} must be hidden");
        }

        // Pruned at depth 1: directories reported without descent.
        let pruned = root.walk(profile, "a", 4096, 1).unwrap();
        assert!(pruned.depth_pruned, "{profile}");
        assert!(pruned.entries.iter().all(|e| e.depth == 1), "{profile}");
        let opaque = pruned
            .entries
            .iter()
            .find(|e| e.observed_path == p("a/opaque"))
            .expect("a/opaque");
        assert_eq!(opaque.descent, WalkDescent::NotDescendedDepthLimit);

        // The bound counts merged entries.
        let over = root.walk(profile, "a", expected.len() - 1, 8).unwrap_err();
        assert_eq!(over.kind(), ErrorKind::BoundExceeded, "{profile}: {over}");
        assert!(over.observed_path().is_none(), "{profile}");
    }

    assert_eq!(snapshot(&l.upper), upper_before, "walk must not copy up");
    for (dir, before) in l.lowers.iter().zip(&lowers_before) {
        assert_eq!(&snapshot(dir), before, "walk must not change a lower layer");
    }
    println!("overlayfs cell: walk passed");
}

/// Exclusive create on overlayfs: existing entries from any layer, whiteouts,
/// opaque directories, copy-up and concurrent creators.
#[test]
fn overlay_create_exclusive_cell() {
    let Some(l) = layout() else {
        eprintln!("overlayfs cell: not configured, skipped");
        return;
    };
    let root = Root::open(&l.merged).unwrap();
    assert_eq!(root.capabilities().filesystem, "overlayfs");
    let lowers_before: Vec<_> = l.lowers.iter().map(|d| snapshot(d)).collect();
    assert!(lowers_before.iter().all(|s| !s.is_empty()));

    // Existing final entries visible from a lower layer, whatever their type:
    // `already_exists` under both profiles, nothing copied up, links not
    // followed, lower bytes unchanged.
    for profile in PROFILES {
        for name in [
            "a/existing",
            "a/deep_lower",
            "a/link",
            "a/dangling",
            "a/escape_link",
            "a/dir",
            "a/opaque",
            "a/upper_file",
        ] {
            let err = root.create_exclusive(profile, name).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{name}: {err}");
        }
    }
    for name in [
        "a/existing",
        "a/deep_lower",
        "a/link",
        "a/dangling",
        "a/escape_link",
        "a/dir",
    ] {
        assert!(absent(&l.upper.join(name)), "{name}: copied up by create");
    }
    // The escaping link's target sits beside the overlay mount.
    let outside = l.merged.parent().unwrap().join("escape_target");
    assert!(absent(&outside), "escape target created");
    assert_eq!(
        fs::read(l.upper.join("a/upper_file")).unwrap(),
        b"upper-bytes"
    );
    assert_eq!(read(&root, "a/upper_file"), b"upper-bytes");
    assert!(
        absent(&l.merged.join("a/missing_target")),
        "dangling target created"
    );
    assert!(
        absent(&l.upper.join("a/missing_target")),
        "dangling target created"
    );
    assert_eq!(lower_bytes(&l, "a/existing"), b"lower-existing");
    assert_eq!(read(&root, "a/existing"), b"lower-existing");

    // A copied-up entry stays an existing entry.
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(l.merged.join("a/copyup"))
            .unwrap();
        f.write_all(b"+upper").unwrap();
    }
    assert!(!absent(&l.upper.join("a/copyup")), "copy-up did not happen");
    for profile in PROFILES {
        let err = root.create_exclusive(profile, "a/copyup").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists, "a/copyup: {err}");
    }
    assert_eq!(read(&root, "a/copyup"), b"lower-copyup+upper");
    assert_eq!(lower_bytes(&l, "a/copyup"), b"lower-copyup");

    // Whited-out names (a file, a directory) and names that exist only in an
    // opaque directory's hidden lower tree are free. Each profile gets its own
    // names: create makes a fresh, empty upper file and never exposes the
    // lower bytes.
    for (profile, tag) in [(Profile::Containment, "c"), (Profile::NoLinks, "n")] {
        for name in [
            format!("a/gone_{tag}"),
            format!("a/gone_dir_{tag}"),
            format!("a/opaque/old_{tag}"),
        ] {
            assert_eq!(
                root.open_read(Profile::Containment, &name, 64)
                    .unwrap_err()
                    .kind(),
                ErrorKind::NotFound,
                "{name}: lower entry not hidden"
            );
            let mut held = root
                .create_exclusive(profile, &name)
                .unwrap_or_else(|e| panic!("{name} ({}): {e}", profile.id()));
            // `stat` is identity-bearing and refused on overlayfs; the
            // length comes from the held file instead.
            assert_eq!(
                held.stat().unwrap_err().kind(),
                ErrorKind::UnsupportedCapability,
                "{name}: stat must be refused on overlayfs"
            );
            assert_eq!(
                held.as_file().metadata().unwrap().len(),
                0,
                "{name}: lower data"
            );
            held.as_file_mut().write_all(b"fresh").unwrap();
            drop(held);
            assert_eq!(read(&root, &name), b"fresh", "{name}");
            assert_eq!(
                fs::read(l.upper.join(&name)).unwrap(),
                b"fresh",
                "{name}: not in the upper layer"
            );
        }
    }

    // Concurrent creators of one name: exactly one wins, on a fresh name and
    // on a whited-out lower name.
    let race_names: Vec<String> = (0..32)
        .flat_map(|i| [format!("a/race_new_{i}"), format!("a/race_lower_{i}")])
        .collect();
    for name in &race_names {
        let barrier = Arc::new(Barrier::new(RACERS));
        let handles: Vec<_> = (0..RACERS)
            .map(|t| {
                let barrier = Arc::clone(&barrier);
                let merged = l.merged.clone();
                let name = name.clone();
                std::thread::spawn(move || {
                    let root = Root::open(&merged).unwrap();
                    barrier.wait();
                    root.create_exclusive(PROFILES[t % 2], &name)
                        .map(|mut held| {
                            held.as_file_mut()
                                .write_all(format!("winner-{t}").as_bytes())
                                .unwrap();
                            t
                        })
                        .map_err(|e| e.kind())
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<usize> = results.iter().filter_map(|r| r.ok()).collect();
        assert_eq!(winners.len(), 1, "{name}: {results:?}");
        assert!(
            results
                .iter()
                .all(|r| matches!(r, Ok(_) | Err(ErrorKind::AlreadyExists))),
            "{name}: {results:?}"
        );
        assert_eq!(
            read(&root, name),
            format!("winner-{}", winners[0]).as_bytes(),
            "{name}: not only the winner's bytes"
        );
    }

    // Every lower layer is unchanged: entries, bytes, directories and links.
    let lowers_after: Vec<_> = l.lowers.iter().map(|d| snapshot(d)).collect();
    assert_eq!(lowers_before, lowers_after, "a lower layer changed");
    assert_eq!(lower_bytes(&l, "a/deep_lower"), b"lower-deep");

    println!("overlayfs cell: create_exclusive passed");
}

/// Identity on overlayfs, observed and reported, never failed here:
/// uniqueness (distinct live objects across layers and after copy-up never
/// share an identity) and copy-up stability (a file keeps its identity when
/// copied up). The script decides what a result means.
#[test]
fn overlay_identity_cell() {
    let Some(l) = layout() else {
        eprintln!("overlayfs cell: not configured, skipped");
        return;
    };
    let root = Root::open(&l.merged).unwrap();

    let before = identity(&root, "a/ident_copyup");
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(l.merged.join("a/ident_copyup"))
            .unwrap();
        f.write_all(b"+upper").unwrap();
    }
    let after = identity(&root, "a/ident_copyup");
    println!(
        "overlayfs identity: stability {}",
        if before == after { "kept" } else { "changed" }
    );

    for i in 0..64 {
        drop(
            root.create_exclusive(Profile::Containment, &format!("a/ident_upper_{i}"))
                .unwrap(),
        );
    }
    let mut names: Vec<String> = Vec::new();
    names.extend((0..64).map(|i| format!("a/ident_lower_{i}")));
    names.extend((0..64).map(|i| format!("a/ident_deep_{i}")));
    names.extend((0..64).map(|i| format!("a/ident_upper_{i}")));
    names.push("a/ident_copyup".to_owned());

    let mut seen: HashMap<ObjectId, String> = HashMap::new();
    let mut collisions = Vec::new();
    for name in names {
        let id = identity(&root, &name);
        if let Some(other) = seen.insert(id, name.clone()) {
            collisions.push(format!("{other} and {name}: {id:?}"));
        }
    }
    if collisions.is_empty() {
        println!("overlayfs identity: uniqueness passed");
    } else {
        println!(
            "overlayfs identity: uniqueness failed, {} collisions, first: {}",
            collisions.len(),
            collisions[0]
        );
    }
    println!("overlayfs cell: identity observed");
}
