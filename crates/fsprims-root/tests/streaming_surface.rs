//! `open_regular`, `lookup`, metadata `read_dir`, `stat` `mtime`, the
//! bounded reader and the identity-mismatch refusal, against real trees.
//!
//! The stepwise tests hold an `open_regular` handle while the tree changes
//! under it, then compare a fresh `lookup` with what was recorded at open:
//! a lookup that reused the open-time parent, or compared only the leaf,
//! fails them.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use fsprims_root::{
    same_object, BoundedReader, ErrorKind, FileKind, ObjectId, PolicyReason, Profile,
    ReadDirOptions, Root, RootOptions, MAX_READ_DIR_ENTRIES,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("fsprims-stream-{tag}-{}-{n}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{}: {e}", p.display()),
            }
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dir_identity(p: &Path) -> ObjectId {
    Root::open(p).unwrap().identity().unwrap()
}

const PROFILES: [Profile; 2] = [Profile::Containment, Profile::NoLinks];

/// Replace the parent after open, keeping the same leaf through a hard link:
/// the fresh lookup reports the same leaf under a different parent, while a
/// leaf-only comparison still says "same object".
#[test]
fn lookup_detects_parent_swapped_via_hard_link() {
    let s = Scratch::new("swap");
    fs::create_dir(s.path("d")).unwrap();
    fs::write(s.path("d/leaf"), b"leaf").unwrap();
    let root = Root::open(&s.0).unwrap();
    for profile in PROFILES {
        let opened = root.open_regular(profile, "d/leaf").unwrap();
        let old_parent = dir_identity(&s.path("d"));
        assert_eq!(opened.parent_identity, old_parent);
        assert_eq!(opened.file.parent_identity(), Some(old_parent));

        let (leaf_id, open_parent) = (opened.stat.identity, opened.parent_identity);
        // Windows refuses to rename a directory while a file under it is
        // open, so the swap runs there with the identities recorded and the
        // handle closed.
        let opened = if cfg!(windows) {
            assert_held_descendant_blocks_rename(&s, "d", "old");
            drop(opened);
            None
        } else {
            Some(opened)
        };
        fs::rename(s.path("d"), s.path("old")).unwrap();
        fs::create_dir(s.path("d")).unwrap();
        fs::hard_link(s.path("old/leaf"), s.path("d/leaf")).unwrap();
        let new_parent = dir_identity(&s.path("d"));
        assert_ne!(new_parent, old_parent);

        let seen = root.lookup(profile, "d/leaf").unwrap();
        assert_eq!(seen.kind, FileKind::RegularFile);
        assert_eq!(seen.identity, leaf_id, "same leaf");
        assert_eq!(seen.parent_identity, new_parent, "the parent actually used");
        assert_ne!(seen.parent_identity, open_parent, "swap detected");

        // The control: a leaf-only comparison does not see the swap.
        let reopened = root.open_regular(profile, "d/leaf").unwrap();
        assert_eq!(reopened.stat.identity, leaf_id);
        if let Some(opened) = &opened {
            assert!(same_object(&opened.file, &reopened.file).unwrap());
        }
        assert_eq!(reopened.parent_identity, new_parent);

        drop((opened, reopened));
        fs::remove_dir_all(s.path("d")).unwrap();
        fs::rename(s.path("old"), s.path("d")).unwrap();
    }
}

/// Rename the parent after open: the old name is gone, and the new name
/// reports the same leaf and the same (renamed) parent.
#[test]
fn lookup_follows_a_renamed_parent() {
    let s = Scratch::new("rename");
    fs::create_dir(s.path("a")).unwrap();
    fs::write(s.path("a/leaf"), b"leaf").unwrap();
    let root = Root::open(&s.0).unwrap();
    for (profile, (from, to)) in PROFILES.into_iter().zip([("a", "z"), ("z", "a")]) {
        let opened = root.open_regular(profile, &format!("{from}/leaf")).unwrap();
        if cfg!(windows) {
            assert_held_descendant_blocks_rename(&s, from, to);
        }
        let (leaf_id, open_parent) = (opened.stat.identity, opened.parent_identity);
        // Windows: rename with the handle closed (see above).
        let opened = if cfg!(windows) {
            drop(opened);
            None
        } else {
            Some(opened)
        };
        fs::rename(s.path(from), s.path(to)).unwrap();

        let gone = root.lookup(profile, &format!("{from}/leaf")).unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::NotFound);
        let seen = root.lookup(profile, &format!("{to}/leaf")).unwrap();
        assert_eq!(seen.identity, leaf_id);
        assert_eq!(seen.parent_identity, open_parent);
        assert_eq!(seen.parent_identity, dir_identity(&s.path(to)));
        drop(opened);
    }
}

/// Windows refuses to rename a directory while a file under it is open,
/// whatever the share mode. If that ever changes, the tests above should
/// hold the handle across the rename on Windows too.
fn assert_held_descendant_blocks_rename(s: &Scratch, from: &str, to: &str) {
    let err = fs::rename(s.path(from), s.path(to))
        .expect_err("Windows renamed a directory with a file under it held open");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

/// `lookup` observes directories and links themselves, and refuses a final
/// link under `no-links/v0`.
#[test]
fn lookup_observes_without_following() {
    let s = Scratch::new("observe");
    fs::create_dir_all(s.path("a/sub")).unwrap();
    fs::write(s.path("a/f"), b"12345").unwrap();
    let root = Root::open(&s.0).unwrap();

    let dir = root.lookup(Profile::NoLinks, "a/sub").unwrap();
    assert_eq!(dir.kind, FileKind::Directory);
    assert_eq!(dir.byte_length, None);
    assert_eq!(dir.identity, dir_identity(&s.path("a/sub")));
    assert_eq!(dir.parent_identity, dir_identity(&s.path("a")));

    let top = root.lookup(Profile::NoLinks, "a").unwrap();
    assert_eq!(top.parent_identity, root.identity().unwrap());

    let file = root.lookup(Profile::NoLinks, "a/f").unwrap();
    assert_eq!(file.byte_length, Some(5));

    for name in ["a/..", "a/.", "."] {
        let err = root.lookup(Profile::Containment, name).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidName, "{name}");
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("f", s.path("a/link")).unwrap();
        let link = root.lookup(Profile::Containment, "a/link").unwrap();
        assert_eq!(link.kind, FileKind::Symlink);
        assert_ne!(link.identity, file.identity, "the link's own identity");
        let refused = root.lookup(Profile::NoLinks, "a/link").unwrap_err();
        assert_eq!(refused.reason(), Some(PolicyReason::LinkRefused));
    }
}

/// `open_regular` reads nothing, refuses non-regular leaves like
/// `open_read`, and its handle reads under a caller-owned bound.
#[test]
fn open_regular_returns_before_reading_and_bounds_are_the_callers() {
    let s = Scratch::new("open");
    fs::create_dir(s.path("a")).unwrap();
    fs::write(s.path("a/f"), b"0123456789").unwrap();
    let root = Root::open(&s.0).unwrap();

    let opened = root.open_regular(Profile::NoLinks, "a/f").unwrap();
    assert_eq!(opened.stat.kind, FileKind::RegularFile);
    assert_eq!(opened.stat.byte_length, Some(10));
    assert_eq!(opened.stat, opened.file.stat().unwrap());

    let mut exact = Vec::new();
    opened
        .file
        .bounded_reader(10)
        .read_to_end(&mut exact)
        .unwrap();
    assert_eq!(exact, b"0123456789");

    let opened = root.open_regular(Profile::NoLinks, "a/f").unwrap();
    let mut short = Vec::new();
    let err = opened
        .file
        .bounded_reader(9)
        .read_to_end(&mut short)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::FileTooLarge);
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<fsprims_root::Error>())
        .unwrap();
    assert_eq!(inner.kind(), ErrorKind::BoundExceeded);

    let dir = root.open_regular(Profile::NoLinks, "a").unwrap_err();
    assert_eq!(dir.kind(), ErrorKind::WrongType);
    let missing = root
        .open_regular(Profile::NoLinks, "a/missing")
        .unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::NotFound);
}

#[test]
fn bounded_reader_refuses_rather_than_truncates() {
    let read = |data: &[u8], max: u64, chunk: usize| {
        let mut r = BoundedReader::new(data, max);
        let mut out = Vec::new();
        let mut buf = vec![0u8; chunk];
        loop {
            match r.read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => return Err(e.kind()),
            }
        }
    };
    for chunk in [1, 3, 64] {
        assert_eq!(read(b"abcd", 4, chunk).unwrap(), b"abcd");
        assert_eq!(read(b"abcd", 5, chunk).unwrap(), b"abcd");
        assert_eq!(read(b"", 0, chunk).unwrap(), b"");
        assert_eq!(
            read(b"abcd", 3, chunk).unwrap_err(),
            std::io::ErrorKind::FileTooLarge
        );
        assert_eq!(
            read(b"a", 0, chunk).unwrap_err(),
            std::io::ErrorKind::FileTooLarge
        );
    }
}

#[test]
fn bounded_reader_overflow_is_sticky() {
    let bound = 4u64;
    let data: &[u8] = b"abcde";
    let mut r = BoundedReader::new(data, bound);
    let mut buf = [0u8; 4];
    // Read 1 delivers the bound.
    assert_eq!(r.read(&mut buf).unwrap(), 4);
    assert_eq!(&buf, b"abcd");
    // Read 2 finds the extra byte and refuses.
    let kind_of = |res: std::io::Result<usize>| match res {
        Ok(n) => panic!("read after overflow returned Ok({n})"),
        Err(e) => {
            let inner = e
                .get_ref()
                .and_then(|i| i.downcast_ref::<fsprims_root::Error>())
                .map(fsprims_root::Error::kind);
            (e.kind(), inner)
        }
    };
    let want = (
        std::io::ErrorKind::FileTooLarge,
        Some(ErrorKind::BoundExceeded),
    );
    assert_eq!(kind_of(r.read(&mut buf)), want);
    // Reads 3 and 4 stay refused: the source is drained, but the overflow
    // already happened, so neither end of input nor data may follow.
    assert_eq!(kind_of(r.read(&mut buf)), want);
    assert_eq!(kind_of(r.read(&mut buf)), want);
    // An empty read is still a no-op.
    assert_eq!(r.read(&mut []).unwrap(), 0);
}

/// A reader that reports more bytes than the buffer it was given.
struct OverReporting;

impl Read for OverReporting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(buf.len() + 4)
    }
}

#[test]
fn bounded_reader_refuses_an_inner_reader_that_over_reports() {
    let mut r = BoundedReader::new(OverReporting, 4);
    let mut buf = [0u8; 4];
    for _ in 0..3 {
        let err = r.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(r.consumed() <= r.max_bytes());
    }
}

#[cfg(unix)]
#[test]
fn open_regular_refuses_a_fifo_without_blocking() {
    let s = Scratch::new("fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(s.path("p"))
        .status()
        .unwrap();
    assert!(status.success());
    let root = Root::open(&s.0).unwrap();
    let err = root.open_regular(Profile::NoLinks, "p").unwrap_err();
    assert_eq!(err.reason(), Some(PolicyReason::SpecialFile));
    let seen = root.lookup(Profile::NoLinks, "p").unwrap();
    assert_eq!(seen.kind, FileKind::Other);
}

/// Metadata listings carry per-entry identity, mtime and (regular files)
/// size, and the listed directory's identity, also when empty.
#[test]
fn read_dir_metadata_and_expected_directory_identity() {
    let s = Scratch::new("listing");
    fs::create_dir_all(s.path("a/dir")).unwrap();
    fs::create_dir(s.path("empty")).unwrap();
    fs::write(s.path("a/f"), b"abc").unwrap();
    let root = Root::open(&s.0).unwrap();
    let a_id = dir_identity(&s.path("a"));

    let opts = ReadDirOptions {
        metadata: true,
        ..ReadDirOptions::new(8)
    };
    let listing = root.read_dir_listing(Profile::NoLinks, "a", &opts).unwrap();
    assert_eq!(listing.directory_identity, Some(a_id));
    assert_eq!(listing.entries.len(), 2);
    for e in &listing.entries {
        let m = e.metadata.expect("metadata on every entry");
        let seen = root
            .lookup(Profile::NoLinks, &format!("a/{}", e.name))
            .unwrap();
        assert_eq!(m.identity, seen.identity, "{}", e.name);
        assert_eq!(m.mtime, seen.mtime, "{}", e.name);
        assert_eq!(m.byte_length, seen.byte_length, "{}", e.name);
        assert_eq!(e.kind, seen.kind);
    }

    let empty = root
        .read_dir_listing(Profile::NoLinks, "empty", &opts)
        .unwrap();
    assert!(empty.entries.is_empty());
    assert_eq!(
        empty.directory_identity,
        Some(dir_identity(&s.path("empty")))
    );

    // Plain listings carry neither.
    let plain = root
        .read_dir_listing(Profile::NoLinks, "a", &ReadDirOptions::new(8))
        .unwrap();
    assert!(plain.directory_identity.is_none());
    assert!(plain.entries.iter().all(|e| e.metadata.is_none()));

    // The expected identity is checked before enumeration and before the
    // bound, empty directory included.
    let other = dir_identity(&s.path("empty"));
    for (name, max) in [("a", 0), ("empty", 8)] {
        let wrong = if name == "a" { other } else { a_id };
        let err = root
            .read_dir_listing(
                Profile::NoLinks,
                name,
                &ReadDirOptions {
                    expected_directory_identity: Some(wrong),
                    ..ReadDirOptions::new(max)
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PolicyDenied, "{name}");
        assert_eq!(err.reason(), Some(PolicyReason::IdentityMismatch), "{name}");
    }
    let ok = root
        .read_dir_listing(
            Profile::NoLinks,
            "a",
            &ReadDirOptions {
                expected_directory_identity: Some(a_id),
                ..ReadDirOptions::new(8)
            },
        )
        .unwrap();
    assert_eq!(ok.directory_identity, Some(a_id));
    assert!(ok.entries.iter().all(|e| e.metadata.is_none()));
}

#[test]
fn open_root_identity_mismatch_is_policy_denied() {
    let s = Scratch::new("root-id");
    fs::create_dir(s.path("x")).unwrap();
    let err = Root::open_with(
        &s.0,
        &RootOptions {
            expected_identity: Some(dir_identity(&s.path("x"))),
            ..RootOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PolicyDenied);
    assert_eq!(err.reason(), Some(PolicyReason::IdentityMismatch));
}

/// `stat` reports the native mtime exactly, before the Unix epoch included.
#[test]
fn stat_mtime_round_trips() {
    let s = Scratch::new("mtime");
    fs::write(s.path("f"), b"x").unwrap();
    let file = fs::OpenOptions::new()
        .write(true)
        .open(s.path("f"))
        .unwrap();
    let before_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_nanos(100);
    file.set_modified(before_epoch).unwrap();
    drop(file);
    let root = Root::open(&s.0).unwrap();
    let opened = root.open_regular(Profile::NoLinks, "f").unwrap();
    assert_eq!(opened.stat.mtime.seconds, -1);
    assert_eq!(opened.stat.mtime.nanoseconds, 999_999_900);
    assert_eq!(
        root.lookup(Profile::NoLinks, "f").unwrap().mtime,
        opened.stat.mtime
    );
}

/// The listing bound at a consumer-sized cap: `n` entries succeed and one
/// more refuses the whole listing, in plain and metadata mode.
#[test]
fn read_dir_bound_at_one_hundred_thousand_entries() {
    const N: usize = 100_000;
    const { assert!(N <= MAX_READ_DIR_ENTRIES) };
    let s = Scratch::new("bound");
    fs::create_dir(s.path("d")).unwrap();
    for i in 0..N {
        fs::File::create(s.path(&format!("d/{i:06}"))).unwrap();
    }
    let root = Root::open(&s.0).unwrap();
    for metadata in [false, true] {
        let opts = ReadDirOptions {
            metadata,
            ..ReadDirOptions::new(N)
        };
        let listing = root.read_dir_listing(Profile::NoLinks, "d", &opts).unwrap();
        assert_eq!(listing.entries.len(), N, "metadata={metadata}");
    }
    fs::File::create(s.path("d/overflow")).unwrap();
    for metadata in [false, true] {
        let opts = ReadDirOptions {
            metadata,
            ..ReadDirOptions::new(N)
        };
        let err = root
            .read_dir_listing(Profile::NoLinks, "d", &opts)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BoundExceeded, "metadata={metadata}");
    }
}
