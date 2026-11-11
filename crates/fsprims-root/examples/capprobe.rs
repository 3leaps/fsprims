// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capability probe for the OS handle strategy (development tool only).
//!
//! Builds a small fixture tree under a scratch directory and reports, one JSON
//! object per line, what the host kernel and filesystem actually do for the
//! primitives `fsprims-root` intends to rely on:
//!
//! ```text
//! {"probe":"...","result":"supported|unsupported|error","detail":"..."}
//! ```
//!
//! `supported` means the primitive exists and behaved as the design expects;
//! `unsupported` means the primitive is absent or refused by the platform;
//! `error` means it exists but behaved unexpectedly (read `detail`).
//!
//! The scratch directory defaults to the system temp dir; pass a directory as
//! the first argument to probe another filesystem. Output never contains
//! absolute paths: fixture entries are named relative to the fixture root.
//!
//! ```text
//! cargo run -p fsprims-root --example capprobe [-- <scratch-dir>]
//! ```

use std::fmt::Write as _;

/// Prints one probe result as a JSON line.
fn emit(probe: &str, result: &str, detail: &str) {
    println!(
        "{{\"probe\":\"{}\",\"result\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(probe),
        json_escape(result),
        json_escape(detail)
    );
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(unix)]
fn main() {
    let base = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    if let Err(e) = unix::run(&base) {
        emit("fixture", "error", &format!("probe aborted: {e}"));
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    emit(
        "os",
        "unsupported",
        "not run: the Windows probe body is pending a Windows host",
    );
}

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use rustix::fs::{openat, statat, AtFlags, FileType, Mode, OFlags, CWD};
    use rustix::io::Errno;

    use super::emit;

    /// Fixture layout, relative to `<scratch>/capprobe-<unique>/`:
    ///
    /// ```text
    /// outside/secret.txt         target outside the held root
    /// root/                      the held root
    ///   dir/file.txt
    ///   link_in      -> dir/file.txt          in-root relative link
    ///   link_escape  -> ../outside/secret.txt escaping relative link
    ///   link_abs     -> <abs>/root/dir/file.txt absolute link
    ///   link_reenter -> ../root/dir/file.txt  leaves and re-enters the root
    ///   linkdir      -> dir                   symlinked intermediate dir
    ///   xonly/       mode 0o111 (execute-only)
    ///     inner/f
    ///   fifo         named pipe
    ///   dangling     -> missing_target        dangling final link
    /// ```
    struct Fixture {
        top: PathBuf,
        root: PathBuf,
    }

    impl Fixture {
        fn build(base: &Path) -> std::io::Result<Self> {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let top = base.join(format!("capprobe-{}-{nanos}", std::process::id()));
            let root = top.join("root");
            fs::create_dir_all(top.join("outside"))?;
            fs::write(top.join("outside/secret.txt"), b"outside")?;
            fs::create_dir_all(root.join("dir"))?;
            fs::write(root.join("dir/file.txt"), b"inside")?;
            symlink("dir/file.txt", root.join("link_in"))?;
            symlink("../outside/secret.txt", root.join("link_escape"))?;
            symlink(root.join("dir/file.txt"), root.join("link_abs"))?;
            symlink("../root/dir/file.txt", root.join("link_reenter"))?;
            symlink("dir", root.join("linkdir"))?;
            symlink("missing_target", root.join("dangling"))?;
            fs::create_dir_all(root.join("xonly/inner"))?;
            fs::write(root.join("xonly/inner/f"), b"x")?;
            fs::set_permissions(root.join("xonly"), fs::Permissions::from_mode(0o111))?;
            make_fifo(&root.join("fifo"))?;
            Ok(Self { top, root })
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::set_permissions(self.root.join("xonly"), fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&self.top);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn make_fifo(path: &Path) -> std::io::Result<()> {
        rustix::fs::mkfifoat(CWD, path, Mode::from_raw_mode(0o600))?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn make_fifo(path: &Path) -> std::io::Result<()> {
        // rustix does not expose mkfifoat on Apple targets; use the tool.
        let status = std::process::Command::new("mkfifo").arg(path).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("mkfifo failed"))
        }
    }

    /// Renders an errno as `NAME (n)` for the names the probes care about.
    pub(super) fn errno(e: Errno) -> String {
        let known: &[(Errno, &str)] = &[
            (Errno::LOOP, "ELOOP"),
            (Errno::XDEV, "EXDEV"),
            (Errno::NOENT, "ENOENT"),
            (Errno::ACCESS, "EACCES"),
            (Errno::EXIST, "EEXIST"),
            (Errno::NOTDIR, "ENOTDIR"),
            (Errno::PERM, "EPERM"),
            (Errno::NOSYS, "ENOSYS"),
            (Errno::INVAL, "EINVAL"),
            (Errno::AGAIN, "EAGAIN"),
            (Errno::TOOBIG, "E2BIG"),
            (Errno::NOTSUP, "ENOTSUP"),
            (Errno::MLINK, "EMLINK"),
            (Errno::BADF, "EBADF"),
        ];
        // Darwin ENOTCAPABLE (O_RESOLVE_BENEATH refusal); rustix has no name.
        let apple_notcapable = cfg!(target_vendor = "apple") && e.raw_os_error() == 107;
        let name = known
            .iter()
            .find(|(k, _)| *k == e)
            .map(|(_, n)| (*n).to_owned())
            .or_else(|| apple_notcapable.then(|| "ENOTCAPABLE".to_owned()))
            .unwrap_or_else(|| std::io::Error::from(e).to_string());
        format!("{name} ({})", e.raw_os_error())
    }

    pub(super) fn outcome(r: &rustix::io::Result<OwnedFd>) -> String {
        match r {
            Ok(_) => "opened".to_owned(),
            Err(e) => errno(*e),
        }
    }

    /// Records an expectation: `want_ok` or one of the accepted errnos.
    pub(super) fn expect(
        probe: &str,
        what: &str,
        r: &rustix::io::Result<OwnedFd>,
        want: Result<(), &[Errno]>,
    ) {
        let matched = match (r, want) {
            (Ok(_), Ok(())) => true,
            (Err(e), Err(accept)) => accept.contains(e),
            _ => false,
        };
        let want_s = match want {
            Ok(()) => "opened".to_owned(),
            Err(accept) => accept
                .iter()
                .map(|e| errno(*e))
                .collect::<Vec<_>>()
                .join(" or "),
        };
        emit(
            probe,
            if matched { "supported" } else { "error" },
            &format!("{what}: expected {want_s}, observed {}", outcome(r)),
        );
    }

    fn dir_flags() -> OFlags {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
    }

    pub(super) fn run(base: &Path) -> std::io::Result<()> {
        let uts = rustix::system::uname();
        emit(
            "os",
            "supported",
            &format!(
                "sysname={} release={} machine={} version={}",
                uts.sysname().to_string_lossy(),
                uts.release().to_string_lossy(),
                uts.machine().to_string_lossy(),
                uts.version().to_string_lossy()
            ),
        );
        let euid = rustix::process::geteuid();
        emit(
            "euid",
            "supported",
            &format!("euid={} root={}", euid.as_raw(), euid.is_root()),
        );

        let fx = Fixture::build(base)?;
        emit(
            "fixture",
            "supported",
            "built: dir/, link_in, link_escape, link_abs, link_reenter, linkdir, xonly/ (0o111), fifo, dangling, ../outside/",
        );
        let root = openat(CWD, &fx.root, dir_flags(), Mode::empty())?;

        fstype(&root);
        per_component(&root);
        fifo_leaf(&root);
        excl_dangling(&root);
        xdev(&root);
        xonly(&root, euid.is_root());
        os::probes(&root, euid.is_root());
        Ok(())
    }

    fn fstype(root: &OwnedFd) {
        match rustix::fs::fstatfs(root) {
            Ok(st) => emit("fstype", "supported", &os::describe_statfs(&st)),
            Err(e) => emit("fstype", "error", &format!("fstatfs: {}", errno(e))),
        }
    }

    /// The extracted walker's primitive: open each component with
    /// O_NOFOLLOW|O_DIRECTORY so a symlinked directory is refused.
    fn per_component(root: &OwnedFd) {
        let flags = dir_flags() | OFlags::NOFOLLOW;
        let r = openat(root, "dir", flags, Mode::empty());
        expect(
            "openat_nofollow_dir_control",
            "openat(dir, O_NOFOLLOW|O_DIRECTORY)",
            &r,
            Ok(()),
        );
        let r = openat(root, "linkdir", flags, Mode::empty());
        expect(
            "openat_nofollow_symlinked_dir",
            "openat(linkdir, O_NOFOLLOW|O_DIRECTORY)",
            &r,
            Err(&[Errno::LOOP, Errno::NOTDIR]),
        );
        let leaf = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let r = openat(root, "link_in", leaf, Mode::empty());
        expect(
            "openat_nofollow_leaf_link",
            "openat(link_in, O_NOFOLLOW)",
            &r,
            Err(&[Errno::LOOP]),
        );
    }

    /// A FIFO leaf opened with O_NONBLOCK must not hang; fstat then reports
    /// the type so the caller can refuse it.
    fn fifo_leaf(root: &OwnedFd) {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let start = Instant::now();
        let r = openat(root, "fifo", flags, Mode::empty());
        let elapsed = start.elapsed().as_millis();
        match r {
            Ok(fd) => match rustix::fs::fstat(&fd) {
                Ok(st) => {
                    let ft = FileType::from_raw_mode(st.st_mode);
                    let ok = ft == FileType::Fifo;
                    emit(
                        "fifo_leaf_nonblock",
                        if ok { "supported" } else { "error" },
                        &format!(
                            "openat(fifo, O_NOFOLLOW|O_NONBLOCK) returned in {elapsed} ms; fstat type={ft:?}"
                        ),
                    );
                }
                Err(e) => emit(
                    "fifo_leaf_nonblock",
                    "error",
                    &format!("fstat: {}", errno(e)),
                ),
            },
            Err(e) => emit(
                "fifo_leaf_nonblock",
                "error",
                &format!("openat(fifo): {} after {elapsed} ms", errno(e)),
            ),
        }
    }

    /// O_CREAT|O_EXCL on an existing dangling final link must fail with
    /// EEXIST and must not create the link target.
    fn excl_dangling(root: &OwnedFd) {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let r = openat(root, "dangling", flags, Mode::from_raw_mode(0o600));
        let created = statat(root, "missing_target", AtFlags::SYMLINK_NOFOLLOW).is_ok();
        let ok = matches!(r, Err(Errno::EXIST)) && !created;
        emit(
            "excl_create_dangling_link",
            if ok { "supported" } else { "error" },
            &format!(
                "openat(dangling, O_CREAT|O_EXCL|O_NOFOLLOW): expected EEXIST and no target, observed {}; target created={created}",
                outcome(&r)
            ),
        );
    }

    /// The no-xdev mechanism: compare st_dev of held handles.
    fn xdev(root: &OwnedFd) {
        let dev_of = |fd: &OwnedFd| rustix::fs::fstat(fd).map(|s| s.st_dev);
        let Ok(root_dev) = dev_of(root) else {
            emit("xdev_st_dev", "error", "fstat(root) failed");
            return;
        };
        let mut parts = Vec::new();
        let mut any_diff = false;
        for (label, path) in [("/", "/"), ("/dev", "/dev"), ("/proc", "/proc")] {
            match openat(CWD, path, dir_flags(), Mode::empty()) {
                Ok(fd) => match dev_of(&fd) {
                    Ok(d) => {
                        let same = d == root_dev;
                        any_diff |= !same;
                        parts.push(format!(
                            "{label}: {}",
                            if same {
                                "same device"
                            } else {
                                "different device"
                            }
                        ));
                    }
                    Err(e) => parts.push(format!("{label}: fstat {}", errno(e))),
                },
                Err(e) => parts.push(format!("{label}: {}", errno(e))),
            }
        }
        // Within the fixture, every entry shares the root's device.
        let inner_same = openat(root, "dir", dir_flags() | OFlags::NOFOLLOW, Mode::empty())
            .ok()
            .and_then(|fd| dev_of(&fd).ok())
            .is_some_and(|d| d == root_dev);
        emit(
            "xdev_st_dev",
            if any_diff && inner_same {
                "supported"
            } else {
                "error"
            },
            &format!(
                "fixture root vs {}; fixture dir/ same device as root={inner_same}",
                parts.join(", ")
            ),
        );
    }

    /// An execute-only directory: the walker cannot open it O_RDONLY, so a
    /// search-only open (O_PATH on Linux, O_SEARCH on Apple) is needed to
    /// traverse it.
    fn xonly(root: &OwnedFd, is_root: bool) {
        let note = if is_root {
            " (euid 0: permission bits are not enforced, check not meaningful)"
        } else {
            ""
        };
        let r = openat(root, "xonly", dir_flags() | OFlags::NOFOLLOW, Mode::empty());
        let res = match (&r, is_root) {
            (_, true) => "unsupported",
            (Err(Errno::ACCESS), false) => "supported",
            _ => "error",
        };
        emit(
            "xonly_rdonly_refused",
            res,
            &format!(
                "openat(xonly, O_RDONLY|O_DIRECTORY|O_NOFOLLOW): expected EACCES, observed {}{note}",
                outcome(&r)
            ),
        );
        os::search_open(root, note, is_root);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod os {
        use std::os::fd::OwnedFd;

        use rustix::fs::{openat, openat2, Mode, OFlags, ResolveFlags, CWD};
        use rustix::io::Errno;

        use super::{dir_flags, emit, errno, expect, outcome};

        pub(super) fn describe_statfs(st: &rustix::fs::StatFs) -> String {
            #[allow(clippy::unnecessary_cast)]
            let magic = st.f_type as u64;
            let name = match magic {
                0x794c_7630 => "overlayfs",
                0xef53 => "ext2/3/4",
                0x0102_1994 => "tmpfs",
                0x9123_683e => "btrfs",
                0x5846_5342 => "xfs",
                0x6a65_6a63 => "virtiofs",
                0x0102_1997 => "9p",
                0x6573_5546 => "fuse",
                0x6566_6567 => "fakeowner",
                0x0000_9fa0 => "proc",
                _ => "unknown",
            };
            format!("statfs f_type=0x{magic:x} ({name})")
        }

        pub(super) fn search_open(root: &OwnedFd, note: &str, is_root: bool) {
            let path = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let r = openat(root, "xonly", path, Mode::empty());
            let inner = r
                .as_ref()
                .map_err(|e| *e)
                .and_then(|fd| openat(fd, "inner", path, Mode::empty()));
            let ok = r.is_ok() && inner.is_ok();
            emit(
                "xonly_o_path_traverse",
                match (ok, is_root) {
                    (true, false) => "supported",
                    (true, true) => "unsupported",
                    _ => "error",
                },
                &format!(
                    "openat(xonly, O_PATH|O_DIRECTORY|O_NOFOLLOW): {}; then openat(fd, inner, O_PATH): {}{note}",
                    outcome(&r),
                    outcome(&inner)
                ),
            );
        }

        fn o2(
            root: &OwnedFd,
            p: &str,
            flags: OFlags,
            res: ResolveFlags,
        ) -> rustix::io::Result<OwnedFd> {
            openat2(root, p, flags, Mode::empty(), res)
        }

        pub(super) fn probes(root: &OwnedFd, is_root: bool) {
            let file = OFlags::RDONLY | OFlags::CLOEXEC;
            let path_dir = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;

            // Availability: ENOSYS (old kernel) or EPERM (seccomp) mean fallback.
            let avail = o2(root, ".", path_dir, ResolveFlags::empty());
            match &avail {
                Ok(_) => emit(
                    "openat2_available",
                    "supported",
                    "openat2(., O_PATH, no resolve flags) opened",
                ),
                Err(e) => {
                    emit(
                        "openat2_available",
                        "unsupported",
                        &format!("openat2: {} (fallback resolver required)", errno(*e)),
                    );
                    return;
                }
            }

            for (name, flag) in [
                ("RESOLVE_BENEATH", ResolveFlags::BENEATH),
                ("RESOLVE_NO_SYMLINKS", ResolveFlags::NO_SYMLINKS),
                ("RESOLVE_NO_MAGICLINKS", ResolveFlags::NO_MAGICLINKS),
                ("RESOLVE_NO_XDEV", ResolveFlags::NO_XDEV),
                ("RESOLVE_IN_ROOT", ResolveFlags::IN_ROOT),
            ] {
                let r = o2(root, "dir/file.txt", file, flag);
                emit(
                    &format!("openat2_flag_{}", name.to_ascii_lowercase()),
                    if r.is_ok() {
                        "supported"
                    } else {
                        "unsupported"
                    },
                    &format!("openat2(dir/file.txt, {name}): {}", outcome(&r)),
                );
            }

            let beneath = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS;
            for (p, want, label) in [
                ("dir/file.txt", Ok(()), "plain path"),
                ("link_in", Ok(()), "in-root relative link followed"),
                ("linkdir/file.txt", Ok(()), "in-root symlinked dir followed"),
                (
                    "link_escape",
                    Err(&[Errno::XDEV][..]),
                    "escaping relative link refused",
                ),
                ("link_abs", Err(&[Errno::XDEV][..]), "absolute link refused"),
                (
                    "../outside/secret.txt",
                    Err(&[Errno::XDEV][..]),
                    "dot-dot escape refused",
                ),
                (
                    "link_reenter",
                    Err(&[Errno::XDEV][..]),
                    "leave-and-re-enter link refused",
                ),
                (
                    "../root/dir/file.txt",
                    Err(&[Errno::XDEV][..]),
                    "leave-and-re-enter path refused",
                ),
            ] {
                let r = o2(root, p, file, beneath);
                expect(
                    "openat2_beneath",
                    &format!("{label}: openat2({p}, BENEATH|NO_MAGICLINKS)"),
                    &r,
                    want,
                );
            }

            let nolinks = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
            for (p, want, label) in [
                ("dir/file.txt", Ok(()), "plain path"),
                (
                    "linkdir/file.txt",
                    Err(&[Errno::LOOP][..]),
                    "symlinked intermediate dir refused",
                ),
                ("link_in", Err(&[Errno::LOOP][..]), "final link refused"),
            ] {
                let r = o2(root, p, file, nolinks);
                expect(
                    "openat2_no_symlinks",
                    &format!("{label}: openat2({p}, BENEATH|NO_SYMLINKS)"),
                    &r,
                    want,
                );
            }

            // IN_ROOT clamps rather than refuses: an escape resolves inside
            // the root (here to a missing name) instead of failing with EXDEV.
            for p in ["link_escape", "link_abs", "../outside/secret.txt"] {
                let r = o2(root, p, file, ResolveFlags::IN_ROOT);
                let clamped = matches!(r, Err(Errno::NOENT)) || p == "link_abs" && r.is_ok();
                emit(
                    "openat2_in_root_clamps",
                    if clamped { "supported" } else { "error" },
                    &format!(
                        "openat2({p}, IN_ROOT): {} (clamped into root, not refused)",
                        outcome(&r)
                    ),
                );
            }

            // NO_MAGICLINKS refuses procfs magic links.
            let r = openat2(
                CWD,
                "/proc/self/exe",
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            );
            expect(
                "openat2_no_magiclinks",
                "openat2(/proc/self/exe, NO_MAGICLINKS)",
                &r,
                Err(&[Errno::LOOP]),
            );

            // NO_XDEV refuses crossing into another mount.
            match openat(CWD, "/", dir_flags(), Mode::empty()) {
                Ok(slash) => {
                    let r = o2(&slash, "proc/self", path_dir, ResolveFlags::NO_XDEV);
                    expect(
                        "openat2_no_xdev",
                        "openat2(<slash>, proc/self, NO_XDEV)",
                        &r,
                        Err(&[Errno::XDEV]),
                    );
                }
                Err(e) => emit("openat2_no_xdev", "error", &format!("open /: {}", errno(e))),
            }

            // O_PATH through an x-only dir under BENEATH|NO_SYMLINKS.
            let r = o2(root, "xonly/inner", path_dir, nolinks);
            emit(
                "openat2_xonly_o_path",
                match (&r, is_root) {
                    (Ok(_), false) => "supported",
                    (Ok(_), true) => "unsupported",
                    _ => "error",
                },
                &format!(
                    "openat2(xonly/inner, O_PATH|O_DIRECTORY, BENEATH|NO_SYMLINKS): {}{}",
                    outcome(&r),
                    if is_root {
                        " (euid 0: not meaningful)"
                    } else {
                        ""
                    }
                ),
            );
        }
    }

    #[cfg(target_vendor = "apple")]
    mod os {
        use std::os::fd::OwnedFd;

        use rustix::fs::{openat, Mode, OFlags};
        use rustix::io::Errno;

        use super::{emit, expect, outcome};

        /// Darwin `O_EXEC`; `O_SEARCH` is `O_EXEC | O_DIRECTORY`.
        const O_EXEC: u32 = 0x4000_0000;
        /// Darwin `O_RESOLVE_BENEATH` (recent SDKs; not exposed by rustix).
        const O_RESOLVE_BENEATH: u32 = 0x0000_1000;

        pub(super) fn describe_statfs(st: &rustix::fs::StatFs) -> String {
            let name: String = st
                .f_fstypename
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| char::from(*c as u8))
                .collect();
            format!("statfs f_fstypename={name} f_type={}", st.f_type)
        }

        pub(super) fn search_open(root: &OwnedFd, note: &str, is_root: bool) {
            let search = OFlags::from_bits_retain(O_EXEC)
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC;
            let r = openat(root, "xonly", search, Mode::empty());
            let inner = r
                .as_ref()
                .map_err(|e| *e)
                .and_then(|fd| openat(fd, "inner", search, Mode::empty()));
            let ok = r.is_ok() && inner.is_ok();
            emit(
                "xonly_o_search_traverse",
                match (ok, is_root) {
                    (true, false) => "supported",
                    (true, true) => "unsupported",
                    _ => "error",
                },
                &format!(
                    "openat(xonly, O_SEARCH|O_NOFOLLOW): {}; then openat(fd, inner, O_SEARCH): {}{note}",
                    outcome(&r),
                    outcome(&inner)
                ),
            );
        }

        pub(super) fn probes(root: &OwnedFd, _is_root: bool) {
            let file = OFlags::RDONLY | OFlags::CLOEXEC;

            let any = file | OFlags::NOFOLLOW_ANY;
            for (p, want, label) in [
                ("dir/file.txt", Ok(()), "plain path"),
                (
                    "linkdir/file.txt",
                    Err(&[Errno::LOOP][..]),
                    "symlinked intermediate dir refused",
                ),
                ("link_in", Err(&[Errno::LOOP][..]), "final link refused"),
            ] {
                let r = openat(root, p, any, Mode::empty());
                expect(
                    "o_nofollow_any",
                    &format!("{label}: openat({p}, O_NOFOLLOW_ANY)"),
                    &r,
                    want,
                );
            }

            // O_RESOLVE_BENEATH: refused escapes => supported; escapes that
            // open => the bit is ignored; EINVAL on a plain path => rejected.
            let beneath = file | OFlags::from_bits_retain(O_RESOLVE_BENEATH);
            let plain = openat(root, "dir/file.txt", beneath, Mode::empty());
            let esc = openat(root, "link_escape", beneath, Mode::empty());
            let dotdot = openat(root, "../outside/secret.txt", beneath, Mode::empty());
            let result = match (&plain, &esc, &dotdot) {
                (Ok(_), Err(_), Err(_)) => "supported",
                _ => "unsupported",
            };
            emit(
                "o_resolve_beneath_available",
                result,
                &format!(
                    "openat with raw O_RESOLVE_BENEATH (0x1000): dir/file.txt {}; link_escape {}; ../outside/secret.txt {}",
                    outcome(&plain),
                    outcome(&esc),
                    outcome(&dotdot)
                ),
            );
            if result != "supported" {
                return;
            }
            let refused = &[Errno::XDEV, Errno::from_raw_os_error(107)][..];
            for (p, want, label) in [
                ("dir/file.txt", Ok(()), "plain path"),
                ("link_in", Ok(()), "in-root relative link followed"),
                ("linkdir/file.txt", Ok(()), "in-root symlinked dir followed"),
                ("dir/../link_in", Ok(()), "in-root dot-dot allowed"),
                (
                    "link_escape",
                    Err(refused),
                    "escaping relative link refused",
                ),
                ("link_abs", Err(refused), "absolute link refused"),
                (
                    "../outside/secret.txt",
                    Err(refused),
                    "dot-dot escape refused",
                ),
                (
                    "link_reenter",
                    Err(refused),
                    "leave-and-re-enter link refused",
                ),
                (
                    "../root/dir/file.txt",
                    Err(refused),
                    "leave-and-re-enter path refused",
                ),
            ] {
                let r = openat(root, p, beneath, Mode::empty());
                expect(
                    "o_resolve_beneath",
                    &format!("{label}: openat({p}, O_RESOLVE_BENEATH)"),
                    &r,
                    want,
                );
            }
            // Combined with O_NOFOLLOW_ANY for no-links in one call.
            let both = beneath | OFlags::NOFOLLOW_ANY;
            for (p, want, label) in [
                ("dir/file.txt", Ok(()), "plain path"),
                (
                    "linkdir/file.txt",
                    Err(&[Errno::LOOP][..]),
                    "symlinked intermediate dir refused",
                ),
            ] {
                let r = openat(root, p, both, Mode::empty());
                expect(
                    "o_resolve_beneath_nofollow_any",
                    &format!("{label}: openat({p}, O_RESOLVE_BENEATH|O_NOFOLLOW_ANY)"),
                    &r,
                    want,
                );
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    mod os {
        use std::os::fd::OwnedFd;

        use super::emit;

        pub(super) fn describe_statfs(_st: &rustix::fs::StatFs) -> String {
            "statfs available; type decoding not implemented for this OS".to_owned()
        }

        pub(super) fn search_open(_root: &OwnedFd, _note: &str, _is_root: bool) {
            emit(
                "xonly_search_traverse",
                "unsupported",
                "not probed on this OS",
            );
        }

        pub(super) fn probes(_root: &OwnedFd, _is_root: bool) {
            emit(
                "os_specific",
                "unsupported",
                "no OS-specific probes for this OS",
            );
        }
    }
}
