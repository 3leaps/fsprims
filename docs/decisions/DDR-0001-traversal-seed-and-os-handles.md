# DDR-0001: Traversal seed and OS handle strategy

- Status: Proposed
- Date: 2026-11-11
- Deciders: maintainer, with architecture and security review
- Scope: `crates/fsprims-core`, `crates/fsprims-root`, Go tree (planned), TypeScript binding (planned)

## Context

fsprims provides filesystem operations relative to a held root, with link and
containment policy enforced at the operation. Two profiles are planned for v0:

- `containment/v0`: resolution may follow links and `..` only while every
  visited directory object and link target stays within the held root.
  Leaving and re-entering the root is an escape.
- `no-links/v0`: every traversed component is a directory and not a link at
  the moment it is traversed (true no-follow, including directories); the final
  object type must match the operation.

v0 operations are: open a root, bounded regular-file read, exclusive create
inside an existing parent, and close. Candidate additions under evaluation are
a single-directory listing, a mount-boundary (`no-xdev`) refusal, and
non-mutating identity helpers (`stat`, `same_object`).

Prior art exists in two sibling repositories:

- **Rust:** `storageprims`, crate `storageprims-local`, at commit
  `0ebb4d85c764e224380d8232cf7b2ba9423affbb`: `src/rooted.rs` (Unix backend) and
  `src/windows.rs` (Windows backend), with name admission in `src/namespace.rs`
  and error glue in `src/lib.rs`.
- **Go:** `recordprims`, package `internal/fsroot` (`fsroot.go`,
  `fsroot_unix.go`, `fsroot_windows.go`, `fstype_*.go`).

Three directions were open: extract and reshape the Rust seed, wrap `cap-std`,
or write fresh.

## Findings

### What the seed already does correctly

1. **Per-component no-follow traversal (Unix).** Every intermediate component is
   opened with `openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
   O_CLOEXEC)` relative to the previous directory handle (`rooted.rs`, parent
   walk). This is true no-follow on directories and is handle-relative, so it is
   already `no-links/v0`-shaped and does not re-resolve a path after a check.
2. **Per-component no-follow traversal (Windows).** Each component is opened with
   `NtCreateFile` relative to the parent handle, using `FILE_DIRECTORY_FILE |
   FILE_OPEN_REPARSE_POINT`, then the attribute tag is checked and any reparse
   point is refused (`windows.rs`, child-directory open).
3. **Leaf open for read.** `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then `fstat` must
   report a regular file, then non-blocking mode is cleared. This prevents a FIFO
   from hanging the opener. Windows uses `FILE_NON_DIRECTORY_FILE |
   FILE_OPEN_REPARSE_POINT` plus tag and device checks.
4. **Exclusive create primitive.** `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`
   (Unix) and `FILE_CREATE | FILE_OPEN_REPARSE_POINT` (Windows) refuse an
   existing final link without following it or touching its target.
5. **Hardening already present:** close-on-exec and non-inheritable handles,
   Windows trailing dot/space root bypass refusal, 8.3 short-name alias defence,
   a bounds-checked Windows directory-record decoder, and error values that do not
   carry host paths.
6. **Held-object binding.** Once the root is open, the guarantee follows the held
   handle, not the path spelling (tests cover root rename and ancestor
   substitution after the parent is acquired).

### What the seed does not do, or does in the wrong shape

| Capability | Seed state | Work in fsprims |
| --- | --- | --- |
| `containment/v0` | Absent on every OS. The seed refuses all links and refuses `..` lexically. | New: a containment resolver (see Decision). |
| `no-links/v0` | Correct on Linux, macOS and Windows (Rust). | Extract. Use `O_PATH` (Linux) / `O_SEARCH` (macOS) for directory traversal so execute-only directories are not falsely refused. Optional fast paths. |
| Exclusive create | Primitive present, but the public path is temp file plus no-replace rename, with automatic parent creation. | Extract only the direct exclusive create. No parent creation in v0. |
| Bounded read | Open logic correct; no byte bound. | New byte-bound API. |
| Directory listing | Scanner present but filters reserved names, refuses link entries and is UTF-8 only. | Reshape: return raw entries `{name, kind}`; listing a link is not traversing it. |
| `no-xdev` | Absent. | New: `RESOLVE_NO_XDEV`, or a mount-aware fallback (mount ID, not device number); volume serial on Windows. See Claim boundaries. |
| Identity (`stat`, `same_object`) | Unix `(st_dev, st_ino)` is right. Windows root id is a lossy hash with a random fallback. | Use the raw `(volume serial, file id)` pair on Windows. |
| Error kinds | Link refusal surfaces as a generic I/O error; non-regular files as invalid argument. | Distinct `PolicyDenied` reasons. |
| Root acquisition | Path-based open with `O_NOFOLLOW` (leaf only): ancestor aliases are followed, a root-leaf link is refused. | Decide whether root-leaf refusal is a default policy or caller option (see Open questions). |
| Linux `openat2` | Not used by the seed. | New optional fast path. |

The Go prior art checks each component with `Lstat` through `os.Root` and then
opens by name. That is a check-then-open pattern: it is containment-safe because
`os.Root` contains the open, but it is not `no-links/v0`. The Go `no-links` tree
must be written on handle-relative `golang.org/x/sys` calls. Its filesystem-type
probes (statfs magic / type name, volume information plus remote detection) are
reusable as capability reporting.

### Why not `cap-std`

- `cap-std` provides containment but not a no-links mode on every component; its
  `FollowSymlinks::No` applies to the final component only. `no-links/v0` would
  still be ours.
- Its semantics are close to, but not contractually, the visited-object
  containment rule; we would have to qualify it against our own corpus anyway.
- Its dependency tree is wider than the leaf policy allows (platform syscall
  crates only).

`cap-std` and Go's `os.Root` remain useful **comparators** in the conformance
harness. Expected outputs are authored from the contract, never taken from a
comparator.

## Decision (proposed)

**Extract and reshape the Rust seed; write the containment resolver fresh.**

1. Extract into `fsprims-root`: the per-component no-follow walker (Unix and
   Windows), the regular-file leaf open, the direct exclusive create, the
   directory scanner, and the Unix identity helpers. Strip every
   storage-specific type, the staging/publish machinery, temp-name generation,
   automatic parent creation and listing budgets.
2. New in `fsprims-root`:
   - a shared manual containment resolver: a stack of held directory handles,
     `readlinkat` on encountered links, a hop budget, and `..` popping the stack;
     popping past the held root is an escape. Used on macOS, Windows and the
     Linux fallback;
   - a Linux fast path using `openat2` with `RESOLVE_BENEATH |
     RESOLVE_NO_MAGICLINKS` for containment (not `RESOLVE_IN_ROOT`, which clamps
     instead of refusing) and `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` for
     no-links, with fallback on `ENOSYS`, `EPERM` (seccomp) and `E2BIG`, and a
     bounded retry on `EAGAIN`;
   - a macOS fast path using `O_RESOLVE_BENEATH` (and `O_NOFOLLOW_ANY` for
     no-links) where a runtime escape probe proves the kernel enforces it (see
     probe findings);
   - a byte-bounded read, `no-xdev`, and the capability report.
3. `fsprims-core` holds the shared vocabulary with no dependencies: validated
   root-relative names, profile IDs, error kinds and policy reasons, operation
   tags, `Stat` / `FileKind` / `ObjectId`, the capability report, and a budget
   trait.
4. Dependencies: `rustix` (`fs`) on Unix and `windows-sys` on Windows only. No
   `getrandom`, no async runtime, no sibling prims.
5. Go tree: `containment/v0` uses `os.Root` handles for single-component opens
   but performs its own component walk (a stack of held roots for `..`), so
   that no implementation collapses `..` lexically before visiting the
   component it cancels (see Claim boundaries). `no-links/v0` uses
   per-component `unix.Openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` and
   `windows.NtCreateFile`. Filesystem-type probes are ported.
6. Consumer migration: once fsprims ships, `storageprims-local` replaces its
   traversal with `fsprims-root` (`no-links/v0`) and keeps staging, temp names,
   listing and metadata mapping on top. One implementation, moved once.

### Proposed crate layout

```text
crates/fsprims-core/src/
  name.rs      root-relative name admission
  profile.rs   Profile { Containment, NoLinks }, flags (no_xdev)
  error.rs     ErrorKind, PolicyReason, Error (never carries paths)
  op.rs        operation tags
  stat.rs      FileKind, Stat, ObjectId
  caps.rs      capability report
  budget.rs    budget / cancellation trait
crates/fsprims-root/src/
  lib.rs       Root::open, open_read(max), create_exclusive, read_dir, stat, identity, capabilities
  resolve/     nolinks.rs (extracted walker), contain.rs (manual resolver)
  unix/        mod.rs, linux.rs (openat2, statfs), apple.rs (O_NOFOLLOW_ANY probe, statfs)
  windows/     mod.rs (NT-relative opens, tags, identity), dirscan.rs, fstype.rs
```

Proposed error vocabulary: `InvalidName`, `PolicyDenied(Escape | LinkRefused |
ReparseRefused | SpecialFile | CrossDevice | HopLimit)`, `Unsupported`,
`NotFound`, `AlreadyExists`, `WrongType`, `BoundExceeded`, `Io`,
`UnknownMutationOutcome`. The final vocabulary belongs to the foundation
filesystem-access contract; fsprims follows it once pinned.

## Claim boundaries

These limits come from the first security review and bind every later claim.

1. **Concurrent moves under the manual resolver.** The manual resolver holds a
   handle for each visited directory. If an already-visited directory is moved
   outside the root while resolution continues, later components are opened
   relative to an object that is no longer beneath the root. Kernel modes
   detect this case (Linux `openat2` returns `EAGAIN` when a rename or mount
   races the walk). Therefore:
   - cells that use the manual resolver are qualified against a **stable-tree**
     adversary only, and the capability report says so; they make no
     concurrent-rename claim;
   - concurrent-rename resistance is claimed only for kernel-enforced cells,
     and only after deterministic rename negative controls pass;
   - the manual resolver adds a post-resolution ancestry check (walk `..` from
     the resolved parent, comparing object identity, until the held root is
     met) as defence in depth, not as the basis of a claim;
   - the contract must name the membership observation point (when a visited
     object counts as inside the root).
2. **No lexical `..` collapse.** `containment/v0` is defined over visited
   objects, so `a/..` must visit `a`. If `a` is a link, the walk follows it and
   `..` then leaves the link target, not `a`'s parent (physical semantics, as
   the Linux and macOS kernel modes do). Go's `os.Root` on Windows cleans the
   name before traversal, so `a/../b` never visits `a` and an escaping link at
   `a` is skipped rather than refused. The Go tree therefore runs its own
   component walk and uses `os.Root` for single-component opens only. Until
   that walker exists, the Go Windows containment cell reports names with `..`
   as unsupported. Cross-platform `link/..` vectors are required.
3. **`no-xdev` is a mount boundary, not a device boundary.** Comparing
   `st_dev` per component misses a bind mount of the same filesystem, which
   keeps the device number while crossing a mount. Linux enforcement is
   `RESOLVE_NO_XDEV` or, in the fallback, a mount-ID comparison
   (`statx` `STATX_MNT_ID`, kernel 5.8+); where neither is available,
   `no-xdev` reports unsupported. macOS device comparison and Windows
   volume-serial comparison need their own review before qualification. A
   same-device bind-mount negative control is required.

## Capability probe results

Recorded 2026-11-11 with `crates/fsprims-root/examples/capprobe.rs`
(`cargo run -p fsprims-root --example capprobe [-- <scratch-dir>]`), which
builds a fixture and emits one JSON line per probe. Raw output is in
[`probes/`](probes/). All runs were as a non-root user, so the execute-only
directory checks are meaningful.

| Cell | Kernel | statfs | Raw output |
| ---- | ------ | ------ | ---------- |
| macOS 26.7, arm64, APFS | Darwin 25.6.0 | `apfs` | `2026-11-11-macos-arm64-apfs.jsonl` |
| Linux arm64, overlay (container root fs) | 6.8.0 (Ubuntu), Docker 29.2.1 default seccomp | `0x794c7630` overlayfs | `2026-11-11-linux-arm64-overlay.jsonl` |
| Linux arm64, named Docker volume | same | `0xef53` ext4 | `2026-11-11-linux-arm64-ext4.jsonl` |
| Linux arm64, tmpfs mount | same | `0x01021994` tmpfs | `2026-11-11-linux-arm64-tmpfs.jsonl` |
| Windows x86_64 | n/a | n/a | compile-only (see below) |

Every probe passed in every Unix cell (no `error` or `unsupported` results).
The three Linux filesystems behaved identically.

| Probe | macOS APFS | Linux (overlay, ext4, tmpfs) |
| ----- | ---------- | ---------------------------- |
| Per-component `openat(O_NOFOLLOW\|O_DIRECTORY)` refuses a symlinked dir | yes, `ENOTDIR` | yes, `ENOTDIR` |
| Leaf `O_NOFOLLOW` refuses a final link | `ELOOP` | `ELOOP` |
| FIFO leaf with `O_NONBLOCK`: no hang, `fstat` reports FIFO | yes | yes |
| `O_CREAT\|O_EXCL\|O_NOFOLLOW` on a dangling final link | `EEXIST`, target not created | `EEXIST`, target not created |
| Execute-only dir: `O_RDONLY` open refused | `EACCES` | `EACCES` |
| Execute-only dir: search-only open, then traverse a child | `O_SEARCH` works | `O_PATH` works (also via `openat2`) |
| `st_dev` differs across mounts (no-xdev mechanism) | yes (`/dev`) | yes (`/dev`, `/proc`; `/` for volume and tmpfs) |
| `O_NOFOLLOW_ANY` refuses symlinked dir and final link | yes, `ELOOP` | n/a |
| `openat2` available | n/a | yes; seccomp did not block it |
| `RESOLVE_BENEATH`, `NO_SYMLINKS`, `NO_MAGICLINKS`, `NO_XDEV`, `IN_ROOT` accepted | n/a | all accepted |
| Kernel "beneath" mode follows in-root links, symlinked dirs and in-root `..` | `O_RESOLVE_BENEATH`: yes | `RESOLVE_BENEATH`: yes |
| Kernel "beneath" mode refuses escaping, absolute and leave-and-re-enter links and paths | `O_RESOLVE_BENEATH`: yes, `ENOTCAPABLE` (107) | `RESOLVE_BENEATH`: yes, `EXDEV` |
| `BENEATH\|NO_SYMLINKS` refuses a symlinked dir and a final link | `O_RESOLVE_BENEATH\|O_NOFOLLOW_ANY`: yes, `ELOOP` | yes, `ELOOP` |
| `RESOLVE_IN_ROOT` clamps escapes into the root instead of refusing | n/a | confirmed (`ENOENT` inside the root) |
| `RESOLVE_NO_MAGICLINKS` refuses `/proc/self/exe` | n/a | `ELOOP` |
| `RESOLVE_NO_XDEV` refuses crossing into `/proc` | n/a | `EXDEV` |

**Windows:** compile-only. `cargo check` and `cargo clippy` for
`x86_64-pc-windows-msvc` pass; the probe's Windows body prints a single
"not run" line. A native run (reparse handling, `NtCreateFile` relative opens,
volume serial) is pending a CI `windows-latest` job or a Windows host.

**TypeScript native addon** (darwin-arm64 only; detail in
`probes/2026-11-11-napi-runtime-smoke.md`):

| Runtime | Version | `profileIds()` |
| ------- | ------- | -------------- |
| Node | 22.23.4 | pass |
| Bun | 1.3.9 | pass |
| Deno | 2.7.5 | pass with `--allow-read --allow-ffi` now that `package.json` declares `"type": "commonjs"`; failed before (`exports is not defined`) |

### Findings that affect the proposal

1. **macOS has a kernel containment primitive.** On Darwin 25 (macOS 26),
   `openat` with `O_RESOLVE_BENEATH` (`0x1000`) matches the Linux
   `RESOLVE_BENEATH` semantics on every fixture case, including refusing
   leave-and-re-enter. It fails with `ENOTCAPABLE` rather than `EXDEV`. This
   allows an optional macOS fast path alongside the manual resolver. rustix
   does not expose the flag, so the bit has to be passed raw. The release that
   introduced it was not determined. On older releases the bit may be silently
   ignored, so availability must be established by a runtime escape probe,
   never assumed from a successful open. The manual resolver stays the
   baseline on macOS.
2. **Combined no-links on macOS.** `O_RESOLVE_BENEATH | O_NOFOLLOW_ANY` gives a
   single-call `no-links/v0` open on macOS 26, mirroring
   `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on Linux.
3. **Execute-only directories confirm the `O_PATH` / `O_SEARCH` change.** The
   seed walker's `O_RDONLY` intermediate open is refused with `EACCES` on an
   execute-only directory, while the search-only open traverses it.
4. **The symlinked-directory errno differs by OS.** Per-component
   `O_NOFOLLOW|O_DIRECTORY` returns `ENOTDIR` on both hosts, but `openat2` and
   `O_NOFOLLOW_ANY` return `ELOOP`. Error mapping must treat both as
   `PolicyDenied(LinkRefused)` when the component is a link.
5. **Docker's default seccomp profile allowed `openat2`** on this engine, so the
   `EPERM` fallback was not exercised. The fallback still needs a dedicated test
   (for example, a seccomp profile that denies `openat2`).
6. **Deno and CommonJS.** Deno did not recognise the compiled CommonJS output
   until the package declared `"type": "commonjs"`; the package now does.

## Open questions for review

1. **Root-leaf link.** The caller's root selection is trusted. Should opening a
   root whose final component is a link be refused by default (seed behaviour),
   allowed, or a caller option?
2. **Windows containment targets.** Junctions and absolute symlinks carry
   absolute targets. Proposed: refuse them under `containment/v0` and follow only
   relative symlinks, rather than mapping absolute spellings back under the root.
3. **Windows reparse tags under `no-links/v0`.** The seed refuses every tag,
   including cloud-file and deduplication placeholders that behave as regular
   files. Refuse all, or allowlist specific non-link tags?
4. **Exclusive create under `containment/v0`.** `O_EXCL` never follows a final
   link, so an existing final link reports `AlreadyExists`. Confirm.
5. **Name bytes.** Unix names as bytes (`OsStr`) versus UTF-8 only, and whether
   backslash is refused on every OS at the contract level (the Go prior art does;
   the Rust seed refuses it only on Windows).
6. **Candidate additions** (listing, `no-xdev`, identity helpers): include in v0
   contract scope, or defer?

## Consequences

- `no-links/v0` starts from reviewed, shipped traversal code instead of a
  rewrite.
- `containment/v0` is the main new risk surface and gets the deepest review and
  the adversarial corpus first.
- The leaf policy holds: two platform syscall crates in Rust, `x/sys` in Go.
