# DDR-0001: Traversal seed and OS handle strategy

- Status: Accepted (2026-11-11). Technology, architecture and security reviews accepted the amended decision.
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
inside an existing parent, and close. The architecture review added a bounded,
non-recursive directory listing and held-handle identity helpers (`stat`,
`same_object`) to the v0 contract draft, and `no-xdev` as an optional requested
capability (see Rulings).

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
| Root acquisition | Path-based open with `O_NOFOLLOW` (leaf only): ancestor aliases are followed, a root-leaf link is refused. | Keep the root-leaf refusal as the v0 default; no implicit follow fallback (see Rulings). |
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
     no-links. Fallback rules are in item 7;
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
5. Go tree: `containment/v0` performs its own component walk and expands link
   targets component by component **against the original held-root stack**,
   keeping the target's physical ancestry for any later `..`. It must not hand
   link resolution to a child `os.Root`: a child root resolves links relative to
   itself and wrongly refuses a valid upward-relative link to an in-root
   sibling (`a/link -> ../b/file` opens through the original root but is
   refused by `root.OpenRoot("a").Open("link")`). The walk never reopens by host
   path. The no-follow, `readlink` and open mechanism it uses is qualified under
   the declared adversary like any other backend. Required vectors: the
   upward-relative sibling link succeeds, nested `link/..` succeeds, escape and
   re-entry is refused, and a deliberately broken child-root adapter fails.
   `no-links/v0` uses per-component `unix.Openat(O_NOFOLLOW | O_DIRECTORY |
   O_CLOEXEC)` and `windows.NtCreateFile`. Filesystem-type probes are ported.
6. Consumer migration: once fsprims ships, `storageprims-local` replaces its
   traversal with `fsprims-root` (`no-links/v0`) and keeps staging, temp names,
   listing and metadata mapping on top. One implementation, moved once.
7. **Fallback never silently weakens an admitted guarantee.** A root selects
   and reports its cell (profile, operation, backend, filesystem, adversary)
   before use:
   - if a requested cell depends on a kernel mechanism (for example a
     concurrent-rename cell on `openat2`) and that mechanism is unavailable,
     the operation is refused as unsupported; it does not drop to the
     stable-tree walker;
   - verified syscall unavailability (`ENOSYS`) may select a stable-tree cell
     only when the caller accepted that cell;
   - `EPERM` is not treated as proof of a seccomp filter, and `E2BIG` is an
     ABI or extension mismatch; neither is permission to drop resolution
     constraints;
   - `EAGAIN` retries are bounded, and exhaustion fails the operation rather
     than switching to a weaker resolver.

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

These limits come from the security and architecture reviews and bind every
later claim. Claims are made per operation and per observation point.

1. **Concurrent moves under the manual resolver.** The manual resolver holds a
   handle for each visited directory. If an already-visited directory is moved
   outside the root while resolution continues, later components are opened
   relative to an object that is no longer beneath the root. On Linux,
   `openat2` with `RESOLVE_BENEATH` returns `EAGAIN` when a concurrent rename
   or mount could have affected that one resolution; that is a property of the
   single `openat2` call, not of later operations on its result. Therefore:
   - cells that use the manual resolver are qualified against a **stable-tree**
     adversary only, and the capability report says so; they make no
     concurrent-rename claim;
   - concurrent-rename resistance is claimed only for kernel-enforced cells,
     and only after deterministic rename negative controls pass;
   - the manual resolver adds a post-resolution ancestry check (walk `..` from
     the resolved parent, comparing object identity, until the held root is
     met) as defence in depth, not as the basis of a claim;
   - an ancestry post-check is bounded defence in depth: it can detect some
     moves after the fact but cannot undo a mutation already made;
   - the contract must name the membership observation point (when a visited
     object counts as inside the root);
   - runtime availability probes (does the kernel accept a flag) are kept
     separate from adversarial qualification (does the cell hold under the
     declared adversary).
2. **Admission is not a whole-operation guarantee.** Resolving a parent under
   a kernel mode and then creating through that parent handle leaves a window
   in which the admitted parent can be moved before the create. Unless the
   full constrained create is qualified as one operation, the claim is the
   narrower one: the create happens in the parent object that was admitted.
   Root rename preserves the identity of the held root object; it does not
   promise that every descendant opened earlier stays beneath it.
   Deterministic moved-parent/create controls and fallback controls are
   required.
3. **No lexical `..` collapse.** `containment/v0` is defined over visited
   objects, so `a/..` must visit `a`. If `a` is a link, the walk follows it and
   `..` then leaves the link target, not `a`'s parent (physical semantics, as
   the Linux and macOS kernel modes do). Go's `os.Root` on Windows cleans the
   name before traversal, so `a/../b` never visits `a` and an escaping link at
   `a` is skipped rather than refused. The Go tree therefore runs its own
   component walk against the original held root (Decision item 5). Until that
   walker exists, the Go Windows containment cell reports names with `..` as
   unsupported. Cross-platform `link/..` vectors are required.
4. **`no-xdev` is a mount boundary, not a device boundary.** Comparing
   `st_dev` per component misses a bind mount of the same filesystem, which
   keeps the device number while crossing a mount. Linux enforcement is
   `RESOLVE_NO_XDEV` or, in the fallback, a mount-ID comparison
   (`statx` `STATX_MNT_ID`, kernel 5.8+); where neither is available,
   `no-xdev` reports unsupported. macOS device comparison and Windows
   volume-serial comparison need their own review before qualification:
   device or volume equality alone cannot claim mount-boundary enforcement. A
   same-device bind-mount negative control is required. `no-xdev` is an
   optional capability the caller requests, not a base-profile invariant, and
   NFS support policy is separate from it.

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
| Linux arm64, same-device bind mount (ext4 volume) | same | `0xef53` ext4 | `2026-11-11-linux-arm64-bindmount.jsonl` |
| Windows x86_64, NTFS (CI `windows-latest` runner) | Windows 10.0.26100.33674 | `NTFS` | `2026-11-11-windows-x86_64-ntfs.jsonl` |

Every probe passed in every Unix and Windows cell (no `error` or `unsupported` results).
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
| Kernel "beneath" mode follows in-root links and symlinked dirs | `O_RESOLVE_BENEATH`: yes | `RESOLVE_BENEATH`: yes |
| Kernel "beneath" mode follows in-root `..` (`sub/../dir/file`, `dir/../link_in`) and a link to `..` (`sub/up -> ..`) | `O_RESOLVE_BENEATH`: yes | `RESOLVE_BENEATH`: yes |
| Physical `..`: `a/l/..` with `a/l -> ../b/c` resolves to `b` (not `a`), by identity | plain `openat` and `O_RESOLVE_BENEATH`: `b` | plain `openat` and `openat2` `BENEATH`: `b` |
| Kernel "beneath" mode refuses escaping, absolute and leave-and-re-enter links and paths | `O_RESOLVE_BENEATH`: yes, `ENOTCAPABLE` (107) | `RESOLVE_BENEATH`: yes, `EXDEV` |
| `BENEATH\|NO_SYMLINKS` refuses a symlinked intermediate dir | `O_RESOLVE_BENEATH\|O_NOFOLLOW_ANY`: yes, `ELOOP` | yes, `ELOOP` |
| `BENEATH\|NO_SYMLINKS` refuses a final link | `O_RESOLVE_BENEATH\|O_NOFOLLOW_ANY`: yes, `ELOOP` | yes, `ELOOP` |
| `RESOLVE_IN_ROOT` clamps escapes into the root instead of refusing | n/a | confirmed (`ENOENT` inside the root) |
| `RESOLVE_NO_MAGICLINKS` refuses `/proc/self/exe` | n/a | `ELOOP` |
| `RESOLVE_NO_XDEV` refuses crossing into `/proc` | n/a | `EXDEV` |

**Same-device bind mount (Linux).** A bind mount of a directory on the same
ext4 volume, set up as root and probed as an unprivileged user:

| Check | Bind-mounted `mnt/` | Plain directory control |
| ----- | ------------------- | ----------------------- |
| `st_dev` equal to the root's | yes (cannot detect the mount) | yes |
| `openat2` `RESOLVE_NO_XDEV` | refused, `EXDEV` | opened |
| `openat2` `RESOLVE_BENEATH` | opened (a mount below the root is inside it) | opened |
| `statx` `STATX_MNT_ID` differs from the root's | yes | no |

This confirms claim boundary 4: device comparison alone is a device boundary,
not a mount boundary.

**Windows (native NTFS on `windows-latest`, 27 probes, all `supported`).** Raw output in `probes/2026-11-11-windows-x86_64-ntfs.jsonl`:

| Probe | Observed on NTFS (`Windows 10.0.26100.33674`) |
| ----- | --------------------------------------------- |
| Volume filesystem name (`GetVolumeInformationByHandleW`) | `NTFS` |
| Leaf open with `FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT` (`FileAttributeTagInfo`) | Plain dir: `REPARSE_POINT=false`; relative/escaping/absolute dir & file symlinks: `REPARSE_POINT=true`, `IO_REPARSE_TAG_SYMLINK`; junction: `REPARSE_POINT=true`, `IO_REPARSE_TAG_MOUNT_POINT` |
| Handle-relative `NtCreateFile(root, name, FILE_DIRECTORY_FILE \| FILE_OPEN_REPARSE_POINT)` | Opens the reparse point itself with `REPARSE_POINT=true` (`IO_REPARSE_TAG_SYMLINK` / `IO_REPARSE_TAG_MOUNT_POINT`) so the walker can inspect and refuse it |
| Handle-relative `NtCreateFile(root, name, FILE_DIRECTORY_FILE)` **without** `FILE_OPEN_REPARSE_POINT` | Kernel follows reparse points relative to the handle: `link_escape` (`..\outside`) lands **outside the root**, proving `FILE_OPEN_REPARSE_POINT` + manual/policy inspection is mandatory |
| `FSCTL_GET_REPARSE_POINT` (`DeviceIoControl`) | Relative symlinks report `SYMLINK_FLAG_RELATIVE=true` (no `\??\` prefix); absolute symlinks report `SYMLINK_FLAG_RELATIVE=false` (`\??\` prefix=true); junctions (`IO_REPARSE_TAG_MOUNT_POINT`) carry no flags field and always use `\??\`-prefixed absolute targets |
| Exclusive create on dangling final symlink (`FILE_CREATE \| FILE_OPEN_REPARSE_POINT`) | Refused with `STATUS_OBJECT_NAME_COLLISION` (`0xC0000035`); target not created |
| Object identity (`FileIdInfo`: `VolumeSerialNumber` + 128-bit `FileId`) | Equal across two handles to the same file; distinct across different files on the same volume |

**TypeScript native addon.** This is addon-load evidence on darwin-arm64 only, not filesystem conformance (detail in
`probes/2026-11-11-napi-runtime-smoke.md`):

| Runtime | Version | `profileIds()` |
| ------- | ------- | -------------- |
| Node | 22.23.4 | pass |
| Bun | 1.3.9 | pass |
| Deno | 2.7.5 | pass with `--allow-read --allow-ffi` now that `package.json` declares `"type": "commonjs"`; failed before (`exports is not defined`) |

### Evidence not yet shown

The probes establish runtime availability only. None of the following has been
shown yet, and no claim depends on it until it is: deterministic rename and moved-parent/create controls, an XFS run, the `openat2` fallback under a filter that denies it,
and the consumer-package smoke for Deno outside the package directory. Apple
publishes the `O_RESOLVE_BENEATH` flag, but that does not establish support on
every deployment kernel; each host is probed at runtime.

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

## Rulings (architecture review, 2026-11-11)

The architecture (entarch) and technology (cxotech) reviews ruled on the six
open questions. Where the two differ, the stricter ruling applies to v0 and the
other is recorded as a possible later, separately specified extension. These
rulings are input to the foundation filesystem-access contract, which owns the
normative text.

1. **Root-leaf link.** Refused by default in v0, preserving the seed. Root
   selection is a separate, trusted admission step; following host ancestor
   aliases does not certify them as no-links. There is no implicit
   root-leaf-follow fallback. An explicit root-admission option (for a consumer
   that anchors a root through a managed leaf link) may be specified later; the
   data-path profile always begins at the resulting held object.
2. **Windows containment targets.** Junctions and absolute symlink targets are
   refused under `containment/v0`, including absolute spellings that happen to
   point inside the root. Only qualified relative symlinks are followed. There
   is no drive, UNC or NT-path reverse mapping into the root. This matches the
   cross-platform refusal of absolute link targets.
3. **Windows reparse tags under `no-links/v0`.** No allowlist in v0: every
   reparse point is refused, including unknown, cloud-file and deduplication
   tags. Enabling a tag later requires its own semantics and negative controls,
   as an explicit opt-in, never a weakening of the base profile.
4. **Exclusive create.** An existing final entry, including a dangling link,
   returns `AlreadyExists` without being followed and without touching its
   target, under both profiles. Parent traversal still follows the selected
   profile. No automatic parent creation, overwrite, durability or rollback
   guarantee is implied.
5. **Names.** Contract input names are valid Unicode scalar strings encoded as
   UTF-8, with `/` separators, refusing NUL, backslash (on every OS), absolute,
   drive, UNC and device-name forms. There is no Unicode normalization, no case
   folding and no lexical `..` collapse. `..` is semantic under
   `containment/v0` and refused at admission under `no-links/v0`. Native Unix
   bytes and Windows unpaired surrogates are never converted lossily. Native-name
   round-trip support (for example a raw-bytes form) needs a separately
   specified representation; until it exists, listing explicitly refuses an
   unrepresentable entry rather than omitting or rewriting it.
6. **Additions.** The v0 contract draft includes:
   - bounded, non-recursive `read_dir`. Listing a link is not traversal; entry
     kinds are observations, not authority to reopen unchecked; a listing is
     not a stable snapshot. Entry, name, byte and descriptor budgets survive the
     removal of storage-specific budgets;
   - held-handle `stat` and `same_object`. Identity uses raw file-ID tuples
     (`(st_dev, st_ino)` on Unix; `(volume serial, 128-bit file ID)` on
     Windows), is scoped to the lifetime of the held objects, and is neither
     authorization nor permanent uniqueness;
   - `no-xdev` as an optional requested capability, not a base-profile
     invariant. Same-device bind mounts must be refused; platforms that cannot
     distinguish them report unsupported. Device, filesystem-ID or volume
     equality alone does not establish mount-boundary enforcement.

Release order is unchanged: `containment/v0` first, `no-links/v0` second.

## Consequences

- `no-links/v0` starts from reviewed, shipped traversal code instead of a
  rewrite.
- `containment/v0` is the main new risk surface and gets the deepest review and
  the adversarial corpus first.
- The leaf policy holds: two platform syscall crates in Rust, `x/sys` in Go.
