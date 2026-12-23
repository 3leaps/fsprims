# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-23

Rust and Go add the streaming consumer surface of `filesystem-access/v0`
(crucible `v0.2.24`): `open_regular`, `lookup`, `read_dir` metadata mode, and
`stat` kind and modification time. TypeScript does not offer the three new
operations in this release. The release has breaking changes for v0
adopters: see the **Changed** entries for the identity-mismatch error, the
new public struct fields, and the Go `Stat` JSON field names.

### Added

- `open_regular` (Rust `Root::open_regular`, Go `Root.OpenRegular`): a held
  regular-file handle returned before any byte is read, with its `stat` and
  the open-time parent directory identity; a bounded reader over the handle
  that refuses on overflow.
- `lookup` (Rust `Root::lookup`, Go `Root.Lookup`): a no-follow observation of
  a file or directory with the identity of the parent directory actually
  used.
- `read_dir` metadata mode (Rust `Root::read_dir_listing`, Go
  `Root.ReadDirListing`): per-entry identity, modification time and byte
  length, the enumerated directory's identity, and an expected directory
  identity checked before enumeration.
- `stat` reports the kind and the native modification time, and the byte
  length for a regular file, in Rust, Go and TypeScript.

### Changed

- Pin `crucible v0.2.24` `filesystem-access/v0`.
- On Windows, the host refuses to rename a directory while a file under it
  is open. The three step cases that rename an ancestor of a held file are
  therefore reported there as not natively executable, after the runner
  confirms the refusal, and are graded in the logical model.
- An expected-identity mismatch on `open_root` is refused with
  `policy_denied` / `identity_mismatch` (was `io_error`). An identity that
  cannot be obtained is refused with `unsupported_capability`.
- The `read_dir` `max_entries` ceiling is 131072 (was 65536).
- TypeScript grades `open_regular`, `lookup` and `read_dir` metadata mode as
  `not_claimed`.
- Go `Stat` and `LookupResult` serialize to JSON with the contract field
  names (`kind`, `identity`, `mtime`, `byte_length`, and `parent_identity` for
  a lookup), with `byte_length` present for a regular file only (`Stat`
  previously serialized its Go field names).
- Public structs gain fields. Rust: `Stat::mtime`, `DirEntry::metadata`,
  `ReadDirOptions::metadata` and `ReadDirOptions::expected_directory_identity`,
  and `CapabilityCell::read_dir_entry_metadata`; a struct literal or an
  exhaustive pattern must add them (or use `..`). Go: `Stat.Mtime`,
  `DirEntry.Identity`, `DirEntry.Mtime`, `DirEntry.ByteLength`,
  `ReadDirOptions.Metadata` and `ReadDirOptions.ExpectedDirectoryIdentity`;
  only unkeyed composite literals break.

## [0.2.1] - 2026-12-16

No library change: the Rust crates, the TypeScript binding and the Go module
behave as in `0.2.0`, against the same pinned contract (crucible `v0.2.23`).

### Changed

- `make version-check` also checks the version in
  `bindings/typescript/fsprims/package-lock.json`.
- The `v0.2.0` release notes record the runner images of the two arm64 cells.

## [0.2.0] - 2026-12-15

Profile status `bootstrapping`: Rust operating, TypeScript and Go shipped.
`containment/v0` and `no-links/v0` are supported in every tree; the `no_xdev`
capability is refused with `unsupported_capability`, and walk entry identity
is not offered. The pinned
`filesystem-access/v0` contract (crucible `v0.2.23`) is experimental.

### Added

- Windows arm64 (`aarch64-pc-windows-msvc`) is a claimed cell: CI runs the
  Rust and Go tests, the capability probe and the TypeScript conformance runner
  (Node, Bun, Deno) on it, and the release builds and smoke-tests the
  `@3leaps/fsprims-win32-arm64-msvc` package.
- `no-links/v0` is enforced in Rust and TypeScript: no symbolic link or
  Windows reparse point is followed on any traversed component. On Windows
  every reparse point met under `no-links/v0`, symbolic links included, is
  refused as `reparse_refused`. Capability reports list both profiles. Every
  tree still refuses the `no_xdev` request capability.

- Filesystem-type policy in Rust and TypeScript: each operation checks the
  type of every directory it resolves through and of the object it acts on,
  read from the open handle, and refuses an operation the type does not allow
  with `unsupported_capability` naming the type (see the README table).
  Network, remote, FUSE, 9p and unrecognised types are refused; identity
  operations are refused on FAT, exFAT, overlayfs and virtiofs;
  `create_exclusive` is refused on squashfs, EROFS and virtiofs. virtiofs is
  identified on Linux by the mountinfo type of the handle's mount. Errors
  carry the detected type (`Error::filesystem`, `FsprimsError.filesystem`).
- Go on Linux and macOS resolves names with handle-relative `openat` instead
  of `os.Root`: intermediate directories are opened directory-only and
  no-follow (`O_PATH` on Linux, `O_EXEC|O_DIRECTORY` on macOS), leaves
  no-follow and non-blocking, and the filesystem-type policy applies, naming
  the type in the error text. Go adds the `golang.org/x/sys` dependency.
- Go on Windows resolves names with `NtCreateFile` relative to the held
  parent handle and `FILE_OPEN_REPARSE_POINT` instead of `os.Root`, as the
  Rust tree does: root spellings in the device namespace and pipe, mailslot
  and `IPC$` shares are refused before any open, reparse points are
  classified from the opened handle (`reparse_refused` for any reparse point
  other than a symbolic link), listings read `FileIdBothDirectoryInfo`, and
  the filesystem-type policy applies to the root volume.
- `walk` in Rust (`Root::walk`, `Root::walk_with`) and TypeScript
  (`Root.walk`): bounded enumeration of the tree below a resolved directory
  under either profile. Each directory is opened from its parent's held
  handle without following links; links and reparse points are reported and
  never descended; `max_entries` counts every entry and `max_depth` stops
  descent, reporting `depth_pruned`. Observed paths carry stored spellings:
  where the start name reaches a directory through another case or Unicode
  normalization, the stored name is reported. A walk whose start spelling
  cannot be verified with the caller's permissions is refused before
  enumeration with `unsupported_capability` and no observed path. Below an
  ancestor that can be searched but not listed, macOS reads the stored name
  from the held handle; on other Unix systems a start name there is kept only
  when lookups prove it exact (an ASCII name in a case-exact directory), so a
  non-ASCII name, or any name in a case-insensitive directory, is refused. On
  Windows the stored name comes from the held handle's normalized name; where
  the filesystem does not report one, from the parent's listing matched by
  file id, and a parent that cannot be listed refuses the walk. A failure
  refuses the whole walk. Each descended directory's filesystem type must
  allow `walk`; it is refused on virtiofs. The vendored `walk` cases are
  graded in every tree, and the overlayfs and virtiofs cells cover it.
- Go enforces `no-links/v0` on the openat and `NtCreateFile` engines, with
  the same refusals as Rust (`reparse_refused` for every reparse point on
  Windows); `SupportedProfiles()` lists both profiles.
- `walk` in Go (`Root.Walk`, `Root.WalkWith`, with `Walk`, `WalkEntry`,
  `WalkDescent` and `WalkOptions`) on Linux, macOS and Windows, with the
  bounds, refusals and stored spellings of the Rust tree: on macOS the stored
  name is read from the held handle (`F_GETPATH`), on other Unix systems from
  the parent's listing or, below a directory that can be searched but not
  listed, kept only when lookups prove it exact, and on Windows from the held
  handle's normalized name. Other operating systems refuse `walk` with
  `unsupported_capability`.
- Go errors expose the detected filesystem type (`Error.Filesystem()`) and the
  observed path (`Error.ObservedPath()`, set only for `invalid_name`,
  `wrong_type`, `policy_denied`, `io_error` and `not_found`).
- On Windows, a stored name read from a held handle's normalized name is used
  only when that name, opened from the parent without following a reparse
  point, is the same file (`FileIdInfo`); a different file or a missing name
  refuses the walk with `io_error`. This applies to Rust and Go.
- Errors carry the observed path where the contract allows one
  (`Error::observed_path`, `FsprimsError.observedPath`): for `invalid_name`,
  `wrong_type`, `policy_denied`, `io_error` and `not_found` met during `walk`.

### Changed

- **Behaviour change:** operations on a filesystem type the policy does not
  qualify are refused, where v0.1.0 acted on any filesystem. Opening the root
  still succeeds; each refused operation fails with
  `unsupported_capability: <reason> (filesystem type <type>)`, for example
  `unsupported_capability: resolution and reading are not supported on this
  filesystem type (filesystem type devfs)`. See the README table and the
  v0.2.0 release notes.
- Go is shipped: `github.com/3leaps/fsprims/root` carries a 0.2.x
  compatibility promise, graded in every cell Rust and TypeScript are.
- **Breaking (Rust):** `Root::identity` and `HeldFile::identity` return
  `Result<ObjectId>`; they are refused where the filesystem type refuses
  identity. In TypeScript, `identity()` throws `unsupported_capability` in the
  same case, and opening or creating no longer requires an identity.
- **Breaking (Go):** `Root.Identity` and `HeldFile.Identity` return
  `(ObjectId, *Error)`; they are refused with `unsupported_capability`, naming
  the type, where the filesystem type refuses identity.
- Capability reports list no cell for an operation the root's filesystem type
  refuses.
- The conformance claim grades every tree alike: `trees` is empty and no case
  carries a per-tree grade. The Go runner grades every claimed job outside
  its per-OS native skip set, including `walk` and `no-links/v0`, natively,
  and runs the `follow_links_walk` negative control.
- Pin `crucible v0.2.23` `filesystem-access/v0` (schema tree `1ec0d9ab`, 120
  cases). The pin adds the `walk` and `write_atomic_exclusive` operations, the
  filesystem-type rules, and opt-in walk entry identity. `walk` is graded as
  above; `write_atomic_exclusive` cases are graded `not_claimed` until fsprims
  offers it. Walk entry identity is not offered: no API can request it, and
  the claim declares `walk_entry_identity` unsupported, so cases that request
  it are graded as refused with `unsupported_capability`. The runners grade
  the filesystem-type cases in their logical models; on real filesystems the
  filesystem-type policy tests cover the same rules. The 62
  cases of the previous pin are unchanged.

### Fixed

- Windows: `create_exclusive` at an existing directory, directory symlink or
  junction returns `already_exists` under both profiles, as for any other
  existing final entry; it returned `wrong_type`.
- Go on Linux and macOS: a `read_dir` entry removed between the listing and
  its type lookup is `not_found`; it was skipped. Listings are read from the
  held descriptor and typed relative to it, never by path.

## [0.1.0] - 2026-12-03

Profile status `bootstrapping`: Rust operating, TypeScript shipped, Go a
planned preview. `containment/v0` is supported; `no-links/v0` and the `no_xdev`
capability are refused with `unsupported_capability`. The pinned
`filesystem-access/v0` contract is experimental.

### Added

- Pin `crucible v0.2.11` `filesystem-access/v0` contract, JSON Schemas, 62-case
  declarative conformance corpus, and standalone verification oracle under
  `contract/` (`make contract-check`, `make contract-oracle`)
- `fsprims-core`: complete `filesystem-access/v0` vocabulary (`Profile`,
  `Operation`, `AdversaryLevel`, `RequestCapabilities`, `ErrorKind`,
  `PolicyReason`, path-free `Error`, `admitted_components`,
  `validate_observed_entry_name`, `FileKind`, `DirEntry`, `ObjectId`, `Stat`,
  and `Capabilities`) with `#![forbid(unsafe_code)]`
- `fsprims-root`: held-root operations (`Root::open`, `Root::open_with`,
  `open_read`, `open_read_with`, `create_exclusive`, `create_exclusive_with`,
  `read_dir`, `read_dir_with`, `stat`, `stat_with`, `HeldFile::stat`,
  `HeldFile::stat_with`, `same_object`, and `same_object_with`) across Unix
  (`rustix` handle-relative `openat`, `O_NOFOLLOW`, `O_NONBLOCK`, `O_CREAT |
  O_EXCL`, and Linux `statx(STATX_MNT_ID)` mount identity) and Windows
  (`windows-sys` `NtCreateFile` with `FILE_OPEN_REPARSE_POINT`,
  `FSCTL_GET_REPARSE_POINT`, `FileIdInfo`, and `FileIdBothDirectoryInfo`);
  `no-links/v0` requests and `no_xdev` are refused with
  `unsupported_capability` after name validation
- Go preview (`github.com/3leaps/fsprims/root`, `CGO_ENABLED=0`, standard
  library only; graded in the README's CI cells, no compatibility promise)
  implementing `OpenRoot`, `OpenRootWith`, `OpenRead`, `OpenReadWith`, `CreateExclusive`, `CreateExclusiveWith`, `ReadDir`,
  `ReadDirWith`, `Stat`, `StatWith`, `SameObject`, and `SameObjectWith` over a
  held `*os.Root` directory stack
- TypeScript Node-API binding (`@3leaps/fsprims` in
  `bindings/typescript/fsprims`) exposing `Root`, `HeldFile`, `FsprimsError`,
  `sameObject`, `admittedComponents`, `validateObservedEntryName`, and
  `profileIds`, `supportedProfileIds`, verified across Node, Bun, and Deno
- `conformance/claims.json` grading every vendored case, fsprims-authored
  vectors in `conformance/vectors.json`, and `make claims-check`
- Conformance runners and negative-control adapters (`prefix_only`,
  `check_then_open`, `final_component_only_nofollow`, and `child_root_delegate`)
  across Rust, Go, and TypeScript
- `DDR-0001-traversal-seed-and-os-handles.md` and the `capprobe` OS capability
  probe example across Linux, macOS, and Windows
- Release tooling for one signed annotated tag `vX.Y.Z` on `main`: the tag
  ceremony and committed public pins (OpenPGP signing subkey, minisign key,
  fingerprint anchors), the tag-triggered `Release` workflow (Node-API
  prebuilds for `linux-x64-gnu`, `linux-arm64-gnu`, `darwin-arm64` and
  `win32-x64-msvc`, npm packing and smoke tests, Go module check, crate
  package verification, source archive, SBOM), signed `SHA256SUMS` and
  `SHA512SUMS` on the GitHub release, crate publication through a scoped Cargo
  credential provider, and dispatch-only npm publication with OIDC Trusted
  Publishing and Sigstore provenance verification (`RELEASE_CHECKLIST.md`)
- npm platform packages `@3leaps/fsprims-<platform>` carrying the prebuilt
  addon, named by `@3leaps/fsprims` as optional dependencies at pack time;
  Node.js 22 or later is required

[Unreleased]: https://github.com/3leaps/fsprims/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/3leaps/fsprims/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/3leaps/fsprims/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/3leaps/fsprims/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/3leaps/fsprims/releases/tag/v0.1.0
