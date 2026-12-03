# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-14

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
  O_EXCL`, and Linux `statx(STATX_MNT_ID)` for `no_xdev`) and Windows
  (`windows-sys` `NtCreateFile` with `FILE_OPEN_REPARSE_POINT`,
  `FSCTL_GET_REPARSE_POINT`, `FileIdInfo`, and `FileIdBothDirectoryInfo`)
- Pure-Go twin (`github.com/3leaps/fsprims/root`, `CGO_ENABLED=0`, standard
  library only) implementing `OpenRoot`, `OpenRootWith`, `OpenRead`,
  `OpenReadWith`, `CreateExclusive`, `CreateExclusiveWith`, `ReadDir`,
  `ReadDirWith`, `Stat`, `StatWith`, `SameObject`, and `SameObjectWith` over a
  held `*os.Root` directory stack
- TypeScript Node-API binding (`@3leaps/fsprims` in
  `bindings/typescript/fsprims`) exposing `Root`, `HeldFile`, `FsprimsError`,
  `sameObject`, `admittedComponents`, `validateObservedEntryName`, and
  `profileIds`, verified across Node, Bun, and Deno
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

[0.1.0]: https://github.com/3leaps/fsprims/releases/tag/v0.1.0
