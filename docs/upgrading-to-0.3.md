# Upgrading to 0.3

This page is for a program that already uses fsprims 0.2.x. The cut notes
are [docs/releases/v0.3.0.md](releases/v0.3.0.md). The contract pin moves
from crucible `v0.2.23` to `v0.2.24`. The contract remains experimental.

## What 0.3 adds

Rust and Go add the streaming consumer surface:

| Operation | Rust | Go | TypeScript |
| --------- | ---- | -- | ---------- |
| `open_regular` | `Root::open_regular` | `Root.OpenRegular` | not offered |
| `lookup` | `Root::lookup` | `Root.Lookup` | not offered |
| `read_dir` metadata mode | `Root::read_dir_listing` | `Root.ReadDirListing` | not offered |
| `stat` modification time | yes | yes | yes |

`open_read` is unchanged. TypeScript `stat` gains the modification
time. TypeScript grades the three new operations `not_claimed`.

A streaming reader typically:

1. `open_regular` the file and record `stat.identity` and
   `parent_identity`;
2. read through a bounded reader under a caller-owned byte bound;
3. `lookup` the same name and compare the leaf identity and the parent
   identity actually used.

Equal identities are `stable_tree` evidence only. See
[Guarantees and limits](guarantees-and-limits.md).

The three new operations report identities, so a filesystem type that
refuses identity (FAT, exFAT, overlayfs, virtiofs) refuses them whole with
`unsupported_capability`.

## Breaking changes

### Identity mismatch

An expected-identity mismatch on `open_root`, and now on `read_dir`, is
refused with `policy_denied` / `identity_mismatch`. In v0.2.x an
`open_root` mismatch was `io_error`. An identity that cannot be obtained
is refused with `unsupported_capability`, not treated as a mismatch.

Code that matched `io_error` for a mismatch must match the new kind and
reason.

### New public struct fields

Rust: `Stat::mtime`, `DirEntry::metadata`, `ReadDirOptions::metadata`,
`ReadDirOptions::expected_directory_identity` and
`CapabilityCell::read_dir_entry_metadata`. A struct literal or exhaustive
pattern must add them or use `..`.

Go: `Stat.Mtime`, `DirEntry.Identity`, `DirEntry.Mtime`,
`DirEntry.ByteLength`, `ReadDirOptions.Metadata` and
`ReadDirOptions.ExpectedDirectoryIdentity`. Only unkeyed composite
literals break.

### Go JSON

Go `Stat` and `LookupResult` serialize with the contract field names
(`kind`, `identity`, `mtime`, `byte_length`, and `parent_identity` for a
lookup), with `byte_length` present for a regular file only. `Stat`
previously serialized its Go field names.

### `read_dir` ceiling

`max_entries` may now be up to 131072 (was 65536), the same as `walk`.
Requests above the ceiling are still refused.

## Unchanged duties

The caller still passes an explicit profile. `open_read` still requires a
byte bound. `no_xdev` is still refused with `unsupported_capability`.
Every graded cell still meets the `stable_tree` adversary only. The
**Not claimed** list in the [README](../README.md) is unchanged:
concurrent-rename resistance, `no_xdev`, native fault injection for
`unknown_mutation_outcome`, network and FUSE filesystems, and Linux musl.

On Windows, a directory still cannot be renamed while a file under it is
open. Close a held file before renaming an ancestor.

## Compatibility

The Go module promises no breaking change to its API within 0.3.x. A
contract change that needs a breaking API change ships in the next minor
release.

Graded cells remain Linux x86_64 and arm64 (glibc), macOS arm64, and
Windows x86_64 and arm64, for Rust, TypeScript and Go.
