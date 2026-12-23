# Guarantees and limits

fsprims performs typed local filesystem operations relative to a held root.
This page states what an accepted operation shows, what it does not show,
where an operation is refused, and what the caller still does. The
[README](../README.md) is the summary; the conformance claim is
[conformance/README.md](../conformance/README.md). Nothing here strengthens
a guarantee beyond those sources.

## Adversary model

Every graded cell meets the `stable_tree` adversary only: directory
ancestry, links and mount topology must not change during the operation.
The `concurrent_rename_resistant` adversary is not claimed. A request that
asks for it is refused with `unsupported_capability`.

`stable_tree` is a qualification of the evidence, not a lock. Another
process can still rename, replace or rewrite objects. fsprims does not
serialize the tree.

A `walk` is complete within `max_depth` for a tree that does not change
during the walk. It is not a snapshot under concurrent change. Walk entries
carry no object identity.

## What a held root changes

A root is an open directory handle. Every later operation resolves its
relative name component by component from that handle. The profile is
enforced on the directory objects actually visited, not on a path spelling
that is checked once and reopened later.

`open_root` refuses a root-leaf symlink, reparse point or special file.
After that, the two profiles differ:

| Profile | Links and `..` |
| ------- | -------------- |
| `containment/v0` | Followed only while every visited directory object and every link target stays within the held root. Leaving and re-entering the root is an escape (`policy_denied` / `escape`). |
| `no-links/v0` | No symbolic link or Windows reparse point is followed on any traversed component, including the final component. On Unix a link is `link_refused`. On Windows every reparse point, symbolic links included, is `reparse_refused`. |

Name admission never collapses `.` or `..` lexically before traversal. A
caller that cleans a name with `path.Clean` or `path.posix.normalize`
before calling fsprims can hide a link followed by `..`.

## What an observation proves

`stat` inspects a held handle. Identity and size come from the live handle.

`lookup` (Rust and Go) observes a final component without following it and
reports the identity of the parent directory actually used. Under
`containment/v0` a final link is reported as itself, never as its target;
under `no-links/v0` it is refused (`link_refused`). A final `.` or `..` is `invalid_name`; inspect the root with
`stat`.

`read_dir` metadata mode (Rust and Go) reports each entry's no-follow
identity, modification time and, for a regular file, byte length, plus the
identity of the directory enumerated. The directory handle is closed before
the listing returns.

`open_regular` (Rust and Go) returns a held regular-file handle, its
`stat`, and the identity of the directory it was opened from. The parent
handle is not retained.

These results are observations at the time of the call:

- Two equal identities are `stable_tree` evidence only. They do not show
  that nothing changed in between.
- A `lookup` after `open_regular` can detect that the file identity or the
  parent identity changed. A leaf-only comparison cannot see a parent
  replaced by a new directory that holds a hard link to the same file.
- An identity recorded at open does not track a later rename of the parent.
- The directory identity on a metadata listing cannot by itself rule out
  the directory's removal and identity reuse afterwards.
- A modification time is never evidence that file content is unchanged.
  The value is whatever the filesystem stores, with no rounding.
  `seconds` is floor-divided, so times before 1970 are exact.
- `lookup` detects a change between two observations. It does not resist a
  rename racing the lookup itself.

Hold a handle and use `stat` or `same_object` when continuity of one object
matters. `same_object` compares identities read from the live handles at
comparison time.

## Identity comparison

Identities are raw platform values:

| Platform | Identity |
| -------- | -------- |
| Unix | device (`st_dev`) and inode (`st_ino`) |
| Windows | volume serial and the full `FILE_ID_128` from `FileIdInfo` |

Rust `ObjectId` implements equality. Go `ObjectId` is a comparable struct.
TypeScript `ObjectId` is a plain object: compare `kind` and the platform
fields, or call `sameObject` on two `HeldFile` values.

An expected identity on `open_root` or `read_dir` that does not match is
`policy_denied` / `identity_mismatch`. An identity that cannot be obtained
is `unsupported_capability`, not a mismatch.

## Byte bounds

`open_read` requires `max_bytes` (`0..=9007199254740991`). A longer file is
`bound_exceeded`; the read does not truncate.

`open_regular` takes no byte bound. The caller owns later reads. The
bounded reader (`HeldFile::bounded_reader` in Rust, `HeldFile.BoundedReader`
in Go) passes at most `max_bytes` and then refuses rather than truncating.
Once the bound is reached, one more byte fails the read; the refusal is
sticky. Bytes already returned are a prefix. A caller that needs
all-or-nothing must buffer until the read ends without error.

`read_dir` and `walk` take `max_entries`. `walk` also takes `max_depth`
(`1..=256`). One entry over the bound refuses the whole operation with
`bound_exceeded` and returns no partial result.

## Where an operation is refused

An operation is refused, and the tree is left unchanged except for an
accepted `create_exclusive`, when:

- the name fails lexical admission (`invalid_name`);
- the profile refuses a link, reparse point, escape, hop limit or special
  file (`policy_denied` with the matching reason);
- the object type does not match the operation (`wrong_type`);
- a component is missing (`not_found`);
- an exclusive create finds an existing leaf (`already_exists`);
- a bound is exceeded (`bound_exceeded`);
- a requested capability is not offered (`unsupported_capability`),
  including `no_xdev`, `concurrent_rename_resistant`, and a filesystem type
  the policy does not allow.

`no_xdev` is refused after name validation and before any resolution or
mutation, under either profile.

A `walk` refuses the whole walk on the first failure. A start whose stored
spelling cannot be verified with the caller's permissions is
`unsupported_capability`: on Linux and other non-macOS Unix systems, below
a directory that can be searched but not listed, only ASCII names in a
case-exact directory resolve.

On Unix, `open_regular` refuses a FIFO, socket or device as
`policy_denied` / `special_file` without blocking; `lookup` reports that
object as `other` and never opens it for data.

## Filesystem-type policy

The type is read from the open handle, never from a path. An operation the
type does not allow is refused with `unsupported_capability` before it
acts, and the error names the detected type. A root on such a type still
opens.

The table in the [README](../README.md#filesystem-types) is the policy.
Points that catch adopters:

- FAT, exFAT, overlayfs and virtiofs refuse identity. `stat`,
  `same_object`, expected-identity `open_root`, `open_regular`, `lookup`
  and `read_dir` metadata mode are refused there.
- A container's own root filesystem is usually overlayfs. Put files that
  need identity on a volume or bind mount of a local filesystem.
- NFS, SMB/CIFS, 9p, other FUSE, any remote volume, and any other or
  unknown type refuse resolution. Network, FUSE and other remote
  filesystems are not claimed. Linux musl is not claimed.
- tmpfs and several other local types are allowed and not graded.

On any OS other than Linux, macOS and Windows, the Go tree keeps a
portable `os.Root` engine: `walk`, `open_regular`, `lookup` and
identity-bearing `read_dir` are refused with `unsupported_capability`, and
the filesystem-type policy is not applied. Those hosts are not graded.

## Windows rename behaviour

Windows refuses to rename a directory while a file under it is open,
whatever the share mode. The three conformance cases that rename an
ancestor of a held file cannot be executed natively on Windows; they are
graded in the logical model. A caller that must rename such a directory
closes the held file first.

## What is not claimed

The README **Not claimed** list stays in force:

- the `concurrent_rename_resistant` adversary (every cell is `stable_tree`);
- `no_xdev` (refused with `unsupported_capability` until a mount-boundary
  control is graded);
- native fault injection for `unknown_mutation_outcome`;
- network, FUSE, or other remote filesystems;
- Linux musl.

Also not offered in this release: `write_atomic_exclusive`, walk entry
identity (`walk_entry_identity`), and, in TypeScript, `open_regular`,
`lookup` and `read_dir` metadata mode. The names `atomic`, `lock` and
`trust` are reserved and not built.

The contract is experimental. fsprims 0.x may change with it.
