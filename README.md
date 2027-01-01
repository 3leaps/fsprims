# fsprims

Typed local filesystem operations relative to a held root, with explicit link
and containment policy enforced at the operation.

A program that confines file access to a directory usually checks a path
string and then opens it. Between the check and the open, a symbolic link or a
`..` can move the target outside the directory. fsprims is designed to close
that window: a root is an open directory handle, every operation resolves its
relative name component by component from that handle, and the root's policy is
enforced on the directory objects actually visited. Each guarantee is stated
per operation, platform and adversary (for example, stable tree versus
concurrent renames) in the capability report and the decision records; nothing
is claimed beyond what the conformance evidence qualifies.

fsprims is for a developer who needs rooted reads, listings, walks and
exclusive creates in Rust, Go or TypeScript, and who is willing to pass an
explicit profile and explicit bounds. Rust and Go also offer a streaming
surface (`open_regular`, `lookup`, `read_dir` metadata mode) for a consumer
that holds a regular-file handle and later needs to detect that the file or
its parent directory changed between observations, for example a fuzz-corpus
or content-pipeline reader. TypeScript does not offer that surface in this
release.

## Start here

| If you want to | Read |
| -------------- | ---- |
| Open a root and read a file in one language | [Getting started](docs/getting-started.md) |
| See what is guaranteed, refused, and left to the caller | [Guarantees and limits](docs/guarantees-and-limits.md) |
| Move a v0.2.x program to 0.3 | [Upgrading to 0.3](docs/upgrading-to-0.3.md) |
| Read the v0.3.0 cut notes | [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md) |
| See how the claim is graded | [conformance/README.md](conformance/README.md) |

Minimal bounded read (full programs, including the streaming surface, are in
the getting-started pages):

```rust
use fsprims_root::{Profile, Root};

let root = Root::open("/path/to/corpus")?;
let bytes = root.open_read(Profile::NoLinks, "sample.bin", 1_048_576)?;
```

```go
r, err := root.OpenRoot("/path/to/corpus")
if err != nil {
    return err
}
defer r.Close()
data, err := r.OpenRead(root.ProfileNoLinks, "sample.bin", 1<<20)
```

```ts
import { Root } from "@3leaps/fsprims";

const held = Root.open("/path/to/corpus");
try {
  const bytes = held.openRead("no-links/v0", "sample.bin", {
    maxBytes: 1_048_576,
  });
} finally {
  held.close();
}
```

Every operation takes a profile. Names are relative to the held root and use
`/` as the separator. `open_read` takes an explicit byte bound and refuses a
longer file with `bound_exceeded` rather than truncating.

## What the caller still does

fsprims enforces the profile on the objects it visits. It does not replace
the caller's remaining duties:

- **Byte bounds.** `open_read` applies `max_bytes`. `open_regular` (Rust and
  Go) returns the handle before any byte is read; the caller owns the bound.
  A bounded reader over that handle refuses on overflow rather than
  truncating. Bytes already returned are a prefix: a caller that needs
  all-or-nothing must buffer until the read ends without error.
- **Identity comparison.** Identities are raw platform values (Unix device
  and inode; Windows volume serial and `FILE_ID_128`). Compare them with the
  language's equality, or with `same_object` on two held handles. In
  TypeScript an `ObjectId` is a plain object: compare `kind` and the
  platform fields, or call `sameObject` on two `HeldFile` values. An equal
  identity between two observations is `stable_tree` evidence only.
- **Modification time.** `stat`, `lookup` and `read_dir` metadata report the
  native modification time. A modification time is never evidence that file
  content is unchanged.
- **Windows rename.** Windows refuses to rename a directory while a file
  under it is open, whatever the share mode. A caller that must rename such
  a directory closes the held file first.
- **Filesystem placement.** Identity checks, and the three new operations
  that report identities, are refused on types that refuse identity
  (including overlayfs and FAT). A container's own root filesystem is
  usually overlayfs: put files that need identity on a volume or bind mount
  of a local filesystem.

See [Guarantees and limits](docs/guarantees-and-limits.md).

## Profiles (`filesystem-access/v0`)

| Profile | Rule |
| ------- | ---- |
| `containment/v0` | Links and `..` may be followed only while every visited directory object and every link target stays within the held root. Leaving and re-entering the root is an escape. |
| `no-links/v0` | True no-follow: no symbolic link or Windows reparse point is followed on any traversed component, including directories and the final component. |

Rust, TypeScript and Go enforce both profiles. Capability reports list the
enforced profiles (`SUPPORTED_PROFILES` in Rust, `SupportedProfiles()` in Go,
`supportedProfileIds()` in TypeScript). On Windows, under `no-links/v0`, every
reparse point met during resolution, symbolic links included, is refused as
`policy_denied` / `reparse_refused`; on Unix a link is refused as
`link_refused`. The `no_xdev` request capability is refused with
`unsupported_capability` after name validation and before any resolution or
mutation, under either profile.

## Operations (`filesystem-access/v0`)

- `open_root`: acquire a held directory handle, refusing a root-leaf symlink, reparse point, or special file;
- `open_read`: read a regular file relative to the held root, with an explicit byte bound (`max_bytes`);
- `create_exclusive`: create a regular file exclusively inside an admitted parent without following or mutating an existing leaf;
- `read_dir`: list immediate entries of a resolved directory without following entry links, with an entry bound (`max_entries`);
- `walk`: enumerate the tree below a resolved directory, with an entry bound (`max_entries`, counting every entry) and a depth bound (`max_depth`). Each directory is opened from its parent's held handle without following links; links and reparse points are reported, never descended. Directories at `max_depth` are reported without descent. A failure anywhere refuses the whole walk, and the error carries the observed path where the contract allows one. A start whose stored spelling cannot be verified with the caller's permissions is refused with `unsupported_capability`: on Linux and other non-macOS Unix systems, below a directory that can be searched but not listed, only ASCII names in a case-exact directory resolve;
- `stat` and `same_object`: inspect metadata and compare raw platform object identities on held handles. `stat` reports the kind, the native modification time (`seconds`, `nanoseconds`) and, for a regular file, the byte length;
- `open_regular` (Rust and Go): open a regular file relative to the held root and return the held handle before any byte is read, with its `stat` and the identity of the directory it was opened from. The caller owns the byte bound; a bounded reader over the handle refuses on overflow rather than truncating;
- `lookup` (Rust and Go): observe a file or directory relative to the held root without following its final component, and report its kind, identity, modification time, byte length (regular files) and the identity of the parent directory actually used. It is an observation: an equal identity between two observations is `stable_tree` evidence only;
- `read_dir` metadata mode (Rust and Go): with `metadata`, each entry adds its no-follow identity, modification time and byte length, and the result adds the identity of the directory enumerated. An `expected_directory_identity` is checked against the held directory before enumeration.

An expected identity that does not match (`open_root`, `read_dir`) is refused
with `policy_denied` / `identity_mismatch`. TypeScript does not offer
`open_regular`, `lookup` or `read_dir` metadata mode in this release.

The names `atomic`, `lock` and `trust` are reserved for later
operation families and are not built.

## Status

**`v0.3.0`, Profile B, `bootstrapping`.** Rust is the operating tree;
TypeScript is shipped from it; Go is a shipped pure-Go twin.

Profile B is the [Crucible repository class](https://github.com/3leaps/crucible/blob/main/docs/standards/repository-classes.md)
for one repository with parallel native Rust and pure-Go implementations under
one contract and one conformance suite, with bindings built from the Rust tree.
`bootstrapping` means not every declared tree operates yet: Python is planned.

| Surface | Package | Status |
| ------- | ------- | ------ |
| Rust | `fsprims-core`, `fsprims-root` (crates.io) | shipped: `containment/v0`, `no-links/v0` |
| TypeScript | `@3leaps/fsprims` (npm) | shipped: Node-API addon built from the Rust tree (napi-rs) |
| Go | `github.com/3leaps/fsprims/root` | shipped: `containment/v0`, `no-links/v0` (pure Go, `CGO_ENABLED=0`, standard library and `golang.org/x/sys`) |
| Python | `fsprims` (PyPI) | planned (PyO3/maturin, from the Rust tree) |

### Graded cells

CI runs the conformance claim ([conformance/](conformance/README.md)) in these
cells, and nothing is claimed outside them:

| Cell | Rust | TypeScript (Node, Bun, Deno) | Go |
| ---- | ---- | ---------------------------- | ---------- |
| Linux x86_64 (glibc) | graded | graded | graded |
| Linux arm64 (glibc) | graded | graded | graded |
| macOS arm64 | graded | graded | graded |
| Windows x86_64 | graded | graded | graded |
| Windows arm64 | graded | graded | graded |

The TypeScript package ships prebuilt addons for exactly these five targets.

**Go.** The Go module carries a compatibility promise within each minor
release: no breaking change to its API within 0.3.x (and before it, 0.2.x).
A contract change that needs a breaking API change ships in the next minor
release. Both profiles are graded in Go
only in the cells above; they are not verified in Go on any other OS or architecture and must not be relied on there. On any
other OS (for example FreeBSD) the Go tree keeps a portable `os.Root` engine:
`walk` is refused with `unsupported_capability`, and the filesystem-type policy
is not applied. On Linux and
macOS the Go tree
resolves names with handle-relative `openat` like the Rust tree: directories
are opened directory-only and no-follow from their held parent, and the leaf
is opened no-follow and non-blocking and checked with `fstat` before it is
read. On Windows the Go tree resolves names with `NtCreateFile` relative to
the held parent handle and `FILE_OPEN_REPARSE_POINT`, like the Rust tree: a
reparse point is opened as itself and classified before it is used. Every Go
cell meets the `stable_tree` adversary only.

**Not claimed:** the `concurrent_rename_resistant` adversary
(every cell is `stable_tree`); `no_xdev` (refused with `unsupported_capability`
until a mount-boundary control is graded); native fault injection for
`unknown_mutation_outcome`; network, FUSE, or other
remote filesystems; Linux musl.

### Filesystem types

Rust and TypeScript check the filesystem type of every directory an
operation resolves through and of the object it acts on. The type is read from
the open handle, never from a path. An operation that a type does not allow is
refused with `unsupported_capability` before it acts, and the error names the
detected type. A root on such a type still opens; its capability report lists
no cell for an operation the type refuses. The Go tree applies this policy
too; a Go refusal names the type in its error text and in `Error.Filesystem()`.

`open_regular`, `lookup` and `read_dir` metadata mode report identities, so
they follow the identity column below: a type that refuses identity refuses
them whole with `unsupported_capability`.

| Filesystem type | `open_read`, `read_dir` | `walk` | `create_exclusive` | `stat`, `same_object`, expected-identity `open_root` |
| --------------- | ----------------------- | ------ | ------------------ | ---------------------------------------------------- |
| APFS, ext4, NTFS | allowed | allowed | allowed | allowed |
| tmpfs, btrfs, XFS, ZFS, F2FS, bcachefs, HFS+, ReFS | allowed (not graded) | allowed (not graded) | allowed (not graded) | allowed (not graded) |
| FAT, exFAT | allowed (not graded) | allowed (not graded) | allowed (not graded) | refused |
| overlayfs | allowed | allowed | allowed | refused |
| squashfs, EROFS | allowed (not graded) | allowed (not graded) | refused | allowed (not graded) |
| virtiofs (Linux guest) | allowed | refused | refused | refused |
| NFS, SMB/CIFS, 9p, other FUSE, any remote volume, any other or unknown type | refused | refused | refused | refused |

ext2 and ext3 report the same type as ext4 and are treated alike.

- **Remote volumes.** A remote volume is refused whatever type it reports:
  on macOS a volume without `MNT_LOCAL`, on Windows a device that reports
  `FILE_REMOTE_DEVICE` or a network device type.
- **overlayfs.** `create_exclusive` and `walk` are graded on kernel overlayfs mounted with
  `nouserxattr` (lower and upper on the same filesystem or on separate ones),
  with `xino=off` when the upper and lowers are on separate filesystems, and
  with `index=on` and `metacopy=on`. Other option combinations, including
  `redirect_dir=on`, are not graded. The underlying layer types are not
  verified. The `walk` cell checks the merged view: entries from every layer
  and from a copied-up directory are listed, whited-out names and an opaque
  directory's lower entries are not, and nothing is copied up.
  fuse-overlayfs is FUSE and is refused.
- **virtiofs.** virtiofs reports the FUSE type; on Linux it is told apart by
  the type mountinfo gives for the handle's mount ID, and any other FUSE type
  is refused. `open_read` and `read_dir` are graded for an export of a
  host-local directory, from a Linux host and from a case-insensitive APFS
  directory on a macOS host; names are not case-folded. `walk` is refused
  there until it has its own cell. A virtiofs export of a network or FUSE
  filesystem is not covered.
- **Containers.** A container's own root filesystem is usually overlayfs:
  identity checks are refused there. Put files that need them on a volume or
  bind mount of a local filesystem.

### Contract

fsprims implements `filesystem-access/v0`, pinned to `3leaps/crucible`
`v0.2.24` (commit `b9e5e69adae62fe0bf7b53d750145fc2743a44aa`, family tree
`ea47d6f20f4dbb078c68ca367bc5e371a2eded45`; see
[contract/PIN.md](contract/PIN.md)). The contract is experimental upstream,
and fsprims 0.x may change with it. The contract's `write_atomic_exclusive`
operation and opt-in walk entry identity (`walk_entry_identity`) are not
offered yet.

`VERSION` is the single source of truth for the version.
fsprims is a leaf: it depends on no other prim (`scripts/deps-check.sh`).

## Layout

| Path | Contents |
| ---- | -------- |
| `crates/fsprims-core` | Profiles, operations, error kinds, name admission (`F1`/`F3`), object identities (`F6`), and capability reports (`F7`); no filesystem code, `#![forbid(unsafe_code)]` |
| `crates/fsprims-root` | Held root and per-OS backends (`rustix` on Unix, `windows-sys` `NtCreateFile` on Windows) |
| `root/` | Pure-Go twin (`github.com/3leaps/fsprims/root`, `CGO_ENABLED=0`) |
| `bindings/typescript/fsprims` | `@3leaps/fsprims` Node-API binding |
| `conformance/` | The conformance claim (`claims.json`), fsprims-authored vectors (`vectors.json`), and runner documentation |
| `contract/` | Pinned `crucible` `filesystem-access/v0` contract, schemas, and oracle (`v0.2.24`) |
| `docs/` | Getting started, guarantees and limits, upgrading to 0.3, release notes, design records, and signing pins |
| `docs/decisions/` | Design decision records (`DDR-0001`) |

## Development

```sh
make check   # fmt, clippy, Rust & Go tests, contract-check, contract-oracle, claims-check, deps-check, cargo-deny, version-check
make help    # every target
```

Requires Rust 1.88.0 or later and Go 1.26 or later.
See [Reviewing public API changes](docs/public-api.md) for the Rust, Go and
TypeScript baselines and consumer checks.

## Security

See [SECURITY.md](SECURITY.md).

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option (see
[NOTICE](NOTICE)). Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this project shall be dual-licensed as
above, without any additional terms or conditions.
