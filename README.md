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

## Profiles (`filesystem-access/v0`)

| Profile | Rule |
| ------- | ---- |
| `containment/v0` | Links and `..` may be followed only while every visited directory object and every link target stays within the held root. Leaving and re-entering the root is an escape. |
| `no-links/v0` | True no-follow: no symbolic link or Windows reparse point is followed on any traversed component, including directories and the final component. |

## Operations (`filesystem-access/v0`)

- `open_root`: acquire a held directory handle, refusing a root-leaf symlink, reparse point, or special file;
- `open_read`: read a regular file relative to the held root, with an explicit byte bound (`max_bytes`);
- `create_exclusive`: create a regular file exclusively inside an admitted parent without following or mutating an existing leaf;
- `read_dir`: list immediate entries of a resolved directory without following entry links, with an entry bound (`max_entries`);
- `stat` and `same_object`: inspect metadata and compare raw platform object identities on held handles.

The names `atomic`, `lock`, `walk` and `trust` are reserved for later
operation families and are not built.

## Status

**Profile B (`v0.1.0`).** Parallel Rust and pure-Go implementations plus
TypeScript (`napi-rs`) bindings graded against the pinned
`contract/crucible/schemas/filesystem-access/v0/cases.json` conformance corpus.

| Surface | Package | Status |
| ------- | ------- | ------ |
| Rust | `fsprims-core`, `fsprims-root` (crates.io) | shipped (`0.1.0`) |
| Go | `github.com/3leaps/fsprims/root` | shipped (`0.1.0`, pure Go, `CGO_ENABLED=0`, standard library only) |
| TypeScript | `@3leaps/fsprims` (npm) | shipped (`0.1.0`, Node-API addon via napi-rs, qualified on Node, Bun, and Deno) |
| Python | `fsprims` (PyPI) | planned (PyO3/maturin, from the Rust tree) |

`VERSION` is the single source of truth for the version.
fsprims is a leaf: it depends on no other prim (`scripts/deps-check.sh`).

## Layout

| Path | Contents |
| ---- | -------- |
| `crates/fsprims-core` | Profiles, operations, error kinds, name admission (`F1`/`F3`), object identities (`F6`), and capability reports (`F7`); no filesystem code, `#![forbid(unsafe_code)]` |
| `crates/fsprims-root` | Held root and per-OS backends (`rustix` on Unix, `windows-sys` `NtCreateFile` on Windows) |
| `root/` | Pure-Go twin (`github.com/3leaps/fsprims/root`, `CGO_ENABLED=0`) |
| `bindings/typescript/fsprims` | `@3leaps/fsprims` Node-API binding |
| `conformance/` | Conformance runner documentation and negative-control specifications |
| `contract/` | Pinned `crucible v0.2.11` `filesystem-access/v0` contract, schemas, and oracle |
| `docs/decisions/` | Design decision records (`DDR-0001`) |

## Development

```sh
make check   # fmt, clippy, Rust & Go tests, contract-check, contract-oracle, deps-check, cargo-deny, version-check
make help    # every target
```

Requires Rust 1.88.0 or later and Go 1.26 or later.

## Security

See [SECURITY.md](SECURITY.md).

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option (see
[NOTICE](NOTICE)). Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this project shall be dual-licensed as
above, without any additional terms or conditions.
