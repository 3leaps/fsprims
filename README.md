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

## Profiles (v0)

| Profile | Rule |
| ------- | ---- |
| `containment/v0` | Links and `..` may be followed only while every visited directory object and every link target stays within the held root. Leaving and re-entering the root is an escape. |
| `no-links/v0` | True no-follow: no symbolic link is followed on any traversed component, including directories and the final component. |

`containment/v0` lands first; `no-links/v0` follows.

## Operations (v0)

- open a root;
- read a regular file, with a size bound;
- create a file exclusively inside an admitted parent.

The names `atomic`, `lock`, `walk` and `trust` are reserved for later
operation families and are not built.

## Status

**Bootstrapping (0.0.x).** This is a Profile B prim under the crucible
repository-classes standard: parallel Rust and pure-Go implementations under
one contract. While bootstrapping, **Rust is the operating tree**: it is the
only implementation graded against `conformance/`.

| Surface | Package | Status |
| ------- | ------- | ------ |
| Rust | `fsprims-core`, `fsprims-root` (crates.io) | operating tree; pre-release |
| Go | `github.com/3leaps/fsprims` | planned (pure Go, `CGO_ENABLED=0`, standard library and `golang.org/x/sys` only) |
| TypeScript | `@3leaps/fsprims` (npm) | planned (Node-API addon via napi-rs, from the Rust tree) |
| Python | `fsprims` (PyPI) | planned (PyO3/maturin, from the Rust tree) |

The package names above are reserved for this project. The first release
target is 0.1.0. `VERSION` is the single source of truth for the version.

fsprims is a leaf: it depends on no other prim (`scripts/deps-check.sh`).

## Layout

| Path | Contents |
| ---- | -------- |
| `crates/fsprims-core` | Profiles, error kinds and capability reports; no filesystem code, no `unsafe` |
| `crates/fsprims-root` | The held root and its operations (per-OS backends pending) |
| `bindings/typescript/fsprims` | Node-API binding (planned) |
| root Go module | The pure-Go twin (planned) |
| `conformance/` | Declarative recipe vectors shared by every implementation |
| `contract/` | The pinned crucible contract, once one is pinned |
| `docs/decisions/` | Design decision records |

## Development

```sh
make check   # fmt, clippy, tests, leaf-dependency guard, cargo-deny, Go build and vet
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
