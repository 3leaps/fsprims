# fsprims-root

Typed local filesystem operations relative to a held root, with explicit link
and containment policy enforced at the operation, part of
[fsprims](https://github.com/3leaps/fsprims).

v0 operations: open a root, read a regular file with a size bound, and create a
file exclusively inside an admitted parent, under the `containment/v0` and
`no-links/v0` profiles.

**Status:** pre-release (0.0.x). The per-OS backends land after the traversal
seed decision; this crate currently re-exports the shared vocabulary from
[`fsprims-core`](https://crates.io/crates/fsprims-core) only.

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
