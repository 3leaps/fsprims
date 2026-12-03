# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each cut are in
[docs/releases/](docs/releases/).

---

## v0.1.0

The first fsprims release: typed filesystem operations relative to a held
root, implementing the experimental `filesystem-access/v0` contract.

- Profile status `bootstrapping`: Rust operating (`fsprims-core`,
  `fsprims-root`); TypeScript shipped (`@3leaps/fsprims`, a Node-API binding
  with four platform packages); Go planned, with the root module importable as
  a preview at this tag (graded in the listed cells, no compatibility promise).
- Capability profiles: `containment/v0` only. `no-links/v0` is refused with
  `unsupported_capability`, as is the `no_xdev` request capability.
- Contract pin: crucible `v0.2.11`, `schemas/filesystem-access/v0` tree
  `afb63003f5016e0aa9d57c7c1085d26494c8f005`. The contract is experimental;
  fsprims 0.x may change with it.
- Graded cells: Linux x86_64 and arm64 (glibc), macOS arm64 and Windows
  x86_64, each for Rust, TypeScript (Node 22, Bun, Deno) and the Go preview;
  all pass.

Details: [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md).
