# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each cut are in
[docs/releases/](docs/releases/).

---

## v0.2.1

A patch release with no library change: the Rust crates, the TypeScript
binding and the Go module behave as in `v0.2.0`, against the same pinned
contract (crucible `v0.2.23`). `make version-check` now also checks the npm
lockfile.

Details: [docs/releases/v0.2.1.md](docs/releases/v0.2.1.md).

---

## v0.2.0

`no-links/v0` and `walk` in every tree, Go moved to handle-relative resolution
and shipped, and operations refused on filesystem types the policy does not
qualify.

- Profile status `bootstrapping`: Rust operating (`fsprims-core`,
  `fsprims-root`); TypeScript shipped (`@3leaps/fsprims`, five platform
  packages, `win32-arm64-msvc` new); Go shipped
  (`github.com/3leaps/fsprims/root`, 0.2.x compatibility promise).
- Capability profiles: `containment/v0` and `no-links/v0` supported in every
  tree; `walk` offered under both. The `no_xdev` request capability is refused
  with `unsupported_capability`; walk entry identity is not offered.
- **Upgrading:** an operation on a filesystem type the policy does not qualify
  is refused, for example
  `unsupported_capability: resolution and reading are not supported on this filesystem type (filesystem type devfs)`.
  `identity` is now fallible in Rust (`Result<ObjectId>`) and Go
  (`(ObjectId, *Error)`), and throws `unsupported_capability` in TypeScript.
- Contract pin: crucible `v0.2.23`, `schemas/filesystem-access/v0` tree
  `1ec0d9ab1a6da4f3b893a41a29f92b9d014f598e`. The contract is experimental;
  a contract change that needs a breaking API change ships as 0.3.0.
- Graded cells: Linux x86_64 and arm64 (glibc), macOS arm64, Windows x86_64
  and arm64, each for Rust, TypeScript (Node 22, Bun, Deno) and Go; all pass.

Details: [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).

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
