# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each cut are in
[docs/releases/](docs/releases/).

---

## v0.3.0

Rust and Go add the streaming consumer surface: `open_regular`, `lookup`,
`read_dir` metadata mode, and `stat` kind and modification time.

- Profile status `bootstrapping`: Rust operating (`fsprims-core`,
  `fsprims-root`); TypeScript shipped (`@3leaps/fsprims`; `stat` gains kind and
  modification time, the three new operations are `not_claimed`); Go shipped
  (`github.com/3leaps/fsprims/root`, 0.3.x compatibility promise).
- **Upgrading (breaking):** an expected-identity mismatch is refused with
  `policy_denied` / `identity_mismatch` (was `io_error` for `open_root`);
  public structs gain fields (`Stat`, `DirEntry`, `ReadDirOptions`, and Rust
  `CapabilityCell`); Go `Stat` serializes to JSON with the contract field
  names. The `read_dir` `max_entries` ceiling is 131072 (was 65536).
- Observations (`lookup`, entry metadata, modification times) are
  `stable_tree` evidence only, and the new operations are refused whole on
  filesystem types that refuse identity.
- Contract pin: crucible `v0.2.24`, `schemas/filesystem-access/v0` tree
  `ea47d6f20f4dbb078c68ca367bc5e371a2eded45`.
- Graded cells: Linux x86_64 and arm64 (glibc), macOS arm64, Windows x86_64
  and arm64, each for Rust, TypeScript (Node 22, Bun, Deno) and Go; all pass.
  On Windows, three `lookup` cases that rename the ancestor of a held file are
  graded in the logical model, because Windows refuses that rename.

Details: [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).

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
