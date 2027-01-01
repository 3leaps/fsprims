# Reviewing public API changes

Run `make api-check` from the repository root. Install the binding tools first
with `npm ci --ignore-scripts` in `bindings/typescript/fsprims`. The individual
targets are `api-rust`, `api-go` and `api-typescript`. The first two run in
`make check`. The native Rust and Go CI matrix also checks the same inventories.
The TypeScript CI job runs the third after installing its locked
dependencies. The Rust and Go consumer fixtures compile with the regular tests.

The initial inventories describe v0.3.0. Each check compares freshly generated
text with a file in `config/api/`. Additions also produce a diff. Review each
change for downstream impact, including the supported platforms and bindings.
If a change is unintentional, fix the source. For an intended API change,
generate a candidate outside the baseline directory, inspect the diff and
include the reviewed update with the source change. For example, from a
POSIX shell run

```sh
candidate=$(mktemp)
python3 -I -B scripts/api/check.py rust --print > "$candidate" &&
  diff -u config/api/rust.txt "$candidate"
```

A diff exits with status 1 when the files differ. After review, copy the
candidate to the corresponding baseline and run the checks again. CI never
refreshes baselines. Use the CI compiler versions when investigating a
formatting difference (Rust 1.88.0, Go 1.26.10 and the npm lockfile).

## Coverage

- Rust uses stable rustdoc on a fresh output tree for both crates. The reference rendering uses Rust 1.88.0. It records
  visible declarations, re-exports, inherent methods, impl headers and auto
  traits. Rendered short names can obscure type origins. Hidden items,
  upstream blanket implementations and values that rustdoc elides are
  outside this comparison. The streaming fixture checks cross-crate type
  identity and selected trait bounds.
- Go uses the current target's exported API for the root package with cgo
  disabled. Struct entries include comparability and whether callers can use
  unkeyed literals. Exported fields retain their ordinal positions and tags.
  The fixture imports that package as a downstream caller.
- TypeScript uses the package entry mapping and emitted declarations,
  including nested declaration files. A strict consumer resolves the
  package by name in an isolated directory. Native execution and the contents
  of the packed tarball have separate tests.

The inventories flag declaration drift. They cannot establish semantic
compatibility, runtime behavior or filesystem guarantees. Keep the contract
vectors independent and run the native test matrix for platform changes.
