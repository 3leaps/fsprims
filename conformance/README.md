# Conformance

Every fsprims implementation (Rust, Go, and the TypeScript Node-API binding) is
graded against the pinned `filesystem-access/v0` declarative recipe corpus in
[`contract/crucible/schemas/filesystem-access/v0/cases.json`](../contract/crucible/schemas/filesystem-access/v0/cases.json).

## Rules

- A vector is a **recipe**: it builds a synthetic directory tree (directories,
  regular files, symbolic links, FIFOs, and mount boundaries, including links
  that point outside the root), opens a root or exercises a relative path under
  a named profile, performs one operation, and states the expected outcome as
  data (accepted fields or error category and policy reason).
- Expectations are **authored from the contract**, never snapshotted from an
  implementation's output. An implementation that disagrees with a vector is
  wrong until the contract says otherwise.
- Vectors name profiles by their stable identifiers (`containment/v0`,
  `no-links/v0`) and outcomes by error category (`invalid_name`,
  `policy_denied`, `unsupported_capability`, `not_found`, `already_exists`,
  `wrong_type`, `bound_exceeded`, `io_error`, `unknown_mutation_outcome`) and
  policy reason (`escape`, `link_refused`, `reparse_refused`, `special_file`,
  `cross_device`, `hop_limit`), never by host error text or path.

## Conformance Runners

Each language tree executes both the full 62-case logical recipe corpus and
native temporary-directory materialization for all host-expressible cases:

- **Contract oracle (Python):** `make contract-oracle` runs
  `contract/crucible/scripts/test-filesystem-access-controls.py` (233 schema
  controls, 12 native Unix availability probes, 62 logical cases, and 56
  mutation witnesses).
- **Rust (`fsprims-root`):** `crates/fsprims-root/tests/conformance.rs` (`cargo test -p fsprims-root --test conformance --locked`).
- **Go (`github.com/3leaps/fsprims/root`):** `root/root_test.go` (`CGO_ENABLED=0 GOWORK=off go test ./root`).
- **TypeScript (`@3leaps/fsprims`):** `bindings/typescript/fsprims/test/conformance.test.cjs` (verified across Node, Bun, and Deno).

## Negative Controls

Each runner also drives deliberately broken adapters against the same corpus
fixtures and verifies that they fail:

1. **Prefix-only check (`prefix_only`):** lexical path normalization plus prefix
   check before opening the joined path, which follows escaping symlinks
   (`containment-escape-reentry`).
2. **Check-then-open (`check_then_open`):** `lstat` on the joined path before
   opening, which silently traverses intermediate symbolic links
   (`nolinks-intermediate-link`).
3. **Final-component-only no-follow (`final_component_only_nofollow`):**
   enforcing no-follow only on the leaf component while walking parent
   components normally (`nolinks-intermediate-link`).
4. **Child-root symlink delegation (`child_root_delegate`):** delegating a
   symlink inside a subdirectory to a child root handle (`a/link -> ../b/file`
   in `containment-sibling-link`), which wrongly refuses valid upward-relative
   sibling links inside the top-level root.
