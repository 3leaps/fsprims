# Conformance

fsprims is graded against the pinned `filesystem-access/v0` declarative recipe
corpus in
[`contract/crucible/schemas/filesystem-access/v0/cases.json`](../contract/crucible/schemas/filesystem-access/v0/cases.json),
through the claim in this directory. The vendored corpus is never edited.

## The claim

This release enforces `containment/v0` and refuses `no-links/v0` with
`unsupported_capability`. [`claims.json`](claims.json) records that and gives
every vendored case exactly one grade:

| Grade | Meaning |
| ----- | ------- |
| `as_vendored` | Run as written; the vendored expectation holds. Every `containment/v0` case; every `open_root`, `stat` and `same_object` case (these operations take no profile); and `no-links/v0` cases refused by name validation, which precedes capability selection. |
| `refused` | A `no-links/v0` path operation: refused with `unsupported_capability`, leaving the tree unchanged. |
| `refused` + `also_under` | Also run with the profile replaced by `containment/v0`, where the vendored expectation does not depend on link policy (bounds, special files, mount boundaries, listing observations, existing-entry rules). |

[`vectors.json`](vectors.json) adds fsprims-authored vectors, in the corpus's
own case shape, with `fsprims-` ids: `no-links/v0` refusals that show
capability selection comes before resolution (a missing name, an escaping
link, a listing of a file, a create with a missing parent) and before mutation,
paired with `containment/v0` controls that reach the later error, plus
lexical refusals that win over capability selection.

`make claims-check` (`scripts/claims-check.py`) checks the claim and the vectors
with the vendored contract interpreter, never with an fsprims tree: the claim pin
matches [`contract/PIN.md`](../contract/PIN.md), every vendored id is graded once
with a grade allowed for its profile and operation, every grade and vector holds
under the interpreter plus refusal of the unclaimed profile, and every
`also_under` re-grade holds under the plain interpreter.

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

- **Contract oracle (Python):** `make contract-oracle` runs
  `contract/crucible/scripts/test-filesystem-access-controls.py` (233 schema
  controls, 12 native Unix availability probes, 62 logical cases, and 56
  mutation witnesses).
- **Rust (`fsprims-root`):** `crates/fsprims-root/tests/conformance.rs`
  (`cargo test -p fsprims-root --test conformance --locked`). A logical model
  grades the vendored corpus as written; the native runner materializes each
  graded case in a temporary directory and checks the claim, the fsprims
  vectors, and the capability report.
- **Go (`github.com/3leaps/fsprims/root`, preview):** `root/root_test.go`
  (`CGO_ENABLED=0 GOWORK=off go test ./root`).
- **TypeScript (`@3leaps/fsprims`):** `bindings/typescript/fsprims/test/conformance.test.cjs`
  under Node, Bun and Deno.

Every native runner asserts that a refusal (other than
`unknown_mutation_outcome`) leaves the materialized tree unchanged, and sets
per-grade floors on the number of cases it executes on each OS.

## Negative Controls

Each runner also drives deliberately broken adapters against the same corpus
fixtures and verifies that they fail:

1. **Prefix-only check (`prefix_only`):** lexical path normalization plus prefix
   check before opening the joined path, which follows escaping symlinks
   (`containment-escape-reentry`).
2. **Check-then-open (`check_then_open`):** `lstat` on the joined path before
   opening, which silently traverses intermediate symbolic links
   (`nolinks-intermediate-link`). With `no-links/v0` unclaimed, the runners
   check there is no silent downgrade: the native adapter refuses the case with
   `unsupported_capability`, while the same recipe under `containment/v0` is
   accepted.
3. **Final-component-only no-follow (`final_component_only_nofollow`):**
   enforcing no-follow only on the leaf component while walking parent
   components normally (`nolinks-intermediate-link`).
4. **Child-root symlink delegation (`child_root_delegate`):** delegating a
   symlink inside a subdirectory to a child root handle (`a/link -> ../b/file`
   in `containment-sibling-link`), which wrongly refuses valid upward-relative
   sibling links inside the top-level root.
