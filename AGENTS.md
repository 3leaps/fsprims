# fsprims: AI agent guide

## Read first

1. This file.
2. Local guidance when present (untracked; machine-local only).
3. `README.md` for the product.
4. `docs/decisions/README.md` for decisions, proposed and accepted.
5. `conformance/README.md` and `contract/README.md` before changing behaviour.

fsprims is a **prims** library (Profile B): Rust and pure-Go implementations
under one contract, with TypeScript (napi-rs) and Python (PyO3) bindings built
from the Rust tree.

## Current phase

Bootstrapping (`profile_status: bootstrapping` in `.fulmen/repo.yaml`). Rust is
the operating tree, and the TypeScript binding ships from it. The Go tree is
planned, with an importable preview. Python is planned. Rust and TypeScript
enforce `containment/v0` and `no-links/v0`; Go enforces `containment/v0` only
and refuses `no-links/v0` with `unsupported_capability`. Every tree refuses the
`no_xdev` capability with `unsupported_capability`.
All three runners grade the claim in `conformance/`; the graded cells are
listed in the README.

- A change to what fsprims enforces changes `conformance/claims.json`,
  `SUPPORTED_PROFILES`, `SupportedProfiles()` and the README together, and
  `make claims-check` must pass.

- Vector expectations are authored as data from the contract, never
  snapshotted from an implementation. Never change an expectation solely to
  make an implementation pass.
- Policy is enforced at the operation, on the objects visited. Do not add a
  check-a-path-then-reopen-it code path.
- `fsprims-core` forbids `unsafe`. Any `unsafe` in `fsprims-root` is scoped to a
  single system call with a `// SAFETY:` comment.
- Errors never carry host paths or caller-supplied names.
- fsprims is a leaf: no dependency on another prim or on rsfulmen
  (`scripts/deps-check.sh`). The Go tree stays cgo-free and uses the standard
  library and `golang.org/x/sys` only.
- Proposed decision records remain proposed until maintainers accept them.

## Operating model

| Aspect | Setting |
| ------ | ------- |
| Mode | Supervised (a human reviews before merge) |
| Classification | code-substantive |
| Default role | devlead |

## Public content

Follow the 3 Leaps OSS
[Sensitive Local Data Policy](https://github.com/3leaps/oss-policies/blob/main/SENSITIVE-LOCAL-DATA.md).
Private inputs, planning, identifiers and operating notes stay outside the
working tree, including ignored paths; `.gitignore` is a convenience filter,
not a security boundary. Use synthetic examples. Treat commit messages,
branches and PR text as permanent public content.

## Checks

Run `make check` before proposing a change. It runs `cargo fmt --check`,
`cargo clippy -D warnings`, the Rust tests, the Go build and vet with
`CGO_ENABLED=0`, the leaf-dependency guard and `cargo deny`. Do not claim
tests, platforms or package releases that were not executed.

Use the public attribution footer on commits and PR bodies:

```text
Role: <role-slug>
Co-authored-by: <model> <noreply@3leaps.net>
Committer-of-Record: @3leapsdave
```
