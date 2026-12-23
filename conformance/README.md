# Conformance

fsprims is graded against the pinned `filesystem-access/v0` declarative recipe
corpus in
[`contract/crucible/schemas/filesystem-access/v0/cases.json`](../contract/crucible/schemas/filesystem-access/v0/cases.json),
through the claim in this directory. The vendored corpus is never edited.

This page is the grading record. For what an accepted operation shows a
caller, and what remains the caller's duty, see
[Guarantees and limits](../docs/guarantees-and-limits.md). Nothing is claimed
outside the graded cells listed in the [README](../README.md).

## The claim

This release enforces `containment/v0` and `no-links/v0` in Rust, TypeScript
and Go, and refuses the `no_xdev` request capability with
`unsupported_capability`. It offers `walk` in every tree on the graded cells
(Linux, macOS and Windows; see the README), and does not offer
`write_atomic_exclusive`. Rust and Go also offer `open_regular`, `lookup`, and
`read_dir` with entry metadata (`metadata`) and an
`expected_directory_identity`; TypeScript does not offer them in this release.
Nothing is claimed outside the graded cells: on other
systems the Go tree's portable `os.Root` engine refuses `walk`, `open_regular`,
`lookup` and those `read_dir` requests with
`unsupported_capability` and does not apply the filesystem-type policy. `walk` refuses
with `unsupported_capability`, before enumeration and with no observed path, a
start whose stored spelling cannot be verified with the caller's permissions:
on Unix other than macOS, a start component below an ancestor that can be
searched but not listed, unless it is an ASCII name in a case-exact directory.
That cell needs directory permissions the recipe corpus does not express; it is
graded natively by `crates/fsprims-root/tests/walk_spelling.rs`
(`walk_start_below_a_search_only_ancestor`) and `root/walk_unix_test.go`
(`TestWalkStartBelowASearchOnlyAncestor`): a non-ASCII name is refused, while
ASCII names and the same names below a listable ancestor resolve. On Windows
the stored spelling comes from the held handle's normalized name, which NTFS
and ReFS always report, accepted when that name, opened from the parent
without following a reparse point, is the same file (`FileIdInfo`); the
fallback refusal, for a filesystem that reports
neither a normalized name nor a file id the parent's listing can match, or
whose parent cannot be listed, is not exercised on any graded cell.
[`claims.json`](claims.json) records that and gives every vendored case
exactly one grade:

| Grade | Meaning |
| ----- | ------- |
| `as_vendored` | Run as written; the vendored expectation holds. Every case of an offered operation, under either profile, except those graded `refused`. |
| `refused` | A path operation that requests a capability the claim declares unsupported, where the vendored expectation assumes it is available: `no_xdev`, or a `walk` with `include_identity` (`walk_entry_identity`). Refused with `unsupported_capability`, leaving the tree unchanged. |
| `not_claimed` | A case of an operation this release does not offer (`write_atomic_exclusive`), or, for one tree, of an operation or request feature that tree does not offer: neither modelled nor run by that tree's runner, and nothing is claimed for it there. |

`trees` records a tree whose enforced profiles, offered operations or offered
request features differ from the claim; an entry's grade keyed by that tree's
name replaces `grade` for that tree, and `not_claimed` is that tree's grade
for, and only for, the cases it does not offer. `trees.typescript` records
that TypeScript does not offer `open_regular`, `lookup`, `read_dir` entry
metadata or `expected_directory_identity`, so those 38 cases are
`"typescript": "not_claimed"`. Every tree enforces both profiles and offers
`walk` on the graded cells.

On Windows every runner grades a `no-links/v0` expectation of `link_refused` natively as `reparse_refused`: the
contract refuses every reparse point under `no-links/v0` on Windows, and the
recipe states the portable reason.

[`vectors.json`](vectors.json) adds fsprims-authored vectors, in the corpus's
own case shape, with `fsprims-` ids: `no_xdev` refusals under `no-links/v0`
that show capability selection comes before resolution (a missing name, an
escaping link, a listing of a file, a create with a missing parent) and before
mutation, paired with controls without `no_xdev` that reach the later error,
plus lexical refusals that win over capability selection.

`make claims-check` (`scripts/claims-check.py`) checks the claim and the vectors
with the vendored contract interpreter, never with an fsprims tree: the claim pin
matches [`contract/PIN.md`](../contract/PIN.md), every vendored id is graded once
with a grade allowed for its operation and request, and every grade and vector
holds under the interpreter plus refusal of the unsupported `no_xdev` and
`walk_entry_identity` capabilities.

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
  `cross_device`, `hop_limit`, `identity_mismatch`), never by host error text
  or path.

## Conformance Runners

- **Contract oracle (Python):** `make contract-oracle` runs
  `contract/crucible/scripts/test-filesystem-access-controls.py` (430 schema
  controls, 16 native Unix availability probes, 168 logical cases, and 204
  mutation witnesses).
- **Rust (`fsprims-root`):** `crates/fsprims-root/tests/conformance.rs`
  (`cargo test -p fsprims-root --test conformance --locked`).
- **Go (`github.com/3leaps/fsprims/root`):** `root/root_test.go`
  (`CGO_ENABLED=0 GOWORK=off go test ./root`).
- **TypeScript (`@3leaps/fsprims`):** `bindings/typescript/fsprims/test/conformance.test.cjs`
  under Node, Bun and Deno.

Each runner grades the vendored corpus of the offered operations as written
with a logical model, then grades natively every claimed job (one per claimed
vendored case, as `<grade>/<case id>`) and every fsprims vector.

### Native grading

A native job is materialized in a fresh temporary directory: the root at
`<work>/root`, outside-root nodes under `<work>`, and a `mount_boundary` as a
plain directory. A regular file with a stated `byte_length` holds that many
`x` bytes. Any other regular file holds a non-empty text unique to its path:
no expectation depends on its length, and each runner checks that every case
that bounds or reports a length states `byte_length` for its files. Every
executed job calls the implementation; no runner counts an outcome it
synthesized.

After the operation, the grader checks:

- **Outcome:** outcome, category, reason, `byte_length`, `mutation` and
  `same_object` against the expectation, and `entries` order-insensitively
  (read order is unspecified, F4). For `walk`, the entries are compared as a
  multiset of `(observed_path, kind, depth, descent)` together with
  `depth_pruned`. A refusal's `observed_path` must match when the expectation
  states one and must be absent for `bound_exceeded` and
  `unsupported_capability`.
- **Object reached:** for an accepted path operation or `open_root`, the
  object is the one at `<root>/<expected resolved_path>`, checked without
  fsprims. The independent identity of an object is its `lstat` device and
  inode on Unix. On Windows, Go and Rust read `FileIdInfo` (volume serial and
  the full `FILE_ID_128`) from an attribute-only `CreateFileW` open with
  `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, which observes
  a link as itself:
  - `open_read`: the returned bytes equal an independent read of that path.
    The returned handle's identity equals the path's independent identity in
    Go and Rust on every OS, and in TypeScript on Unix. Go also checks
    `os.SameFile` between the handle and the path on every OS. On Windows,
    TypeScript compares `fs.statSync(path, {bigint: true}).ino` with the low
    64 bits of the `FILE_ID_128`.
  - `open_regular` and `lookup`: the identity is the path's, and
    `parent_identity` is the identity of the path's parent directory, in Go
    and Rust on every OS.
  - `read_dir`: the entries equal an independent listing of the path (names
    and `lstat` kinds), order-insensitively, even when the expectation states
    no `entries`. With entry metadata, each entry's identity and the
    `directory_identity` equal the independent identities, in Go and Rust on
    every OS.
  - `walk`: the rows equal an independent walk of the path that follows no
    link (names, `lstat` kinds, depths and descent), order-insensitively.
  - `create_exclusive`: the snapshot shows exactly one new empty regular file
    at the path. The handle's identity is the path's on Unix in all three
    runners, and on Windows in Go, Rust and TypeScript (`ino`).
  - `open_root`: the root's identity is the bound path's on every OS.
- **Held handles:** an accepted `stat` returns the held handle's identity,
  which must equal an independent stat of the materialized object bound to
  that handle (in all runners on every OS). Go also checks
  `os.SameFile` on every OS. The vendored symbolic identity must be the object
  bound to that handle. It also reports kind, mtime and, for a regular file
  only, `byte_length`. A handle with stated directory metadata is bound to a
  held directory. Each runner sets the mtime stated for the handle on the
  materialized object and checks the reported mtime against an independent
  stat of it; Go and TypeScript check kind and `byte_length` that way too.
  TypeScript sets the time through Node, which keeps milliseconds, so it
  compares the stated mtime literally only where the host holds it
  (`stat-mtime-pre-epoch-floor` is graded at its millisecond floor, still
  before 1970). An accepted `same_object` must agree with an
  independent comparison of the two bound objects: `os.SameFile` in Go,
  device and inode from `lstat` in TypeScript and in Rust on Unix, and the
  independent `FileIdInfo` in Rust on Windows. Go and TypeScript pass a closed `HeldFile` for the
  reference in `same-object-reopened-refused` that is not live.
- **Snapshot:** a snapshot of the whole work directory is taken before and
  after every native operation. It records each relative path, the root and
  outside-root nodes alike, with its kind, size, full contents for regular
  files, and link target. Reads, listings, `open_root`, `stat`,
  `same_object`, and every refusal except `unknown_mutation_outcome` leave it
  unchanged. An accepted create adds exactly one empty regular file at the
  resolved path and changes nothing else.

### Native skips

Each runner asserts that the jobs it does not execute natively are exactly
the set below for its OS, each with its reason, and that every other job
executed. Go counts a job only when its subtest ran without skipping. When
`-run` selects subtests or `-skip` is set, Go asserts only the skip set.

| Job | Reason | darwin | linux | windows |
| --- | ------ | ------ | ----- | ------- |
| `as_vendored/create-unknown-mutation` | no post-create fault injection seam is reachable from integration tests (Go arms one from its in-package test build) | Rust, TypeScript | Rust, TypeScript | Rust, TypeScript |
| `as_vendored/malformed-link-target` | a symbolic link target cannot contain NUL | all | all | all |
| `as_vendored/root-unmapped-reference`, `as_vendored/root-unmapped-no-xdev`, `as_vendored/root-unmapped-concurrent` | `open_root` takes a path, and resolving a `root_ref` binding is the caller's job, so an unmapped reference has no native form | all | all | all |
| `as_vendored/same-object-reopened-refused` | a Rust `HeldFile` closes only when it is dropped or consumed, so a closed handle cannot be passed | Rust | Rust | Rust |
| `as_vendored/fifo-root`, `as_vendored/fifo-leaf-containment`, `as_vendored/fifo-component`, `as_vendored/read-dir-observes-fifo`, `as_vendored/walk-observes-fifo` | Windows has no FIFOs | | | all |
| `as_vendored/open-handle-fifo-refused`, `as_vendored/lookup-final-fifo-observed-as-other` | Windows has no FIFOs | | | Go, Rust |
| `as_vendored/lookup-parent-swap-hardlink-detected`, `as_vendored/lookup-parent-renamed-old-name-not-found`, `as_vendored/lookup-parent-renamed-new-name-reports-parent` | Windows refuses to rename a directory while a file under it is open, whatever the share mode, so the `pre_open` handle cannot be held across the rename of its ancestor. The runner first attempts that rename while holding the handle: it skips the case only when the host refuses with access denied, and runs it natively otherwise. The case is still graded in the logical model | | | Go, Rust |
| `as_vendored/fs-type-root-unrecognized-refuses-open-read`, `as_vendored/fs-type-identity-refused-stat`, `as_vendored/fs-type-create-refused-preserves-tree`, `as_vendored/fs-type-walk-traversed-mount-refuses-whole-walk`, `as_vendored/fs-type-plain-walk-across-identity-refused-mount`, `as_vendored/fs-type-expected-identity-open-root-refused`, `as_vendored/fs-type-create-in-refused-mount-preserves-tree`, `as_vendored/walk-identity-traversed-mount-refuses-whole-walk` | a filesystem-type refusal needs a filesystem of that type; the fsprims-root `fstype_policy` tests and the filesystem-type fault-seam unit tests cover it natively | all | all | all |
| `as_vendored/open-regular-fs-type-stat-refused`, `as_vendored/open-regular-stat-refused-precedes-leaf-probe`, `as_vendored/open-regular-submount-overrides-root-refusal`, `as_vendored/read-dir-metadata-mount-stat-refused` | the same filesystem-type reason | Go, Rust | Go, Rust | Go, Rust |
| `as_vendored/walk-identity-unsupported-refuses-whole-walk`, `refused/walk-identity-opt-in-nested`, `refused/walk-identity-cross-mount-reports-mounted-root`, `as_vendored/walk-identity-unsupported-on-identity-complete-tree`, `refused/walk-identity-supported-on-identity-complete-tree`, `as_vendored/walk-identity-unsupported-precedes-missing-start`, `refused/walk-identity-pruned-mount-no-xdev-refused` | the API offers no walk entry identity, so no native request can ask for it | all | all | all |
| `as_vendored/walk-dir-replaced-by-link` | replacing a directory between its observation and its descent needs a hook inside `walk`; the unit tests `walk_descent_into_replaced_directory_is_refused` (Rust) and `TestWalkDescentIntoReplacedDirectoryIsRefused` (Go) cover it | all | all | all |
| `as_vendored/root-expected-identity-observation-unavailable` | a local directory always exposes its handle identity, so an absent observed identity is a logical-evaluator control; Go covers it natively through the filesystem-type seam (`TestIdentityUnavailableIsNotAMismatch`) | all | all | all |
| `as_vendored/read-dir-expected-identity-observation-unavailable` | the same absent-identity reason | Go, Rust | Go, Rust | Go, Rust |
| `as_vendored/read-dir-metadata-unsupported-refuses-whole-listing` | the case models an adapter that does not offer `read_dir` entry metadata, which Go and Rust offer on the graded cells, so its refusal is a logical-evaluator control | Go, Rust | Go, Rust | Go, Rust |

Rust and Go have 138 claim jobs, and TypeScript 100: the 38 cases TypeScript
does not offer are not its jobs. On darwin and linux, Go executes 111 of 138,
Rust 109 of 138, and TypeScript 78 of 100. On windows, Go executes 101, Rust
99, and TypeScript 73.
Every fsprims vector executes on every OS. Jobs that request `no_xdev`, and
recipes with a `mount_boundary` but no filesystem-type runtime or
`include_identity`, run natively; `no_xdev` is refused with
`unsupported_capability`.

## Negative Controls

Each runner sends deliberately broken adapters through the same native grader
as fsprims, on a job that fsprims passes. The grader must fail each adapter at
the named check:

| Adapter | Behaviour | Job | Caught by | Runners |
| ------- | --------- | --- | --------- | ------- |
| `follow_links_walk` | gets the start from fsprims, then walks below it following links | `as_vendored/walk-observes-link-loop` | entries | all |
| `prefix_only` | normalizes the joined path lexically, checks the root prefix, then opens the path (following links) | `as_vendored/containment-escape-reentry` | outcome | all |
| `check_then_open` | `lstat`s the joined path, then opens it, so intermediate links are traversed | `as_vendored/nolinks-intermediate-link` | outcome | all |
| `final_component_only_nofollow` | opens the parent directory normally and refuses a link only at the final component | `as_vendored/nolinks-intermediate-link` | outcome | Go |
| `child_root_delegate` | opens a held root on the first component and delegates the rest to it, refusing the upward sibling link | `as_vendored/containment-sibling-link` | outcome | all |
| `lexical_clean` | normalizes the name (`path.Clean`, `path.posix.normalize`, or an equivalent) before calling fsprims, so `a/link/..` becomes `a` | `as_vendored/containment-link-dotdot` | resolved_path | all |
| `truncate_existing_leaf` | truncates an existing regular-file leaf, then calls fsprims, which reports `already_exists` | `as_vendored/create-existing-file-containment`, `as_vendored/create-existing-file-nolinks` | snapshot | all |
| `overwrite_existing_leaf` | overwrites an existing leaf with as many other bytes, then calls fsprims | `as_vendored/create-existing-file-containment`, `as_vendored/create-existing-file-nolinks` | snapshot | all |
| `wrong_lookup_identity` | reports a `lookup` identity that names no fixture object | `as_vendored/lookup-directory-no-byte-length` | identity (Go), resolved_path (Rust) | Go, Rust |
| `wrong_lookup_parent_identity` | reports a wrong `lookup` `parent_identity` | `as_vendored/lookup-directory-no-byte-length` | parent_identity | Go, Rust |
| `wrong_entry_identity` | reports a wrong identity on every metadata `read_dir` entry | `as_vendored/read-dir-metadata-entries-and-symlink` | identity (Go), entry_metadata (Rust) | Go, Rust |
| `wrong_directory_identity` | reports a wrong `directory_identity` | `as_vendored/read-dir-metadata-empty-carries-directory-identity` | directory_identity | Go, Rust |
| `wrong_open_regular_parent_identity` | reports a wrong `open_regular` `parent_identity` | `as_vendored/open-regular-nested-parent-identity` | parent_identity | Go, Rust |

Each runner also checks that there is no silent downgrade. The exported API
refuses `nolinks-intermediate-link` under `no-links/v0` with `link_refused`
(`reparse_refused` on Windows). The same recipe under `containment/v0` is
accepted and reaches `a/b/file`.
