---
title: "Portable Filesystem Access Contract"
description: "Root-relative name admission, held-object access profiles and bounded qualification claims"
category: "standards"
status: "draft"
version: "0.0.0"
lastUpdated: "2026-12-18"
maintainer: "core-standards"
reviewers: ["architecture", "security", "development"]
approvers: ["lead-maintainer"]
tags: ["filesystem", "handles", "containment", "contract"]
content_license: "CC0"
---

# Portable Filesystem Access Contract

## Status and scope

`filesystem-access/v0` is a proposed, experimental vocabulary and conformance
corpus for access relative to a held directory object. The
[schema bundle](../../schemas/filesystem-access/v0/README.md) and
[ADR-0020](../decisions/ADR-0020-filesystem-access-contract.md) accompany this
standard. MUST, MUST NOT and MAY state requirements of the candidate contract.
Adopters pin an exact revision; v0 can change before stabilization.

The operations are root acquisition, bounded regular-file read, opening a held
regular-file handle without reading (with caller-owned read byte bounds),
root-relative no-follow leaf observation, exclusive
regular-file creation, bounded write-then-publish without replacement, bounded
non-recursive directory listing, bounded no-follow recursive directory walking,
and metadata or identity inspection of held objects. Replacement, deletion,
in-place update, append, locks, streaming writes, storage transactions,
link-following walks, filtering/globbing, and authorization policy are outside
this contract. Acquiring a root requires caller authority; a conforming name or
capability report grants no authority.

Schema validation checks structure. The logical evaluator checks authored recipe
expectations. Neither proves native filesystem enforcement, race resistance or
production suitability. Native capability availability and adversarial operation
qualification are separate evidence. The standalone checks are verification tools,
not consumer-linked filesystem implementations, under
[PDR-0006](../decisions/PDR-0006-shipping-charter.md).

## F1 — Names and lexical admission

Caller names are Unicode scalar strings encoded as UTF-8. Implementations MUST
reject invalid UTF-8 and unpaired surrogates without replacement decoding. `/` is
the only separator on every platform. A dedicated admitted-name definition lives
in this family; the general foundation `relativePath` type is not a runtime
containment guarantee.

The following yield `invalid_name` before traversal:

- Empty names, NUL, backslash, leading or trailing `/`, and empty segments.
- Drive, UNC and device prefixes, including drive-relative `C:foo`.
- Reserved Windows device names in any segment, case-insensitively: `CON`,
  `PRN`, `AUX`, `NUL`, `COM1`–`COM9` and `LPT1`–`LPT9`, including extensions
  and trailing spaces or dots. Implementations also refuse the Windows
  superscript-digit device aliases.
- Colon in any segment (including alternate data stream syntax), and a segment
  ending in a space or dot, except the exact `.` and `..` tokens admitted below.
  These conservative portable restrictions prevent platform aliasing; refusal
  does not normalize the caller's name.

Under `no-links/v0`, both `.` and `..` segments yield `invalid_name`. Under
`containment/v0`, `.` denotes the current held directory and `..` is a physical
parent step subject to F3. For reserved-device recognition, strip trailing ASCII spaces and dots from a
segment, take the stem before its first dot, strip trailing ASCII spaces from
that stem, and compare ASCII case-insensitively to the reserved set. This check
also covers the superscript digits ¹, ² and ³ in COM/LPT aliases.
Neither Unicode normalization nor case folding may be
applied to accepted names. Filesystem case and normalization behavior belongs to
the OS directory object. Exact caller spelling remains available for interpretation;
case-insensitive device-name recognition is a refusal check only.

Implementations MUST NOT lexically collapse `..` or pre-canonicalize a request.
For example, `a/../file` must visit `a`; an escaping link there must be refused
before `file` can be opened. A name that is lexically admitted is still subject
to profile, capability, type and bound checks.

Raw request and recipe fields can carry invalid names so implementations can
report `invalid_name`. The admitted-name definition is for the result of lexical
admission, not a requirement to discard negative test cases before evaluation.

## F2 — Trusted root acquisition

`open_root` is a separate trusted admission step. The caller supplies a host
location through a local adapter; portable requests identify that admission by an
opaque reference, not an absolute host path. Data-path profiles start at the
resulting held root directory object. Ancestor components of the trusted host
location are outside the data-path guarantee. Callers needing stronger acquisition
policy must enforce it at admission.

Acquisition MUST refuse a root-leaf symlink by default (`policy_denied` /
`link_refused`); Windows reparse points are refused with `reparse_refused`.
A caller intentionally admitting a symlinked root must resolve and authorize it
explicitly before this operation. There is no implicit follow fallback.

Directory-only, no-follow admission MUST be applied by the open itself, before
post-open metadata checks. On Unix the baseline sequence is
`open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, followed by
`fstat` on the returned descriptor. Each intermediate directory uses the same
constraints relative to a held parent. A platform-specific search-only directory
handle is permitted only with equivalent directory and no-follow enforcement and
its own operation qualification.

On Windows, the directory sequence uses `NtCreateFile` with
`FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT`, a non-inheritable handle and
parent-relative names for intermediate steps. The opened handle's type and
reparse tag are inspected before use. `FILE_FLAG_BACKUP_SEMANTICS` on a Win32 open
alone does not impose this pre-open directory constraint. Backend evidence must
name the actual API and sequence.

Opening with plain `O_RDONLY` and testing `fstat` afterward is forbidden: a FIFO
substituted at the name can block before inspection. A FIFO, socket, device or
ordinary file at a root or intermediate directory position MUST be refused
promptly as `wrong_type` or `policy_denied` / `special_file`. A backend must distinguish a link from another non-directory using a qualified
non-follow sequence before reporting a link-specific reason. An ambiguous native
open failure, such as `ENOTDIR` from a directory-only no-follow open, may be
reported conservatively as `wrong_type`; it does not prove which guard fired.
Synthetic stable recipes with known link identity use `link_refused`. Resource
cleanup closes every acquired handle on refusal. Native qualification includes timed
FIFO-at-root and FIFO-at-intermediate-component controls; a schema or simulated
FIFO refusal is not that evidence.

If the caller provides an expected pre-open object identity, compare it to the
identity obtained from the opened handle, never to a second path lookup. If the
opened handle's identity cannot be obtained because the identity mechanism or
filesystem is unsupported, close the handle and refuse admission with
`unsupported_capability` (preserving genuine native I/O faults as `io_error`),
never admitting the handle and never reporting `identity_mismatch`. A
mismatch between the obtained handle identity and the expected identity closes
the handle and refuses admission (`policy_denied` / `identity_mismatch`). A
cached numeric identity by itself cannot prove continuity across a period with
no retained handle (F6).

## F3 — Resolution profiles

### `containment/v0`

Resolution starts at the held root. Every visited directory object and every
expanded link target MUST stay inside that root at the cell's declared membership
observation point. Relative symlinks are expanded component by component from the
held directory containing the link. A `..` step checks both the current directory
and its physical parent against the held root; stepping above the root fails
immediately with `policy_denied` / `escape`. Absolute targets are refused.
Leaving the root and later re-entering is always an escape.

For each recognized symlink, check and consume its expansion budget before
interpreting the target (an exhausted budget yields `hop_limit` even if the
unread target would be malformed). Decode target bytes without replacement;
malformed encoding or NUL yields `invalid_name`. A rooted POSIX, drive, UNC or
device target yields `policy_denied` / `escape`, before portable separator
checks. Otherwise require F1's relative component grammar, allowing exact `.`
and `..` for physical resolution. Empty targets/components, trailing `/`,
backslash, colon and portable alias violations yield `invalid_name`.
The same target interpretation applies to final links for reads and directory
listing. `stat` operates on a held handle and never follows a newly supplied name;
`lookup` resolves intermediate components under the requested profile and
observes, without following, the final component of a newly supplied name.

An upward-relative sibling link is valid: from `a/link -> ../b/file`, the walk
visits `a`, then the root, then `b/file`. For `a/link -> sub/dir`, the name
`a/link/..` visits `a/sub/dir` and its physical parent `a/sub`; it does not return
to `a` by lexical cancellation. Directory requirements apply before later
components: `file/..` cannot skip opening a non-directory.

Symlink expansion has a configurable positive hop budget, default and maximum 40. Attempting the next expansion after that budget yields `policy_denied` /
`hop_limit`. Resolution does not reset the budget for nested targets.

On Windows, relative `IO_REPARSE_TAG_SYMLINK` targets may be followed under these
rules on the admitted volume. Junctions (`IO_REPARSE_TAG_MOUNT_POINT`), absolute
symlinks and unqualified reparse tags are refused; an implementation must never
let an unrecognized tag silently select a different resolution mechanism.

### `no-links/v0`

Every intermediate component is opened as a directory relative to a held parent,
with true no-follow enforcement on that open. The final component is opened
without following links and checked against the requested type. Path-based
`lstat` followed by a normal open is insufficient. Linux kernel enforcement may
use `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`; manual backends use qualified
per-component directory-only no-follow opens. Optional `no_xdev` is separate.

On Windows every reparse point is refused (`policy_denied` / `reparse_refused`),
including cloud and virtualization tags. v0 defines no reparse-tag allowlist.
On Unix encountered links yield `policy_denied` / `link_refused`. This link and
reparse refusal applies equally to the final component of `lookup` under
`no-links/v0` so strict-profile callers never receive an accepted result on a
link. Exclusive
create's existing-final-entry rule takes precedence as specified in F4.

Neither profile proves file-content provenance, confidentiality against another
writer, hardlink isolation, absence of mount aliases, or an authorization decision.
An in-root hardlink can refer to data also named elsewhere. Additional hardlink,
mode and filesystem policies require explicitly qualified extensions.

## F4 — Operations, bounds and result semantics

| Operation                | Required semantics                                                                                                                                                                                       |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `open_root`              | Trusted acquisition under F2; return a held directory reference.                                                                                                                                         |
| `open_read`              | Resolve under the requested profile; open a regular file, enforce `max_bytes` on bytes actually read, and refuse overflow with `bound_exceeded`.                                                         |
| `open_regular`           | Resolve under the requested profile; open a regular file under the `open_read` leaf sequence and return a held handle with its metadata and open-time parent identity before any byte is read.           |
| `lookup`                 | Resolve the parent of `name` under the requested profile from the held root; observe the final component without following it (refusing final links under `no-links/v0`); report metadata and parent ID. |
| `create_exclusive`       | Resolve an existing parent under the profile; create a regular file only if the final entry is absent. No automatic parent creation.                                                                     |
| `write_atomic_exclusive` | Resolve an existing parent under the profile; write one bounded in-memory buffer to a same-parent temporary object and publish under the final name only if absent.                                      |
| `read_dir`               | Resolve one directory; observe its immediate entries, bounded by `max_entries`, with optional per-entry metadata and expected-directory identity check; no recursion.                                    |
| `walk`                   | Resolve one start directory under the requested profile, then descend handle-relative and no-follow, bounded by `max_entries` and `max_depth`.                                                           |
| `stat`                   | Inspect a currently held handle, with its lifetime generation; report kind, identity, `mtime`, and (for regular files) byte length; never re-lookup a name.                                              |
| `same_object`            | Compare raw object identities of currently held handles under F6.                                                                                                                                        |

The JSON request/result vocabulary describes operation metadata and outcomes.
It is not an RPC transport or a file-content encoding. Adapters deliver read
bytes through their local API and bind the reported byte length to those bytes.
Opaque root and handle references are meaningful only in the implementation's
live local reference table; accepting their string shape does not authorize
access or make them transferable capabilities.

`open_read` MUST refuse directories (`wrong_type`) and special objects
(`policy_denied` / `special_file`, or `wrong_type`) before a blocking read.
A Unix leaf-open sequence includes `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then
`fstat` verifies regular-file type before non-blocking mode is cleared. Failure to clear that mode closes the
handle and refuses the read with `io_error`. Relative
links permitted by containment are resolved first. Windows uses a qualified
handle-relative non-directory no-follow sequence plus reparse and device/type
checks. A pre-read size stat alone cannot enforce `max_bytes` if the file grows;
read at most the permitted bytes plus a bounded overflow observation. Refusal
MUST NOT be returned as a successful truncated read.

`open_regular` MUST resolve, refuse, and open a regular file exactly as
`open_read` does up to and including clearing non-blocking mode: directories
yield `wrong_type`; special objects yield `policy_denied` / `special_file` or
`wrong_type` before any blocking operation; the Unix leaf sequence uses
`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies regular-file type via `fstat`,
and clears non-blocking mode (closing the handle and refusing with `io_error` if
clearing fails), while Windows uses the qualified handle-relative non-directory
no-follow sequence with reparse and device/type checks. `open_regular` MUST NOT
read file content and takes no byte bound in the request. The accepted result
carries `handle`, `lifetime_generation`, and the opened handle's metadata
(`identity`, `byte_length`, and `mtime` queried from that opened handle) plus
`parent_identity`: the identity of the held directory handle relative to which
the final regular-file component was opened (under `containment/v0`, the
directory holding the resolved target rather than a directory holding an
expanded link; for a direct child of the root, the held root handle's identity).
`parent_identity` is an observation as of open (F6) and does not track later
renames. Byte bounds on subsequent reads through the returned handle belong to
the caller; adapters MUST NOT describe reads through an `open_regular` handle as
bounded by this contract. Because acquiring both `parent_identity` and the leaf
handle spans parent and leaf objects, `open_regular` capability cells qualify at
`observation_point: "final_open"` under `stable_tree` and `manual_stepwise`
only. `open_read` is
unchanged.

For `create_exclusive`, acquire the parent under the profile and perform the final
open with `O_CREAT | O_EXCL | O_NOFOLLOW` or the platform equivalent
(`NtCreateFile` with `FILE_CREATE | FILE_OPEN_REPARSE_POINT` on Windows).
Under **both** profiles any existing final entry, including a dangling link,
yields `already_exists`. Do not follow it, create its target, truncate it, or
mutate another existing entry. Bounds and unsupported requested guarantees are
checked before mutation. A failure that cannot establish whether a mutation
occurred yields `unknown_mutation_outcome`; automatic blind retry is forbidden. Native qualification injects a failure
after a create may have happened and checks this outcome.
Exclusive creation promises neither durability nor transactional rollback.

For `write_atomic_exclusive`, the caller supplies one bounded in-memory byte
buffer through the local API alongside mandatory `max_bytes` (`0..67108864`,
64 MiB inclusive; empty buffer `0` bytes allowed), exact `content_length`,
optional `content_digest` (`sha256:...`), and optional `durability`
(`sync_data`, `sync_parent`). Before any mutation, the adapter MUST verify shape, lexical admission,
capability and durability support (`unsupported_capability` if the no-replace
publish primitive or a requested durability sync is unavailable; no fallback to
check-then-rename), exact equality between `content_length` and the actual
buffer length (`io_error` on mismatch), exact SHA-256 equality between
`content_digest` (when provided) and the actual buffer bytes (`io_error` on
mismatch), and `content_length <= max_bytes` (`bound_exceeded` on overflow).

Parent resolution follows the exact same F1/F3 rules as `create_exclusive`:
resolve the existing parent once under the requested profile with no automatic
parent creation, and never follow the final entry. The temporary object and the
final name MUST reside in that same held parent directory by construction —
cross-device staging or copy-across-mount fallbacks do not qualify. Where the
platform qualifies an unnamed temporary object that can be linked into the held
parent without replacement, adapters SHOULD prefer it; otherwise the adapter
chooses and exclusively creates (`O_CREAT | O_EXCL | O_NOFOLLOW` or Windows
equivalent) a collision-resistant sibling relative to the held parent without
following links or replacing/adopting an existing name. A named temporary
candidate MUST be distinct from the requested final leaf and from any spelling
equivalent to it under the qualified parent filesystem's lookup rules (for
example case-insensitive aliases); if a candidate name already exists, the
adapter MUST NOT follow or alter it and MUST either reselect a fresh candidate
or refuse (`io_error`). Any documented diagnostic prefix on a named temporary
sibling confers no ownership and MUST NEVER be hidden by `read_dir` or `walk`.

While staging, prefer restrictive permissions where feasible; before
publication, establish the intended final regular-file permissions under native
creation semantics — on Unix `0666` subject to the process umask without
mutating process umask (creating the temporary object directly with `0666`
subject to the process umask is permitted where restrictive staging would
require unportably reading or changing the process umask), and on Windows the
ordinary inherited/default security descriptor for new regular files under that
parent. No partial content may ever be observable under the final name by any
reader of the same root.

Publication MUST enforce fail-if-exists atomically within the platform
primitive (for example `linkat` without replacement, `renameatx_np` with
`RENAME_EXCL`, `renameat2` with `RENAME_NOREPLACE`, or Windows
`NtSetInformationFile` link creation without replacement). Under **both**
profiles, if the final name exists at publish time — including as a regular
file, directory, symlink, or dangling symlink — the result MUST be
`already_exists` and the existing entry MUST remain untouched. A check followed
by a replacing rename does not qualify.

Durability is a requested guarantee, not a default claim. Without
`durability.sync_data: true` or `durability.sync_parent: true`, a successful
publish promises visibility only (`durability_achieved` records both flags
truthfully). A failure of requested `sync_data` before publish refuses the
operation (`io_error`) without publishing by this attempt (even if a concurrent
writer created the final name). If publication is known to have succeeded and a
requested post-publish `sync_parent` fails, the adapter MUST return an accepted
result with `publish_status: "published_durability_unmet"` and
`durability_achieved.parent_synced: false`, recording `temporary_cleanup`
independently.

During ordinary completion and pre-publication failure, the adapter attempts
safe cleanup of any named temporary entry. If publication is known to have
succeeded and only temporary-name removal failed, the adapter MUST return an
accepted result with `publish_status: "published_cleanup_failed"` and
`temporary_cleanup: "leftover"` (naming the leftover's observed in-root
component array in `leftover_path`, separate from the final name) or `"unknown"`
— never reporting a completed publish as a failed write that could invite blind
retry onto an existing name. On pre-publish refusal, report what is known about
the temporary object via `temporary_state` (and `leftover_path` when
`"leftover"`). If whether publication happened cannot be established, return
`unknown_mutation_outcome` with no blind retry. Post-crash cleanup of leftovers
belongs to separately authorized caller or operator tooling; this contract adds
no delete operation and no startup sweep.

On every known publication (`complete`, `published_cleanup_failed`, or
`published_durability_unmet`), the adapter returns the live `handle` to the same
regular file object that was written and its `lifetime_generation` so callers
can inspect identity via `stat` and compare via `same_object` while at least one
handle spans the interval; the result makes no later ownership claim about the
final name independently of the held handle. In capability reports (F5),
`write_atomic_exclusive` is a separate operation (`create_exclusive` never
implies it) and MUST declare `publish_mechanism` and `durability_support`; the
named publish mechanisms are specified for Linux, macOS, and Windows (`amd64`
and `arm64`), and adopters produce and qualify actual platform cells with
native evidence under `stable_tree` / `manual_stepwise`.

`read_dir` reports link/reparse entries as observations (`symlink` /
`reparse_point`) even under `no-links/v0`; observing an entry is not traversal.
Observed kind never authorizes reopening that entry without fresh checks. Entry
names are raw representable scalar names, not necessarily admitted traversal
names: do not silently omit a reserved name. Non-UTF-8 Unix names fail closed as
`invalid_name` or `io_error`, without lossy conversion. `.` and `..` directory
bookkeeping entries are excluded. The limit counts actual reported entries;
overflow yields `bound_exceeded`, never an apparently complete partial listing.
Order is unspecified and listings need not be snapshots under concurrent change.
If invalid encoding and overflow coexist, the first observed fault may determine
the error; native mixed-fault directories have no single portable error priority.
Reference cases isolate these faults.

With `metadata: true`, every returned `read_dir` entry carries `identity`,
`mtime`, and (for `regular_file` entries only) `byte_length`, each observed
without following links relative to the held directory handle. That identity
belongs to the observed entry itself, without following links: a symlink entry
carries the link's own identity, never its target's. The value MUST be what
`stat` would report for that observed object — a directory-enumeration inode
number does not qualify because at a mount point it names the underlying
directory rather than the mounted root. Opt-in entry metadata is an
explicit capability (`read_dir_entry_metadata: true` on the `read_dir`
capability cell): where the request cannot be met on every entry — including
when `read_dir_entry_metadata` is unclaimed or `false`, or when the listed
directory or any reported entry (including a mount point) lies on a filesystem
type where identity is refused (F5) — the entire listing MUST be refused with
`unsupported_capability` before acting, with no partial entries; no entry is
ever returned with `identity` or `mtime` missing. Entry metadata is an
observation at listing time (F6). Plain `read_dir` (`metadata` omitted or
`false`) enumerates entry names from the held parent directory without crossing
into child mount points, whereas `metadata: true` queries each observed entry's
metadata (`stat`) across any child mount point; consequently, when
`capabilities.no_xdev: true` is requested on a `metadata: true` listing,
encountering an entry whose metadata observation crosses a mount boundary
(including a same-device bind mount) MUST refuse the entire listing with
`policy_denied` / `cross_device` and no partial entries.

A `read_dir` result when `metadata: true` or when `expected_directory_identity`
is supplied carries `directory_identity`: the identity read from the directory
handle held during enumeration, including when `entries` is empty. `read_dir`
closes that directory handle before returning (returning no handle reference),
so a cached `directory_identity` — like any unretained observation — cannot by
itself rule out directory removal and inode or file-ID reuse after `read_dir`
returns unless another live handle to that directory (such as `root_handle` when
listing the root) spans the interval (F6). When the request
carries `expected_directory_identity`, the adapter compares it against the
identity of that held directory handle **before** enumeration, never via a
second path lookup; if that handle's identity cannot be obtained because the
identity mechanism or filesystem is unsupported, close the handle and refuse
the listing with `unsupported_capability` and no entries (preserving genuine
native I/O faults as `io_error`, and never admitting the listing or reporting
`identity_mismatch`), whereas a mismatch between the obtained handle identity
and `expected_directory_identity` closes the handle and refuses the listing
with `policy_denied` / `identity_mismatch` and no entries, even when the
directory is empty. The `max_entries` (`0..131072`) bound and `bound_exceeded` overflow rule
are unchanged in metadata mode. On the same additional entry, the order of the
`max_entries` entry-limit check and required per-entry encoding, metadata,
filesystem-type, or `no_xdev` checks is unspecified: implementations preserve
the first refusal observed and need not query metadata after detecting overflow.
That allowance never relaxes pre-enumeration capability or
`expected_directory_identity` checks, overrides a refusal already established on
an earlier entry, or permits partial results; single-fault expectations remain
exact.

`walk` resolves its start `name` under the requested profile (`containment/v0`
or `no-links/v0`) using the same F1/F3 rules as `read_dir`, producing a held
start directory at depth `0`. Below the start directory, descent MUST NEVER
follow a symlink or Windows reparse point under either profile: symlinks and
reparse points are reported as observations (`kind: "symlink"` or
`"reparse_point"`, `descent: "not_applicable"`) and are never traversed. Each
subdirectory opened for descent MUST be opened directory-only and no-follow
relative to its currently held parent handle using the F2/F3 open sequences
(`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` on Unix; `NtCreateFile` with
`FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT` relative to the parent handle on
Windows). Implementations MUST NOT join observed names into a path string and
re-resolve from the root.

Both `max_entries` (`0..131072`, shared with `read_dir`) and `max_depth`
(`1..256`) are mandatory on every `walk` request.
Immediate children of the opened start directory have `depth: 1`; children of a
descended depth-`d` directory have `depth: d + 1`. Every returned entry carries
an `observed_path` (an ordered array of raw representable `observed-name`
components representing the physical path relative to the held root, preserving
reserved or aliasing spellings without normalizing them or promoting them into
valid resolution inputs), `kind` (using the `read_dir` vocabulary), `depth`, and
`descent`. Under `containment/v0`, because the start `name` may traverse a
relative symlink, the leading components of `observed_path` can differ from the
caller's request `name`; every leading start-prefix component MUST still be a
verified raw stored entry name rather than an unverified caller request
spelling (see the start-prefix verification refusal rule below). By default
(`include_identity` omitted or `false`),
entries omit object identity and return exactly `(observed_path, kind, depth,
descent)`. When a caller opts in with `include_identity: true`, every returned
entry MUST carry `identity` using the same `object_identity` representation as
`stat` (no new format). That identity belongs to the observed entry itself,
without following links: a symlink entry carries the link's own identity, never
its target's. The value MUST be what `stat` would report for that observed
object — a directory-enumeration inode number does not qualify because at a
mount point it names the underlying directory rather than the mounted root.
Opt-in entry identity is an explicit capability (`walk_entry_identity: true` on
the `walk` capability cell): where the request cannot be met on every entry —
including when the start directory, any traversed directory, or any reported
entry (including a depth-pruned mount point) lies on a filesystem type where
identity is refused (F5) — the entire walk MUST be refused with
`unsupported_capability` before acting, with no partial entries and
`observed_path` omitted; no entry is ever returned with `identity` missing.
Entry identity is an observation at listing time: the only supported use is
comparing it with the identity of the handle actually opened later. A mismatch
establishes that the opened object differs from the observed entry; interpret
it as replacement only when both observations select the entry itself
(no-follow, as in `walk-identity-opt-in-nested` where a symlink reports its own
identity while a `containment/v0` read opens its target) and share a comparable
identity namespace. A match is never proof of continuity; callers needing
continuity hold an opened handle and compare held handles via `stat` /
`same_object` under F6. Special objects
(FIFO, socket, device) are reported as `kind: "other"` with
`descent: "not_applicable"` and MUST NEVER be opened. `.` and `..` bookkeeping
entries and the start directory itself are excluded from `entries`.

`max_entries` counts every returned entry across the entire walk, including
depth-pruned directories, symlinks, reparse points, and special objects. An
exact fit (`len(entries) == max_entries` with no additional in-scope entry)
succeeds; any additional in-scope entry refuses the entire walk with
`bound_exceeded` and no success payload or partial entries. Directories observed
at `depth < max_depth` are descended (`descent: "descended"`). Directories
observed at `depth == max_depth` are reported with
`descent: "not_descended_depth_limit"` and are not opened for descent; if any
directory is pruned by depth, result-level `depth_pruned` MUST be `true`
(otherwise `false`). A successful `walk` claims completeness within `max_depth`
under its declared capability cell and makes no assertion about descendants of
pruned directories or about snapshot consistency under concurrent mutation.

Any failure during a required descent or enumeration refuses the entire walk
with no success payload or partial entries, preserving the first observed F7
category. On the same additional in-scope entry, the order of the `max_entries`
entry-limit check and required per-entry admission, identity, or descent checks
is unspecified: implementations preserve the first refusal observed and need not
perform further checks or descend after detecting overflow. Implementations MAY
enumerate siblings in a directory before descending or interleave enumeration
and descent; a refusal discoverable only during descent need not precede a bound
check on another entry in the same directory. Neither rule relaxes
pre-enumeration capability checks, overrides a refusal already established
during enumeration, permits partial results, or allows reporting success without
completing all required in-scope descents; single-fault expectations remain
exact. A refused `walk` result MAY carry an optional top-level
`observed_path` (using the same `observed-relative-path` component array, while
keeping the shared `error` object closed) naming the first failing observed
in-root entry or the verified directory whose enumeration failed, restricted to
`invalid_name`, `wrong_type`, `policy_denied`, `io_error`, and `not_found` and
always tied to the reported category.
Implementations MUST omit `observed_path` on `bound_exceeded`,
`unsupported_capability`, non-`walk` refusals, and any fault without a verified,
representable in-root observation (never copying link targets, host paths,
unverified request names, or lossy substitutes for unrepresentable names). In
particular:

- When `capabilities.no_xdev: true` is requested, crossing a mount boundary
  (including a same-device bind mount) during descent — or when querying
  per-entry `identity` (`include_identity: true`) on a depth-pruned mount point
  — yields `policy_denied` /
  `cross_device`; an adapter that cannot enforce `no_xdev` refuses before acting
  with `unsupported_capability`.
- When resolving the start `name` traverses an ancestor directory where the
  caller's permissions or platform/filesystem capabilities cannot verify a
  start-prefix component's stored spelling without falling back to the
  unverified request name — either because the caller has search permission
  (sufficient for `read_dir` under F1/F3) but lacks permission to list that
  ancestor and the platform provides no handle-based stored-name query under
  those permissions, or because the platform provides neither a handle-based
  stored-name query nor a usable object identity to correlate a listable
  ancestor's directory entries against the held child — an implementation MAY
  refuse the walk before enumeration with `unsupported_capability`, no partial
  entries, and `observed_path` omitted (for example, on non-Apple Unix below a
  search-only ancestor for non-ASCII names, ASCII names with letters in a
  case-insensitive directory, or ASCII names without letters that contain `~`,
  a possible FAT short name). Implementations MUST NOT substitute unverified
  request spellings into `observed_path`. Where an implementation enforces this
  refusal boundary, it MUST state the boundary in its capability claim (prose
  disclosure in the conformance claim is sufficient; no new schema field is
  required) and cover it with native graded controls on each graded platform
  cell where the refusal path is reachable (refusal of an unverifiable start
  spelling alongside success for a verifiable control and a listable ancestor),
  or explicitly state in the claim where a fallback refusal path is unexercised
  on graded cells.
- An entry observed as a directory that turns out to be a symlink, special
  object, or non-directory when opened for required descent refuses the whole
  walk (`policy_denied` / `link_refused`, `policy_denied` / `special_file`, or
  `wrong_type` under the F2/F7 first-violation rules).
- An observed directory whose raw component spelling is inadmissible under F1
  portable admission (for example a Windows reserved device name, a trailing
  dot/space, or a colon) MUST NOT be silently omitted or resolved through an
  alternate lookup: if it must be descended (`depth < max_depth`), the portable
  contract refuses the entire walk with `invalid_name`; if it lies at
  `depth == max_depth`, it is reported with `descent: "not_descended_depth_limit"`
  without descent. As a practical consequence on Linux and macOS, a single
  directory containing a colon (such as `2026-12-02T10:00`) makes a tree
  unwalkable past its parent's depth under this revision.
- Enumeration and traversal order are unspecified; conformance comparisons check
  `(observed_path, kind, depth, descent)` order-independently while preserving
  multiplicity so duplicate entries cannot be hidden by set conversion.

In capability reports (F5), `walk` is a separate operation from `read_dir`: a
`read_dir` cell never implies `walk`. Manual stepwise walkers qualify `walk`
under `stable_tree` only; `walk` MUST NOT claim `concurrent_rename_resistant` or
`kernel_atomic`.

`lookup` resolves every component except the last under F1/F3 from the held
root exactly as `read_dir` resolves its directory (for a single-component
`name`, the held root handle is the parent), then observes the final component
relative to that held parent handle without following it (`fstatat(...,
AT_SYMLINK_NOFOLLOW)` on Unix; on Windows, opening relative to the held parent
handle with `FILE_OPEN_REPARSE_POINT` and no blocking data-access rights,
querying metadata, identity, and reparse state, and closing). Implementations
MUST NOT open the root or any component by a host pathname and MUST NOT join
names into a path re-resolved from the root. A final `.` or `..` component MUST
be refused with `invalid_name` under both profiles; the held root itself is
inspected with `stat` on its handle. Under `no-links/v0`, a final symlink or
Windows reparse point MUST be refused (`policy_denied` / `link_refused` or
`reparse_refused`) so strict-profile callers never receive an accepted result on
a link. Under `containment/v0`, the final component is observed without
following (consuming no symlink hop budget on the final component): a symlink or
reparse point is reported as `symlink` or `reparse_point` with its own identity
and `mtime`, never its target's. When `capabilities.no_xdev: true` is requested,
a final component whose observation crosses a mount boundary (including a
same-device bind mount, requiring mount-identifier verification between the held
parent handle and the observed entry where a no-follow stat call alone would
cross into the mounted root) MUST be refused with `policy_denied` /
`cross_device`. Special objects (FIFO, socket, device) at the
final component are reported as `other` without opening for data I/O. The
accepted result carries `kind`, `identity`, `mtime`, `byte_length` (for
`regular_file` only), and `parent_identity` (the identity of the held parent
directory handle actually used for the observation). `lookup` is qualified at
`observation_point: "final_observation"` under `stable_tree` and
`manual_stepwise` only: it detects changes between observations and does not
resist a rename racing the lookup itself. Its reported identities are
observations under F6. Callers comparing `open_regular` `(identity,
parent_identity)` against a subsequent `lookup` of the same name while holding
the `open_regular` handle MUST compare only like selections in compatible
identity namespaces: under `containment/v0`, `open_regular` follows a final
symlink to its regular-file target and reports the target's directory in
`parent_identity`, whereas `lookup` observes the final symlink itself (`kind:
"symlink"`) and reports the link's directory in `parent_identity` (with no
resolved target name returned on `open_regular`). Consequently, a post-open
name-to-handle parent and leaf recheck via `lookup` requires `no-links/v0` or a
final component known not to be a link.

## F5 — Capability selection and claim boundaries

Each qualified cell identifies OS, architecture, filesystem scope, backend,
operation, profile, adversary, membership observation point, mechanism and
evidence references. A report is a claim requiring independent verification;
well-formed evidence references alone prove nothing. Availability probes show
that an API or flag can be invoked. Qualification requires negative controls that
exercise its claimed behavior, including deterministic temporal controls for a
concurrent claim.

- `stable_tree`: directory ancestry, links and mount topology do not change
  during the qualified resolution and operation interval. Manual Unix and
  Windows walkers are restricted to this adversary in v0.
- `concurrent_rename_resistant`: requires a qualified atomic kernel-enforced
  operation. In v0, a Linux `openat2` cell is eligible only for the specific
  operation and observation point actually enforced and tested. A backend name
  or successful syscall probe does not confer this guarantee.

The observation point MUST distinguish parent resolution from the full operation.
A parent safely resolved by one syscall can be moved before a subsequent create
through its handle. Such a cell may claim creation in that admitted parent
object; it MUST NOT claim atomic containment of the later create. Post-operation
ancestry checks cannot undo a mutation. Held results do not promise descendants
remain under the root after later renames. Renaming the held root itself preserves
that object's identity and does not bind it to its old host path.

If the requested profile, adversary, operation or capability is unavailable, return
`unsupported_capability` before acting. No silent downgrade is allowed. In
particular, failed `openat2` availability, seccomp restrictions or an unqualified
network filesystem cannot silently select a weaker walker. `EPERM` alone does
not prove a seccomp denial; `E2BIG` is not authority to drop constraints. Retries
of transient failures such as `EAGAIN` are bounded and preserve all constraints.

`capabilities.no_xdev: true` requests mount-boundary enforcement, including
same-device bind mounts. It is optional, not an implicit profile invariant.
Linux may enforce it with `RESOLVE_NO_XDEV` or a separately qualified mount-ID
sequence (`statx` / `STATX_MNT_ID`). Device or volume equality alone is
insufficient. An unqualified cell returns `unsupported_capability`; a verified
crossing yields `policy_denied` / `cross_device`. Mount-ID availability alone
does not upgrade a manual resolver's adversary qualification.

### Filesystem-type qualification and refusal placement

Filesystem-type rules govern where each guarantee is graded and when an
unsupported filesystem type must be refused:

1. **Per-guarantee placement, traversed mounts included.** Each requested
   guarantee is graded on the filesystem where it is exercised, including any
   mounted filesystem traversed during resolution or descent. A root open MAY
   refuse immediately when the root's filesystem cannot support the baseline
   guarantees (or when an expected-identity root open targets a filesystem
   where identity is refused). Otherwise, an operation whose required guarantee
   is unsupported on the target filesystem is refused before acting and before
   any mutation.
2. **Refusal shape and no host paths.** A filesystem-type refusal returns
   `unsupported_capability` before acting. Native error diagnostics MUST name
   the detected filesystem type (when a type value was read, name that detected
   or raw value; when the query failed, name `unknown`; never invent a type)
   and MUST NOT contain host paths (F7). `policy_denied` / `cross_device` MUST
   NOT be used for filesystem-type refusals; it remains reserved strictly for a
   requested `capabilities.no_xdev`.
3. **Whole-operation identity refusal.** Where identity is refused on a
   filesystem type, the entire identity-dependent operation (`stat`,
   `same_object`, `open_regular`, `lookup`, expected-identity `open_root`,
   `read_dir` with `metadata: true` or `expected_directory_identity`, or `walk`
   with `include_identity: true`) is refused with `unsupported_capability`. No
   identity fields and no fallback or synthesized identity values are ever
   returned.
4. **`walk` across filesystem types.** When `walk` encounters a directory on a
   filesystem type where `walk` is refused (`read_dir` allowed does not imply
   `walk` allowed), the entire walk is refused with `unsupported_capability`,
   no partial entries, and `observed_path` omitted. The filesystem type MUST be
   checked before that directory is enumerated; a walk rooted on such a type
   refuses before acting.
5. **Type read from the held handle; locality is separate.** Implementations
   MUST query filesystem type and locality from the held handle (for example
   `fstatfs` on Unix or the volume handle device query on Windows), or from
   kernel state keyed by an identifier read from the held handle (for example
   the Linux mount ID from `statx` matched against the caller's procfs
   mountinfo `fstype` field, with the mountinfo file's own `fstatfs` verified
   to be procfs). Mount paths and mount sources from mountinfo MUST NOT be
   used, and a caller-supplied path string or volume label/name alone never
   qualifies. Locality is a separate property from the reported type name: a
   remote or network volume (for example a mount lacking `MNT_LOCAL` on macOS
   or a volume reporting `FILE_REMOTE_DEVICE` or a network device type on
   Windows) is remote regardless of the filesystem name it reports.
6. **Explicit allow set.** The set of allowed filesystem types for each
   guarantee is explicit. Any unrecognised filesystem type, or any failed
   filesystem-type or locality query, MUST fail closed with
   `unsupported_capability`.
7. **Stacked filesystems.** Where an implementation cannot verify the
   underlying layers of a stacked filesystem type, it MUST declare that limit
   explicitly in its claim (for example via `stated_limit` in its published
   table) and MUST NOT infer layer types from host paths.
8. **Implementation-published table, not a contract table.** This contract
   specifies the rule above and does not fix a single estate-wide filesystem
   table. Each implementation publishes its own filesystem-type table keyed by
   `(filesystem, operation)` declaring: the filesystem type, the operation, the
   disposition (`allowed` or `refused`), and the evidence basis (`graded_cell`
   with cell evidence references, `ungraded_allowed`, or `refused_by_policy`),
   together with any stacked-filesystem limits. Duplicate or conflicting rows
   for the same `(filesystem, operation)` key in one table are invalid.
   Implementations MAY carry this table in `capability-report.schema.json`
   under the optional `filesystem_policy` field. Callers and verifiers combine
   rows with the requested guarantee as follows: the `stat` row supplies the
   machine-readable per-filesystem identity policy; an allowed base operation
   (including `ungraded_allowed`) never advertises a stronger guarantee by
   itself. Expected-identity `open_root` requires an allowed `stat` row on the
   root filesystem in addition to `open_root`. `open_regular` requires allowed
   `open_regular` and `stat` rows on the leaf filesystem and an allowed `stat`
   row on the parent directory's filesystem; under `containment/v0`, when a
   candidate final component is a symlink, an implementation MAY enforce that
   parent `stat` requirement either before probing or expanding the candidate
   final link (refusing `unsupported_capability` immediately if the link's
   directory resides on an identity-refused filesystem) or after link expansion
   on the resolved regular-file target's parent directory (which MUST always
   allow `stat`). `lookup` requires resolution to the held parent directory, an
   allowed `stat` row on that held parent directory's filesystem (for
   `parent_identity`), and allowed `lookup` and `stat` rows on the observed
   entry's filesystem (for observing the entry and reporting its `identity`).
   `read_dir` with `expected_directory_identity` requires an allowed `stat` row
   on the listed directory's filesystem in addition to `read_dir`; `read_dir`
   with `metadata: true` additionally requires `read_dir_entry_metadata: true`
   on the matching `read_dir` capability cell and an allowed `stat` row on the
   listed directory's filesystem and on every reported entry's filesystem
   (including mount points). An allowed `walk` row covers
   plain enumeration only; an identity-bearing `walk` (`include_identity: true`)
   additionally requires `walk_entry_identity: true` on the matching `walk`
   capability cell and an allowed `stat` row on every relevant filesystem
   (start directory, traversed directories, and any reported entry including a
   depth-pruned mount).

## F6 — Held-handle identity and lifetimes

Unix identity is the raw `(st_dev, st_ino)` pair. Windows identity is the raw
`(volume_serial, file_id_128)` pair, without hashing or random fallbacks. Wire
encodings preserve the full native width without floating-point rounding.
`stat` inspects a held handle and reports `kind`, `identity`, `mtime`, and (for
`regular_file` handles) `byte_length`. `same_object` compares compatible raw identities
from held handles; it does not compare path spellings or file contents. For
entry-identity observations (`read_dir` with `metadata: true` and `walk` with
`include_identity: true`), a platform directory-enumeration file-identifier
query (such as a Windows 128-bit file-ID directory listing) qualifies equally
for `read_dir` and `walk` only where native qualification proves exact equality
with `stat` on the observed entry across regular files, directories, hard links,
mount/reparse boundaries, and symlinks on every allowed filesystem.

`mtime` is the native last-modification time with no rounding: Unix `st_mtim`
seconds and nanoseconds, and Windows `LastWriteTime` converted exactly from
100 ns ticks since `1601-01-01T00:00:00Z` to signed 64-bit seconds since
`1970-01-01T00:00:00Z` (encoded as a canonical decimal string) and integer
nanoseconds. `seconds` is floor-divided so `nanoseconds` is always
`0..999999999`, including for timestamps before `1970-01-01T00:00:00Z`.
Precision is whatever the underlying filesystem stores; a filesystem with
coarser granularity reports its stored value unchanged. `mtime` is an
observation, never evidence that file content is unchanged.

At least one handle must remain open throughout an asserted object's continuity
interval. After all handles close, an inode or file ID may be reused.
Implementation-issued generations are bound to live local handle references;
callers may carry them but cannot manufacture or revive them. They prevent
comparison of stale handle references and are a boundary on valid comparison, **never evidence** that a newly opened object is
the previously closed one. A stale or mismatched handle generation is refused;
matching cached numeric IDs does not rehabilitate it. Identity namespaces must
also match: IDs from different hosts, volumes or incompatible identity schemes
cannot be equated by dropping fields.

Identities from `lookup` and from a metadata listing are observations. The
identity of a held handle, and `stat` of that handle, are held identities.
Every source uses the same `object_identity` shape.

If a handle with identity X is held for the whole interval of an observation
that returns X, the observed name selected that held object at observation
time. That holds only where identity is unique among live objects. It is not
a claim that the name will still select that object later. A match is never
proof of continuity.

If the observation was taken before the handle was opened, or after it was
closed, equality is `stable_tree` evidence only. Inode or file-id reuse in
between is possible.

Specifically across operations in this contract, `lookup` (`identity` and
`parent_identity`), `open_regular` `parent_identity` (observed as of open
without retaining the parent handle afterward), `read_dir` entry identities
(`metadata: true`), and `walk` entry identities (`include_identity: true`) are
observations; `open_root.identity`, `open_regular.identity`, and `stat` on a
currently held handle are held identities while that handle remains open. Any
equality between two observations (including `open_regular.parent_identity`
versus `lookup.parent_identity`, or comparisons involving `read_dir` metadata
or `walk` entry identities) is `stable_tree` evidence only. Likewise,
`read_dir.directory_identity` is read from the directory handle held during
enumeration, but because `read_dir` closes that handle before returning, using a
prior `directory_identity` (or any prior `lookup` or `walk` observation) in a
later comparison or `expected_directory_identity` check with no live handle to
that directory spanning the interval provides `stable_tree` evidence only.

## F7 — Errors and validation layers

The closed category vocabulary is `invalid_name`, `policy_denied`,
`unsupported_capability`, `not_found`, `already_exists`, `wrong_type`,
`bound_exceeded`, `io_error`, and `unknown_mutation_outcome`. `policy_denied`
has a reason from `escape`, `link_refused`, `reparse_refused`, `special_file`,
`cross_device`, `hop_limit`, `identity_mismatch`; other categories do not borrow policy reasons.
Adapters return each result in association with exactly one live request;
this family does not define a detached response-correlation protocol. A result
without that association must not be used to infer held-handle continuity.
Results are bound to their request operation and identify success or failure
unambiguously. Success must carry only that operation's result payload. A schema
reject is not a successfully executed policy refusal. `unknown_mutation_outcome` is confined to `create_exclusive` and
`write_atomic_exclusive`. Held-handle `stat` and `same_object` have no
name-admission or byte/entry-bound stage: stale references yield `io_error`, and
an unsupported identity mechanism yields `unsupported_capability`.

Perform shape validation, lexical/handle-reference validation, capability
selection, resolution and operation checks in that order. An expected object
identity (`open_root.expected_identity` or `read_dir.expected_directory_identity`)
is checked against the opened directory handle after capability selection and
resolution and before any directory enumeration or entry-bound check; a mismatch
closes the handle and refuses with `policy_denied` / `identity_mismatch` (while
unsupported identity refuses earlier at capability selection with
`unsupported_capability`, stale handle generations and unmapped root references
stay `io_error`, and ordinary `same_object` inequality remains an accepted
comparison result). Within an operation,
refuse on the first visited violation; do not explore beyond an escape to find a
later success. The existing final-entry rule for exclusive create is evaluated
only after a valid parent is admitted, without inspecting the final entry's type
or link payload. For no-links reads/listing, link refusal precedes target type
checks; for containment reads/listing, link-target admission and escape checks
precede checks on the resolved object's type. Where the standard allows alternative
native error mappings (for example a special-file type refusal), an adapter
states its mapping and its recipe expectations; it must not treat arbitrary I/O
failure as proof that the intended security guard fired.

Diagnostics MUST NOT contain file contents or host paths outside the admitted
root. Portable error records use closed vocabulary and opaque references; native
debugging details require a separately authorized local channel.

## F8 — Corpus and qualification

The versioned `cases.json` uses declarative fixture recipes for directories,
regular files, links and outside-root sentinels. No filesystem symlinks are
checked into this repository. A native adapter materializes only synthetic
fixtures in a fresh private workspace and cleans them up afterward. Recipe
locations and link-target text have separate grammars; test materialization must
never interpret hostile target text as authority to create a host object.

Path-operation cases use the flat `name`, `profile`, bounds and `request`
capability fields as their sole request source; an embedded `access_request` is
forbidden. Root-admission and held-handle cases instead require an
operation-matched `access_request` and forbid duplicate flat request/bound fields.
For these cases, `name` and `profile` are descriptive fixture labels only;
neither drives a path re-lookup. A root `root_ref` resolves through the case's
explicit `runtime.root_bindings` table to a synthetic recipe location and its
optional observed identity (`runtime.root_bindings[].identity` is the sole
authoritative observed-identity source for `open_root` fixtures; when
`access_request.expected_identity` is supplied and the resolved binding carries
no observed `identity`, the logical evaluator refuses with
`unsupported_capability` rather than misclassifying an absent observation as
`identity_mismatch`, while preserving earlier unmapped-root `io_error`,
capability, `not_found`, link/special, and `wrong_type` checks). Likewise, when
`read_dir` supplies `expected_directory_identity` and the resolved directory
fixture carries no observed `identity`, the logical evaluator refuses with
`unsupported_capability` before enumeration. Because real local directories on
identity-capable filesystems always expose a native handle identity, fixtures
that omit a bound or directory `identity` purely to exercise that
missing-observation branch (`root-expected-identity-observation-unavailable`
and `read-dir-expected-identity-observation-unavailable`) are
logical-evaluator controls unless a native test runner explicitly injects an
unavailable-identity fault seam. An unmapped root reference yields `io_error`;
duplicate bindings are invalid test data. Capability requirements come only
from the embedded request. Held-handle cases (`stat`, `same_object`) bind
opaque handle references through `runtime.live_handles`.

Stepwise post-open observation cases (`lookup-parent-swap-hardlink-detected`,
`lookup-parent-renamed-old-name-not-found`, and
`lookup-parent-renamed-new-name-reports-parent`) are scoped to path-operation
cases (`lookup` in this corpus) and always pair `runtime.pre_open` (`{name,
profile}`) with `runtime.mutations` (`mutations` without `pre_open` is
forbidden). They declare the initial pre-mutation tree in `recipe`, acquire a
held `open_regular` handle via `runtime.pre_open`, and apply `runtime.mutations`
in order while that handle remains open:

- `rename` (`{op: "rename", from, to}`): moves an existing in-root node (and
  any descendants) to an absent in-root destination whose parent directory
  already exists (`to` MUST NOT already exist and MUST NOT equal or lie beneath
  `from`);
- `mkdir` (`{op: "mkdir", path, identity?, mtime?}`): creates an absent in-root
  directory under an existing in-root parent directory (`mkdir.identity`
  supplies the synthetic directory identity whenever the logical corpus case's
  `expected` asserts `parent_identity` or `identity` on that created directory);
- `hardlink` (`{op: "hardlink", target, path}`): creates an absent in-root
  directory entry at `path` under an existing in-root parent directory linking
  to an existing in-root `regular_file` at `target`.

Sources and destination parents in `runtime.mutations` MUST NOT be
`outside_root` sentinels. After applying `runtime.mutations`, the evaluator runs
the case's operation against the mutated tree and checks
`expected.matches_pre_open_identity` and
`expected.matches_pre_open_parent_identity` against the `pre_open` handle's
open-time `(identity, parent_identity)`. Native conformance runners materialize
`recipe` in a private temporary workspace, call `open_regular` for `pre_open`,
execute the OS `rename` / `mkdir` / hard-link steps while holding that handle
open, run the case operation, and verify parent swaps and renames via
`matches_pre_open_identity` and `matches_pre_open_parent_identity` against live
OS object identities rather than synthetic recipe inode numbers. On Windows, a
directory with an open descendant file cannot be renamed regardless of share
mode because the OS refuses the directory rename; a stepwise case whose
`runtime.mutations` rename an ancestor directory of its `runtime.pre_open`
object is therefore not natively executable when the host refuses that rename.
A Windows native runner MUST attempt the `rename` mutation while holding the
`pre_open` handle, MUST execute and grade the remainder of the case natively if
the rename succeeds, and when the host refuses that ancestor rename MUST report
the case as natively unexecutable (skipped, never passed) while still grading
the case in the logical model.

The Python controls exercise lexical admission, physical link resolution,
exclusive-create non-mutation, bounded reads/listings, capability refusals and
held-reference lifetimes. Expectations are authored data; the evaluator must not
read an expected verdict to decide an outcome. Mutation controls establish that
broken behavior and malformed claims are detected. Native FIFO probes, where
available, exercise directory-opening refusal and non-blocking leaf type checks
on the current platform.
They do not qualify a full resolver or any concurrent adversary.

Promotion beyond proposed/experimental requires independent agreement with the
corpus and consumer operation qualification. Adopters additionally test native
Windows reparse behavior, same-device bind mounts, unsupported fallback,
root/ancestor moves, moved-parent create, handle lifetime and deterministic
concurrent replacement under each claimed cell. This repository's model results
must never be relabeled as that platform evidence.
