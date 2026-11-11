# Conformance

Every fsprims implementation (Rust, Go, and the bindings) is graded against
the same declarative vectors in this directory.

## Rules

- A vector is a **recipe**: it builds a synthetic directory tree (directories,
  regular files, symbolic links, including links that point outside the root),
  opens a root under a named profile, performs one operation, and states the
  expected outcome as data (success and content, or an error kind).
- Expectations are **authored from the contract**, never snapshotted from an
  implementation's output. An implementation that disagrees with a vector is
  wrong until the contract says otherwise.
- Vectors name profiles by their stable identifiers (`containment/v0`,
  `no-links/v0`) and outcomes by error kind, never by host error text or path.
- Platform-specific expectations are explicit in the vector (for example, a
  case that a host cannot express is marked unsupported there, not skipped
  silently).

## Negative controls (planned)

Each runner will also drive deliberately unsafe adapters (for example, one
that checks a path string and then reopens it) and must observe them failing
the escape vectors. A suite that cannot fail a known-bad adapter does not
grade anything.

## Status

While the repository is bootstrapping, only the Rust tree is graded. No
vectors are checked in yet; they land with the first operations.
