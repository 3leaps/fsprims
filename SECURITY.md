# Security

fsprims implements typed local filesystem operations relative to a held
root. Guarantees, refused operations and limits are stated per operation,
platform and adversary in the [README](README.md) and in
[docs/guarantees-and-limits.md](docs/guarantees-and-limits.md). Every
graded cell meets the `stable_tree` adversary only. Concurrent-rename
resistance is not claimed.

Report potentially sensitive security issues privately to
[security@3leaps.net](mailto:security@3leaps.net). Include the affected version,
the profile and operation involved, the host platform, and a minimal synthetic
reproduction when available. Do not post credentials, private configuration or
real directory layouts in public issues.

Questions about the intended policy semantics can be discussed publicly using
synthetic examples.

Release signing and verification are described in
[docs/security/README.md](docs/security/README.md).
