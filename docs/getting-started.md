# Getting started

fsprims opens a directory as a held root and then performs typed operations
on names relative to that root. Pick a language:

| Language | Package | Page |
| -------- | ------- | ---- |
| Rust | `fsprims-root` (and `fsprims-core` for the shared types) | [getting-started-rust.md](getting-started-rust.md) |
| Go | `github.com/3leaps/fsprims/root` | [getting-started-go.md](getting-started-go.md) |
| TypeScript | `@3leaps/fsprims` | [getting-started-typescript.md](getting-started-typescript.md) |

Each page opens a root, reads one regular file under an explicit byte bound,
and lists a directory. The Rust and Go pages also open a regular file for
streaming and re-observe it with `lookup`. TypeScript does not offer
`open_regular`, `lookup` or `read_dir` metadata mode in this release.

Before adopting, read [Guarantees and limits](guarantees-and-limits.md):
every graded cell meets the `stable_tree` adversary only, some filesystem
types refuse identity or walking, and the caller still owns byte bounds and
identity comparison.

Graded cells are Linux x86_64 and arm64 (glibc), macOS arm64, and Windows
x86_64 and arm64. Nothing is claimed outside those cells. See the
[README](../README.md).
