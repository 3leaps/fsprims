# @3leaps/fsprims

TypeScript bindings for [fsprims](https://github.com/3leaps/fsprims): typed
local filesystem operations relative to a held root, with explicit link and
containment policy enforced at the operation.

**Status:** experimental, 0.x. The package is a Node-API addon (napi-rs) built
from the Rust tree and implements the experimental `filesystem-access/v0`
contract; it may change when the contract does. `containment/v0` is supported;
`no-links/v0` is refused with `unsupported_capability`.

## Profiles

The `filesystem-access/v0` contract defines `containment/v0` and
`no-links/v0` (`profileIds()`). This release enforces `containment/v0` only:
a request under `no-links/v0` fails with `unsupported_capability` after name
validation and before any resolution or mutation. `supportedProfileIds()`
returns the enforced profiles.

## Install

```sh
npm install @3leaps/fsprims
```

Node.js 22 or later. The prebuilt addon comes from a platform package that npm
selects for the host:

| Platform | Package |
| --- | --- |
| Linux x64 (glibc 2.17 or later) | `@3leaps/fsprims-linux-x64-gnu` |
| Linux arm64 (glibc 2.17 or later) | `@3leaps/fsprims-linux-arm64-gnu` |
| macOS arm64 | `@3leaps/fsprims-darwin-arm64` |
| Windows x64 | `@3leaps/fsprims-win32-x64-msvc` |
| Windows arm64 | `@3leaps/fsprims-win32-arm64-msvc` |

Other platforms (musl, macOS x64) have no prebuilt package;
build from a checkout.

## Build from a checkout

```sh
npm install
npm test   # tsc, then napi build, then the conformance runner
```

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option. See
[NOTICE](NOTICE).
