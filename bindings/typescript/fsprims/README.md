# @3leaps/fsprims

TypeScript bindings for [fsprims](https://github.com/3leaps/fsprims): typed
local filesystem operations relative to a held root, with explicit link and
containment policy enforced at the operation.

**Status:** experimental, 0.x. The package is a Node-API addon (napi-rs) built
from the Rust tree and implements the experimental `filesystem-access/v0`
contract; it may change when the contract does. `containment/v0` and
`no-links/v0` are supported. This release offers `open_root`, `open_read`,
`create_exclusive`, `read_dir`, `walk`, `stat` and `same_object`. It does not
offer `open_regular`, `lookup` or `read_dir` metadata mode. `stat` reports
kind, identity, modification time and, for a regular file, byte length.

## Profiles

The `filesystem-access/v0` contract defines `containment/v0` and
`no-links/v0` (`profileIds()`), and this release enforces both;
`supportedProfileIds()` returns the enforced profiles. A request with
`noXdev` fails with `unsupported_capability` after name validation and before
any resolution or mutation.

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

## Use

```js
const { Root } = require("@3leaps/fsprims");

const held = Root.open("/path/to/corpus");
try {
  const bytes = held.openRead("no-links/v0", "sample.bin", {
    maxBytes: 1_048_576,
  });
} finally {
  held.close();
}
```

Pass an explicit `maxBytes`. If it is omitted, the binding uses the schema
maximum (`9007199254740991`), which is not a practical bound. Close the
`Root` and any `HeldFile`. An `ObjectId` is a plain object: compare `kind`
and the platform fields, or call `sameObject` on two `HeldFile` values.

A longer getting-started page is
[docs/getting-started-typescript.md](https://github.com/3leaps/fsprims/blob/main/docs/getting-started-typescript.md).
Guarantees and limits:
[docs/guarantees-and-limits.md](https://github.com/3leaps/fsprims/blob/main/docs/guarantees-and-limits.md).

## Build from a checkout

```sh
npm install
npm test   # tsc, then napi build, then the conformance runner
```

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option. See
[NOTICE](NOTICE).
