# @3leaps/fsprims (planned)

TypeScript bindings for [fsprims](https://github.com/3leaps/fsprims): typed
local filesystem operations relative to a held root, with explicit link and
containment policy enforced at the operation.

**Status:** planned, not published. The package is built from the Rust tree as
a Node-API addon (napi-rs) over `fsprims-root`.

## Profiles

The `filesystem-access/v0` contract defines `containment/v0` and
`no-links/v0` (`profileIds()`). This release enforces `containment/v0` only:
a request under `no-links/v0` fails with `unsupported_capability` after name
validation and before any resolution or mutation. `supportedProfileIds()`
returns the enforced profiles.

## Build from a checkout

```sh
npm install
npm test   # tsc, then napi build, then the conformance runner
```

## Platforms

The planned prebuilt targets are Linux (x64 and arm64, glibc and musl),
macOS arm64 and Windows (x64 and arm64), matching sysprims. macOS x64 is not
planned; Intel Mac users can build from source. Node, Bun and Deno are each
qualified as separate runtime cells.

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option. See
[NOTICE](NOTICE).
