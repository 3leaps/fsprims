# @3leaps/fsprims (planned)

TypeScript bindings for [fsprims](https://github.com/3leaps/fsprims): typed
local filesystem operations relative to a held root, with explicit link and
containment policy enforced at the operation.

**Status:** planned, not published. The package is built from the Rust tree as
a Node-API addon (napi-rs). It currently exports a smoke surface only
(`profileIds()`), which proves the addon builds and links the Rust crates.

## Build from a checkout

```sh
npm install
npm test   # tsc, then napi build, then a smoke check
```

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option. See
[NOTICE](NOTICE).
