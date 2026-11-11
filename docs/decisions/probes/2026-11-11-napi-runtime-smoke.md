# Node-API addon runtime smoke (2026-11-11)

Loads the scaffold addon built from `bindings/typescript/fsprims` and calls
`profileIds()`. Expected output: `["containment/v0","no-links/v0"]`.

## Host and toolchain

| Item | Version |
| ---- | ------- |
| Host | macOS 26.7 (Darwin 25.6.0), arm64 |
| Rust | 1.89.0 |
| `@napi-rs/cli` | 3.10.8 |
| TypeScript | 7.0.2 (`tsc`, CommonJS output) |
| Addon | `dist/native/fsprims.darwin-arm64.node` (`napi8`, release, stripped) |

Build: `npm install`, `npm run build`, `npm run build:native`.

## Results

| Runtime | Version | Invocation | Result |
| ------- | ------- | ---------- | ------ |
| Node | 22.23.4 | `node -e "require('./dist/index.js').profileIds()"` | pass |
| Bun | 1.3.9 | `bun -e "require('./dist/index.js').profileIds()"` | pass |
| Deno | 2.7.5 | `createRequire` from an ES module, `--allow-read --allow-ffi`, no further flags | **fail**: `ReferenceError: exports is not defined` |
| Deno | 2.7.5 | same, plus `--unstable-detect-cjs` | pass |
| Deno | 2.7.5 | same, no extra flag, with `"type": "commonjs"` added to `package.json` (script inside the package) | pass |

## Findings

- The addon loads unchanged in all three runtimes. Deno needs only
  `--allow-read` (to load the file) and `--allow-ffi` (to load the native
  library); `--allow-env` is not required.
- Deno treats `.js` files as ES modules unless the closest discovered
  `package.json` declares `"type": "commonjs"`. The package omits the field, so
  `tsc`'s CommonJS output fails to load. Adding `"type": "commonjs"` to
  `package.json` fixes this without affecting Node or Bun. Deno only honours
  the field when it discovers that `package.json`; a script outside the package
  directory still needs `--unstable-detect-cjs`.
- Only darwin-arm64 was exercised. The Linux (glibc and musl) and Windows
  addons are not covered by this smoke.
