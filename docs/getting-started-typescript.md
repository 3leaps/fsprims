# Getting started: TypeScript

Requires Node.js 22 or later. The package is a Node-API addon built from the
Rust tree. Prebuilt addons ship for the five graded targets listed in the
[package README](../bindings/typescript/fsprims/README.md).

```sh
npm install @3leaps/fsprims
```

This release offers `open_root`, `open_read`, `create_exclusive`, `read_dir`,
`walk`, `stat` and `same_object`. It does not offer `open_regular`, `lookup`
or `read_dir` metadata mode. Those cases are graded `not_claimed` for
TypeScript. `stat` reports kind, identity, modification time and, for a
regular file, byte length.

## Open a root and read a file

The published package is CommonJS. From TypeScript with Node16 resolution:

```ts
import { Root } from "@3leaps/fsprims";

const held = Root.open("/path/to/corpus");
try {
  const bytes = held.openRead("no-links/v0", "sample.bin", {
    maxBytes: 1_048_576,
  });
  console.log(`${bytes.length} bytes`);

  const entries = held.readDir("no-links/v0", "subdir", { maxEntries: 1024 });
  for (const entry of entries) {
    console.log(`${entry.name} (${entry.kind})`);
  }

  const st = held.stat();
  console.log(st.kind, st.mtime.seconds, st.mtime.nanoseconds);
} finally {
  held.close();
}
```

From CommonJS:

```js
const { Root } = require("@3leaps/fsprims");
```

`Root.open` refuses a root-leaf symlink, reparse point or special file.
`openRead` resolves `sample.bin` from the held root under `no-links/v0` and
reads at most `maxBytes` bytes. Pass an explicit `maxBytes`. If it is
omitted, the binding uses the schema maximum (`9007199254740991`), which is
not a practical bound. A longer file fails with `bound_exceeded`. Close the
`Root` and any `HeldFile` from `openReadWith` or `createExclusive`.

Names are relative to the root and use `/`. Under `no-links/v0`, `.` and
`..` in a name are refused.

`readDir` lists immediate entries without following entry links. If
`maxEntries` is omitted, the binding uses `131072`.

## Identities

`stat` and `identity()` return an `ObjectId` plain object:

- Unix: `{ kind: "unix", device, inode }` (decimal strings)
- Windows: `{ kind: "windows", volume_serial, file_id_128 }` (hex strings)

`===` compares object references, not identities. Compare `kind` and the
platform fields, or call `sameObject` on two live `HeldFile` values.
`identity()` throws `unsupported_capability` when identity is refused on
the filesystem type.

An equal identity between two observations is `stable_tree` evidence only.
A matching modification time is never evidence that file content is
unchanged. `mtime.seconds` is a decimal int64 string; `mtime.nanoseconds`
is `0..999999999`.

## Errors

Operations throw `FsprimsError`. Branch on `category` and, for
`policy_denied`, `reason`. A filesystem-type refusal also sets
`filesystem`. A refused `walk` may set `observedPath`; those names are
kept out of `message`.

## Next

- [Guarantees and limits](guarantees-and-limits.md)
- [Upgrading to 0.3](upgrading-to-0.3.md)
- [Package README](../bindings/typescript/fsprims/README.md)
