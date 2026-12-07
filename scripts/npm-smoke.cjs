// SPDX-License-Identifier: MIT OR Apache-2.0
// Smoke test for the installed npm packages: run from a project where
// @3leaps/fsprims and this host's platform package were installed from the
// release tarballs. The addon must come from the platform package (the root
// package ships no addon), and a contained read under each profile, a refused
// escape and the refused no_xdev capability must behave as the contract says.
"use strict";

const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const expectedPlatform = process.argv[2];
assert.ok(expectedPlatform, "usage: npm-smoke.cjs <platform-suffix>");

const rootPackage = path.dirname(require.resolve("@3leaps/fsprims/package.json"));
assert.ok(
  !fs.existsSync(path.join(rootPackage, "dist", "native")),
  "the root package must not ship an addon",
);
const platformPackage = `@3leaps/fsprims-${expectedPlatform}`;
const addon = require.resolve(platformPackage);
assert.strictEqual(path.basename(addon), `fsprims.${expectedPlatform}.node`);

const { FsprimsError, Root, profileIds, supportedProfileIds } = require("@3leaps/fsprims");
assert.deepStrictEqual(profileIds().slice().sort(), ["containment/v0", "no-links/v0"]);
assert.deepStrictEqual(supportedProfileIds().slice().sort(), ["containment/v0", "no-links/v0"]);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-smoke-"));
try {
  fs.writeFileSync(path.join(dir, "inside.txt"), "held root\n");
  const root = Root.open(dir);
  try {
    assert.strictEqual(root.openRead("containment/v0", "inside.txt").toString(), "held root\n");
    assert.throws(() => root.openRead("containment/v0", "../outside.txt"), FsprimsError);
    assert.strictEqual(root.openRead("no-links/v0", "inside.txt").toString(), "held root\n");
    assert.throws(
      () => root.openRead("containment/v0", "inside.txt", { capabilities: { noXdev: true } }),
      (error) => error instanceof FsprimsError && error.category === "unsupported_capability",
    );
  } finally {
    root.close();
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`[ok] @3leaps/fsprims ${process.version} ${expectedPlatform}: installed package smoke passed`);
