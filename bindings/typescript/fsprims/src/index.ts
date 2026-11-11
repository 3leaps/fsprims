// SPDX-License-Identifier: MIT OR Apache-2.0
//
// @3leaps/fsprims: typed filesystem operations relative to a held root.
// Planned; this entry point exposes a smoke surface only.

import path from "node:path";

import { loadNativeBinding, type NativeBinding } from "./native";

let cached: NativeBinding | undefined;

function native(): NativeBinding {
  cached ??= loadNativeBinding(path.resolve(__dirname, ".."));
  return cached;
}

/** The stable identifiers of every v0 policy profile. */
export function profileIds(): string[] {
  return native().profileIds();
}
