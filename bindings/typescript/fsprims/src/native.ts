// SPDX-License-Identifier: MIT OR Apache-2.0

import fs from "node:fs";
import path from "node:path";

/** The functions the Node-API addon exports. */
export interface NativeBinding {
  profileIds(): string[];
}

function isMusl(): boolean {
  // Best-effort detection for Node on Linux. Without `process.report`,
  // default to musl (safer for container environments).
  const report = (process as unknown as { report?: { getReport?: () => unknown } }).report;
  if (!report || typeof report.getReport !== "function") return true;
  try {
    const r = report.getReport() as { header?: { glibcVersionRuntime?: string } };
    return !r?.header?.glibcVersionRuntime;
  } catch {
    return true;
  }
}

function bindingIdForRuntime(): string {
  const { platform, arch } = process;
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64";
  if (platform === "win32" && arch === "x64") return "win32-x64-msvc";
  if (platform === "win32" && arch === "arm64") return "win32-arm64-msvc";
  if (platform === "linux" && (arch === "x64" || arch === "arm64")) {
    return `linux-${arch}-${isMusl() ? "musl" : "gnu"}`;
  }
  throw new Error(`Unsupported platform for fsprims: ${platform}/${arch}`);
}

export function loadNativeBinding(packageRoot: string): NativeBinding {
  const bindingId = bindingIdForRuntime();
  const localNode = path.join(packageRoot, "dist", "native", `fsprims.${bindingId}.node`);
  const pkg = `@3leaps/fsprims-${bindingId}`;

  // Prefer a local build (git checkout or local path install).
  if (fs.existsSync(localNode)) {
    return require(localNode) as NativeBinding;
  }

  // Otherwise the platform package (npm optional dependency).
  try {
    return require(pkg) as NativeBinding;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(
      "Failed to load the fsprims native addon for this platform.\n" +
        `Expected: ${pkg}\n` +
        "From a git checkout, build the addon first: npm run build:native\n" +
        `Original error: ${msg}`,
    );
  }
}
