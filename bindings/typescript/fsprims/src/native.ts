// SPDX-License-Identifier: MIT OR Apache-2.0

import fs from "node:fs";
import path from "node:path";

export interface NativeErrorDto {
  category: string;
  reason?: string;
  detail: string;
  filesystem?: string;
  observedPath?: string[];
}

export interface NativeObjectIdDto {
  kind: string;
  device?: string;
  inode?: string;
  volumeSerial?: string;
  fileId128?: string;
}

export interface NativeCapabilitiesDto {
  noXdev?: boolean;
  adversary?: string;
}

export interface NativeRootOptionsDto {
  capabilities?: NativeCapabilitiesDto;
  expectedIdentity?: NativeObjectIdDto;
}

export interface NativeReadOptionsDto {
  maxBytes?: number;
  maxSymlinkHops?: number;
  capabilities?: NativeCapabilitiesDto;
}

export interface NativeCreateOptionsDto {
  maxSymlinkHops?: number;
  capabilities?: NativeCapabilitiesDto;
}

export interface NativeReadDirOptionsDto {
  maxEntries?: number;
  maxSymlinkHops?: number;
  capabilities?: NativeCapabilitiesDto;
}

export interface NativeWalkOptionsDto {
  maxEntries: number;
  maxDepth: number;
  maxSymlinkHops?: number;
  capabilities?: NativeCapabilitiesDto;
}

export interface NativeWalkEntryDto {
  observedPath: string[];
  kind: string;
  depth: number;
  descent: string;
}

export interface WalkOutcomeDto {
  ok: boolean;
  resolvedPath?: string[];
  entries?: NativeWalkEntryDto[];
  depthPruned?: boolean;
  error?: NativeErrorDto;
}

export interface NativeDirEntryDto {
  name: string;
  kind: string;
}

export interface AdmittedComponentsOutcomeDto {
  ok: boolean;
  components?: string[];
  error?: NativeErrorDto;
}

export interface SimpleOutcomeDto {
  ok: boolean;
  error?: NativeErrorDto;
}

export interface OpenRootOutcomeDto {
  ok: boolean;
  handleId?: number;
  lifetimeGeneration?: number;
  identity?: NativeObjectIdDto;
  identityError?: NativeErrorDto;
  error?: NativeErrorDto;
}

export interface OpenReadOutcomeDto {
  ok: boolean;
  data?: Buffer;
  byteLength?: number;
  handleId?: number;
  lifetimeGeneration?: number;
  identity?: NativeObjectIdDto;
  identityError?: NativeErrorDto;
  error?: NativeErrorDto;
}

export interface CreateExclusiveOutcomeDto {
  ok: boolean;
  handleId?: number;
  lifetimeGeneration?: number;
  identity?: NativeObjectIdDto;
  identityError?: NativeErrorDto;
  error?: NativeErrorDto;
}

export interface ReadDirOutcomeDto {
  ok: boolean;
  entries?: NativeDirEntryDto[];
  error?: NativeErrorDto;
}

export interface NativeMtimeDto {
  seconds: string;
  nanoseconds: number;
}

export interface StatOutcomeDto {
  ok: boolean;
  kind?: string;
  identity?: NativeObjectIdDto;
  size?: number;
  mtime?: NativeMtimeDto;
  error?: NativeErrorDto;
}

export interface SameObjectOutcomeDto {
  ok: boolean;
  sameObject?: boolean;
  error?: NativeErrorDto;
}

/** The functions the Node-API addon exports. */
export interface NativeBinding {
  profileIds(): string[];
  supportedProfileIds(): string[];
  admittedComponentsNative(
    value: string,
    profile: string,
    linkTarget: boolean,
  ): AdmittedComponentsOutcomeDto;
  validateObservedEntryNameNative(name: string): SimpleOutcomeDto;
  openRootNative(path: string, opts?: NativeRootOptionsDto): OpenRootOutcomeDto;
  closeRootNative(handleId: number): boolean;
  statRootNative(
    handleId: number,
    generation: number,
    caps?: NativeCapabilitiesDto,
  ): StatOutcomeDto;
  openReadNative(
    rootId: number,
    profile: string,
    name: string,
    opts?: NativeReadOptionsDto,
  ): OpenReadOutcomeDto;
  createExclusiveNative(
    rootId: number,
    profile: string,
    name: string,
    opts?: NativeCreateOptionsDto,
  ): CreateExclusiveOutcomeDto;
  readDirNative(
    rootId: number,
    profile: string,
    name: string,
    opts?: NativeReadDirOptionsDto,
  ): ReadDirOutcomeDto;
  walkNative(
    rootId: number,
    profile: string,
    name: string,
    opts: NativeWalkOptionsDto,
  ): WalkOutcomeDto;
  statFileNative(
    fileId: number,
    generation: number,
    caps?: NativeCapabilitiesDto,
  ): StatOutcomeDto;
  sameObjectNative(
    leftId: number,
    leftGen: number,
    rightId: number,
    rightGen: number,
    caps?: NativeCapabilitiesDto,
  ): SameObjectOutcomeDto;
  closeFileNative(fileId: number): boolean;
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
