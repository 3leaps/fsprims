// SPDX-License-Identifier: MIT OR Apache-2.0
//
// @3leaps/fsprims: typed filesystem operations relative to a held root
// implementing the filesystem-access/v0 contract. This release enforces both
// containment/v0 and no-links/v0 (see `supportedProfileIds()`).

import path from "node:path";

import {
  loadNativeBinding,
  type NativeBinding,
  type NativeCapabilitiesDto,
  type NativeDirEntryDto,
  type NativeErrorDto,
  type NativeObjectIdDto,
  type NativeWalkEntryDto,
  type StatOutcomeDto,
} from "./native";

let cached: NativeBinding | undefined;

function native(): NativeBinding {
  cached ??= loadNativeBinding(path.resolve(__dirname, ".."));
  return cached;
}

/**
 * A `filesystem-access/v0` policy profile identifier.
 *
 * The contract defines both profiles, and this release enforces both.
 * `supportedProfileIds()` lists the enforced profiles.
 */
export type ProfileId = "containment/v0" | "no-links/v0";
export type AdversaryLevel = "stable_tree" | "concurrent_rename_resistant";
export type ErrorCategory =
  | "invalid_name"
  | "policy_denied"
  | "unsupported_capability"
  | "not_found"
  | "already_exists"
  | "wrong_type"
  | "bound_exceeded"
  | "io_error"
  | "unknown_mutation_outcome";
export type PolicyReason =
  | "escape"
  | "link_refused"
  | "reparse_refused"
  | "special_file"
  | "cross_device"
  | "hop_limit"
  | "identity_mismatch";
export type FileKind = "directory" | "regular_file" | "symlink" | "reparse_point" | "other";

export type ObjectId =
  | { kind: "unix"; device: string; inode: string }
  | { kind: "windows"; volume_serial: string; file_id_128: string };

export interface RequestCapabilities {
  noXdev?: boolean;
  adversary?: AdversaryLevel;
}

export interface RootOptions {
  capabilities?: RequestCapabilities;
  expectedIdentity?: ObjectId;
}

export interface ReadOptions {
  maxBytes?: number;
  maxSymlinkHops?: number;
  capabilities?: RequestCapabilities;
}

export interface CreateOptions {
  maxSymlinkHops?: number;
  capabilities?: RequestCapabilities;
}

export interface ReadDirOptions {
  maxEntries?: number;
  maxSymlinkHops?: number;
  capabilities?: RequestCapabilities;
}

export interface StatOptions {
  lifetimeGeneration?: number;
  capabilities?: RequestCapabilities;
}

export interface SameObjectOptions {
  leftGeneration?: number;
  rightGeneration?: number;
  capabilities?: RequestCapabilities;
}

export interface DirEntry {
  name: string;
  kind: FileKind;
}

/** Options for `Root.walk`. Both bounds are mandatory. */
export interface WalkOptions {
  /** Entries across the whole walk (`0..131072`); one more refuses the walk with `bound_exceeded`. */
  maxEntries: number;
  /** `1..256`: directories at this depth are reported, not opened. */
  maxDepth: number;
  /** Hop budget for resolving the start name under `containment/v0` (`1..40`). */
  maxSymlinkHops?: number;
  capabilities?: RequestCapabilities;
}

/** How a walk treated an observed entry. */
export type WalkDescent = "descended" | "not_descended_depth_limit" | "not_applicable";

/** One entry observed by `Root.walk`. */
export interface WalkEntry {
  /** Physical path relative to the held root, one raw observed name per component. */
  observedPath: string[];
  kind: FileKind;
  /** `1` for children of the start directory. */
  depth: number;
  descent: WalkDescent;
}

/** A completed walk: complete within `maxDepth` for a tree that does not change during it. */
export interface WalkResult {
  /** Physical path of the start directory relative to the held root (empty for the root). */
  resolvedPath: string[];
  /** Every observed entry below the start directory, sorted by `observedPath`. */
  entries: WalkEntry[];
  /** `true` when any directory was reported at `maxDepth` without descent. */
  depthPruned: boolean;
}

/**
 * Native last-modification time: whole seconds since 1970-01-01T00:00:00Z as
 * a decimal int64 string (negative before it), and `0..999999999` nanoseconds
 * past them.
 */
export interface Mtime {
  seconds: string;
  nanoseconds: number;
}

/** Metadata and identity of a held handle (`stat`). */
export interface Stat {
  kind: FileKind;
  identity: ObjectId;
  /** Size in bytes; present for, and only for, a regular file. */
  byteLength?: number;
  mtime: Mtime;
}

export interface ReadResult {
  bytes: Buffer;
  byteLength: number;
  handle: HeldFile;
}

/** Path-free structured error raised by `@3leaps/fsprims` operations. */
export class FsprimsError extends Error {
  readonly category: ErrorCategory;
  readonly reason?: PolicyReason;
  readonly detail: string;
  /** The detected filesystem type, for a filesystem-type refusal. */
  readonly filesystem?: string;
  /**
   * For a refused walk: the observed in-root path of the failing entry or of
   * the directory whose listing failed. Names read from the tree, so they are
   * not part of `message`.
   */
  readonly observedPath?: string[];

  constructor(
    category: ErrorCategory,
    reason: PolicyReason | undefined,
    detail: string,
    filesystem?: string,
    observedPath?: string[],
  ) {
    const label = reason ? `${category} (${reason})` : category;
    const base = detail ? `${label}: ${detail}` : label;
    super(filesystem ? `${base} (filesystem type ${filesystem})` : base);
    this.name = "FsprimsError";
    this.category = category;
    this.reason = reason;
    this.detail = detail;
    this.filesystem = filesystem;
    this.observedPath = observedPath;
  }
}

function throwFromNative(err: NativeErrorDto | undefined): never {
  if (!err) {
    throw new FsprimsError("io_error", undefined, "unexpected missing native error");
  }
  throw new FsprimsError(
    err.category as ErrorCategory,
    err.reason as PolicyReason | undefined,
    err.detail,
    err.filesystem,
    err.observedPath,
  );
}

/** Identity captured at acquisition, or the refusal that withheld it. */
type HeldIdentity = { id: ObjectId } | { refused: NativeErrorDto | undefined };

function heldIdentity(
  identity: NativeObjectIdDto | undefined,
  identityError: NativeErrorDto | undefined,
): HeldIdentity {
  return identity ? { id: toObjectId(identity) } : { refused: identityError };
}

function identityOf(held: HeldIdentity): ObjectId {
  if ("id" in held) {
    return held.id;
  }
  throwFromNative(held.refused);
}

function toObjectId(dto: NativeObjectIdDto): ObjectId {
  if (dto.kind === "unix") {
    return {
      kind: "unix",
      device: dto.device ?? "0",
      inode: dto.inode ?? "0",
    };
  }
  return {
    kind: "windows",
    volume_serial: dto.volumeSerial ?? "00000000",
    file_id_128: dto.fileId128 ?? "00000000000000000000000000000000",
  };
}

function fromObjectId(id: ObjectId): NativeObjectIdDto {
  if (id.kind === "unix") {
    return { kind: "unix", device: id.device, inode: id.inode };
  }
  return {
    kind: "windows",
    volumeSerial: id.volume_serial,
    fileId128: id.file_id_128,
  };
}

function toStat(res: StatOutcomeDto): Stat {
  if (!res.ok || !res.kind || !res.identity || !res.mtime) {
    throwFromNative(res.error);
  }
  const st: Stat = {
    kind: res.kind as FileKind,
    identity: toObjectId(res.identity),
    mtime: { seconds: res.mtime.seconds, nanoseconds: res.mtime.nanoseconds },
  };
  if (res.kind === "regular_file" && res.size !== undefined) {
    st.byteLength = res.size;
  }
  return st;
}

function toNativeCaps(caps?: RequestCapabilities): NativeCapabilitiesDto | undefined {
  if (!caps) return undefined;
  return {
    noXdev: caps.noXdev,
    adversary: caps.adversary,
  };
}

/** The stable identifiers of every v0 policy profile the contract defines. */
export function profileIds(): string[] {
  return native().profileIds();
}

/**
 * The identifiers of the profiles this release enforces (`containment/v0` and
 * `no-links/v0`). A string that is not a profile identifier fails with
 * `invalid_name`.
 */
export function supportedProfileIds(): string[] {
  return native().supportedProfileIds();
}

/** Validate and split a relative path or symlink target into physical components (`F1`/`F3`). */
export function admittedComponents(
  value: string,
  profile: ProfileId,
  linkTarget = false,
): string[] {
  const res = native().admittedComponentsNative(value, profile, linkTarget);
  if (!res.ok || !res.components) {
    throwFromNative(res.error);
  }
  return res.components;
}

/** Validate an observed directory entry name against `observed-name.schema.json`. */
export function validateObservedEntryName(name: string): void {
  const res = native().validateObservedEntryNameNative(name);
  if (!res.ok) {
    throwFromNative(res.error);
  }
}

/** An open regular-file handle returned by `Root.openReadWith` or `Root.createExclusive`. */
export class HeldFile {
  private readonly handleId: number;
  private readonly generation: number;
  private readonly objId: HeldIdentity;
  private closed = false;

  /** @internal */
  constructor(handleId: number, generation: number, identity: HeldIdentity) {
    this.handleId = handleId;
    this.generation = generation;
    this.objId = identity;
  }

  /** @internal */
  get _handleId(): number {
    return this.handleId;
  }

  /**
   * The raw object identity captured when this handle was acquired. Throws
   * `unsupported_capability` when identity is refused on the filesystem type.
   */
  identity(): ObjectId {
    return identityOf(this.objId);
  }

  lifetimeGeneration(): number {
    return this.generation;
  }

  stat(options?: StatOptions): Stat {
    const gen = options?.lifetimeGeneration ?? this.generation;
    const res = native().statFileNative(this.handleId, gen, toNativeCaps(options?.capabilities));
    return toStat(res);
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      native().closeFileNative(this.handleId);
    }
  }
}

/** Compare raw object identities of two held file handles (`same_object`). */
export function sameObject(
  left: HeldFile,
  right: HeldFile,
  options?: SameObjectOptions,
): boolean {
  const leftGen = options?.leftGeneration ?? left.lifetimeGeneration();
  const rightGen = options?.rightGeneration ?? right.lifetimeGeneration();
  const res = native().sameObjectNative(
    left._handleId,
    leftGen,
    right._handleId,
    rightGen,
    toNativeCaps(options?.capabilities),
  );
  if (!res.ok || res.sameObject === undefined) {
    throwFromNative(res.error);
  }
  return res.sameObject;
}

/** An open directory handle anchoring rooted filesystem operations. */
export class Root {
  private readonly handleId: number;
  private readonly generation: number;
  private readonly objId: HeldIdentity;
  private closed = false;

  private constructor(handleId: number, generation: number, identity: HeldIdentity) {
    this.handleId = handleId;
    this.generation = generation;
    this.objId = identity;
  }

  /** Open `dirPath` as a held root directory (`open_root`). */
  static open(dirPath: string, options?: RootOptions): Root {
    const res = native().openRootNative(dirPath, {
      capabilities: toNativeCaps(options?.capabilities),
      expectedIdentity: options?.expectedIdentity
        ? fromObjectId(options.expectedIdentity)
        : undefined,
    });
    if (!res.ok || res.handleId === undefined || res.lifetimeGeneration === undefined) {
      throwFromNative(res.error);
    }
    return new Root(
      res.handleId,
      res.lifetimeGeneration,
      heldIdentity(res.identity, res.identityError),
    );
  }

  /**
   * The raw object identity captured when this handle was acquired. Throws
   * `unsupported_capability` when identity is refused on the filesystem type.
   */
  identity(): ObjectId {
    return identityOf(this.objId);
  }

  lifetimeGeneration(): number {
    return this.generation;
  }

  stat(options?: StatOptions): Stat {
    const gen = options?.lifetimeGeneration ?? this.generation;
    const res = native().statRootNative(this.handleId, gen, toNativeCaps(options?.capabilities));
    return toStat(res);
  }

  /** Resolve `name` under `profile`, read at most `maxBytes` bytes, and close the leaf handle. */
  openRead(profile: ProfileId, name: string, options?: ReadOptions): Buffer {
    const res = this.openReadWith(profile, name, options);
    res.handle.close();
    return res.bytes;
  }

  /** Resolve `name` under `profile` and return both the read bytes and open `HeldFile`. */
  openReadWith(profile: ProfileId, name: string, options?: ReadOptions): ReadResult {
    const res = native().openReadNative(this.handleId, profile, name, {
      maxBytes: options?.maxBytes,
      maxSymlinkHops: options?.maxSymlinkHops,
      capabilities: toNativeCaps(options?.capabilities),
    });
    if (
      !res.ok ||
      !res.data ||
      res.byteLength === undefined ||
      res.handleId === undefined ||
      res.lifetimeGeneration === undefined
    ) {
      throwFromNative(res.error);
    }
    return {
      bytes: res.data,
      byteLength: res.byteLength,
      handle: new HeldFile(
        res.handleId,
        res.lifetimeGeneration,
        heldIdentity(res.identity, res.identityError),
      ),
    };
  }

  /** Exclusively create a new regular file relative to this root (`create_exclusive`). */
  createExclusive(profile: ProfileId, name: string, options?: CreateOptions): HeldFile {
    const res = native().createExclusiveNative(this.handleId, profile, name, {
      maxSymlinkHops: options?.maxSymlinkHops,
      capabilities: toNativeCaps(options?.capabilities),
    });
    if (
      !res.ok ||
      res.handleId === undefined ||
      res.lifetimeGeneration === undefined
    ) {
      throwFromNative(res.error);
    }
    return new HeldFile(
      res.handleId,
      res.lifetimeGeneration,
      heldIdentity(res.identity, res.identityError),
    );
  }

  /** Enumerate immediate directory entries relative to this root (`read_dir`). */
  readDir(profile: ProfileId, name: string, options?: ReadDirOptions): DirEntry[] {
    const res = native().readDirNative(this.handleId, profile, name, {
      maxEntries: options?.maxEntries,
      maxSymlinkHops: options?.maxSymlinkHops,
      capabilities: toNativeCaps(options?.capabilities),
    });
    if (!res.ok || !res.entries) {
      throwFromNative(res.error);
    }
    return res.entries.map((e: NativeDirEntryDto) => ({
      name: e.name,
      kind: e.kind as FileKind,
    }));
  }

  /**
   * Resolve the start directory `name` under `profile`, then walk below it
   * without following any link (`walk`). Refuses the whole walk, with no
   * partial entries, on the first failure; see `FsprimsError.observedPath`.
   */
  walk(profile: ProfileId, name: string, options: WalkOptions): WalkResult {
    const res = native().walkNative(this.handleId, profile, name, {
      maxEntries: options.maxEntries,
      maxDepth: options.maxDepth,
      maxSymlinkHops: options.maxSymlinkHops,
      capabilities: toNativeCaps(options.capabilities),
    });
    if (!res.ok || !res.entries || !res.resolvedPath || res.depthPruned === undefined) {
      throwFromNative(res.error);
    }
    return {
      resolvedPath: res.resolvedPath,
      entries: res.entries.map((e: NativeWalkEntryDto) => ({
        observedPath: e.observedPath,
        kind: e.kind as FileKind,
        depth: e.depth,
        descent: e.descent as WalkDescent,
      })),
      depthPruned: res.depthPruned,
    };
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      native().closeRootNative(this.handleId);
    }
  }
}
