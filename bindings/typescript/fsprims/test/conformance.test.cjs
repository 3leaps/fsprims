// SPDX-License-Identifier: MIT OR Apache-2.0
"use strict";

const assert = require("node:assert");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const util = require("node:util");

const {
  FsprimsError,
  Root,
  admittedComponents,
  profileIds,
  sameObject,
  supportedProfileIds,
  validateObservedEntryName,
} = require(
  // The release smoke grades the installed package instead of the local build.
  process.env.FSPRIMS_CONFORMANCE_PACKAGE
    ? path.resolve(process.env.FSPRIMS_CONFORMANCE_PACKAGE)
    : "../dist/index.js",
);

const CORPUS_PATH = path.resolve(
  __dirname,
  "../../../../contract/crucible/schemas/filesystem-access/v0/cases.json",
);
const CLAIMS_PATH = path.resolve(__dirname, "../../../../conformance/claims.json");
const VECTORS_PATH = path.resolve(__dirname, "../../../../conformance/vectors.json");

function loadJson(p) {
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

function deepEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function parentPath(p) {
  const idx = p.lastIndexOf("/");
  return idx < 0 ? "" : p.slice(0, idx);
}

function joinPath(cur, comp) {
  return cur === "" ? comp : `${cur}/${comp}`;
}

function isDirKind(kind) {
  return kind === "directory" || kind === "mount_boundary";
}

function buildRecipeTree(nodes) {
  const tree = new Map();
  tree.set("", { path: "", kind: "directory", outside_root: false, byte_length: 0 });
  for (const n of nodes) {
    const item = { ...n };
    const anc = tree.get(parentPath(item.path));
    if (anc && anc.outside_root) {
      item.outside_root = true;
    }
    tree.set(item.path, item);
  }
  return tree;
}

function cloneTree(tree) {
  const out = new Map();
  for (const [k, v] of tree.entries()) {
    out.set(k, { ...v });
  }
  return out;
}

function outcomeFromError(err) {
  if (err instanceof FsprimsError) {
    const out = { outcome: "refused", category: err.category };
    if (err.reason) out.reason = err.reason;
    if (err.observedPath) out.observed_path = err.observedPath;
    return out;
  }
  throw err;
}

/** runtime.root_fs_refused_ops: operations refused on the root's filesystem type. */
function rootFsRefusedOps(c) {
  return new Set((c.runtime && c.runtime.root_fs_refused_ops) || []);
}

/**
 * runtime.mount_fs_refused_ops keyed by mount_boundary path (the interpreter's
 * _mount_fs_policy): operations refused on that mounted filesystem.
 */
function mountFsPolicy(c) {
  const policy = new Map();
  for (const item of (c.runtime && c.runtime.mount_fs_refused_ops) || []) {
    assert.ok(!policy.has(item.path), `duplicate mount_fs_refused_ops path: ${item.path}`);
    policy.set(item.path, new Set(item.refused_ops));
  }
  return policy;
}

/**
 * The refused-op set for the deepest mount enclosing p, else the root's
 * (the interpreter's _effective_fs_refused_ops).
 */
function effectiveFsRefusedOps(c, p, mountPolicy) {
  for (let cur = p; cur; cur = parentPath(cur)) {
    if (mountPolicy.has(cur)) return mountPolicy.get(cur);
  }
  return rootFsRefusedOps(c);
}

/** A live handle's stated metadata, or the interpreter's default. */
function heldMetadata(h) {
  const meta = (h && h.metadata) || {};
  const kind = meta.kind ?? "regular_file";
  return {
    kind,
    byte_length: kind === "regular_file" ? (meta.byte_length ?? 0) : undefined,
    mtime: meta.mtime ?? { seconds: "0", nanoseconds: 0 },
  };
}

function evaluateLogicalCase(c, tree) {
  const op = c.operation;
  const prof = c.profile;

  if (op === "stat" || op === "same_object") {
    const req = c.access_request;
    const table = new Map();
    for (const h of (c.runtime && c.runtime.live_handles) || []) {
      table.set(h.handle, h);
    }
    const lookup = (ref, gen) => {
      const item = table.get(ref);
      if (!item || item.generation !== gen) {
        throw new FsprimsError("io_error", undefined, "stale handle");
      }
      return item.object;
    };
    try {
      const caps = req.capabilities || {};
      if (op === "stat") {
        const left = lookup(req.handle, req.lifetime_generation);
        if (caps.no_xdev || caps.adversary === "concurrent_rename_resistant") {
          throw new FsprimsError("unsupported_capability", undefined, "unsupported");
        }
        if (rootFsRefusedOps(c).has(op)) {
          throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
        }
        // A handle without stated metadata is a regular file of length 0
        // with mtime 0 (the interpreter's default).
        const meta = heldMetadata(table.get(req.handle));
        const out = { outcome: "accepted", identity: left, kind: meta.kind, mtime: meta.mtime };
        if (meta.kind === "regular_file") out.byte_length = meta.byte_length;
        return out;
      }
      const left = lookup(req.left_handle, req.left_generation);
      const right = lookup(req.right_handle, req.right_generation);
      if (caps.no_xdev || caps.adversary === "concurrent_rename_resistant") {
        throw new FsprimsError("unsupported_capability", undefined, "unsupported");
      }
      if (rootFsRefusedOps(c).has(op)) {
        throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
      }
      if (left.kind !== right.kind) {
        throw new FsprimsError("unsupported_capability", undefined, "incompatible");
      }
      return { outcome: "accepted", same_object: deepEqual(left, right) };
    } catch (e) {
      return outcomeFromError(e);
    }
  }

  if (op === "open_root") {
    try {
      const req = c.access_request;
      const bindings = new Map();
      for (const b of (c.runtime && c.runtime.root_bindings) || []) {
        bindings.set(b.ref, b);
      }
      const binding = bindings.get(req.root_ref);
      if (!binding) {
        throw new FsprimsError("io_error", undefined, "unmapped root_ref");
      }
      const caps = req.capabilities || {};
      if (caps.no_xdev || caps.adversary === "concurrent_rename_resistant") {
        throw new FsprimsError("unsupported_capability", undefined, "unsupported");
      }
      const rootRefused = rootFsRefusedOps(c);
      if (rootRefused.has(op)) {
        throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
      }
      // Checking an expected identity needs stat on the root's filesystem.
      if (req.expected_identity != null && rootRefused.has("stat")) {
        throw new FsprimsError("unsupported_capability", undefined, "identity refused on filesystem type");
      }
      const node = tree.get(binding.path);
      if (!node) {
        throw new FsprimsError("not_found", undefined, "not found");
      }
      if (node.kind === "symlink") {
        throw new FsprimsError("policy_denied", "link_refused", "root symlink");
      }
      if (node.kind === "fifo") {
        throw new FsprimsError("policy_denied", "special_file", "root fifo");
      }
      if (!isDirKind(node.kind)) {
        throw new FsprimsError("wrong_type", undefined, "not a directory");
      }
      // An expected identity is checked against the opened root's observed
      // identity: none observed fails closed, a different one is a mismatch.
      if (req.expected_identity !== undefined) {
        if (binding.identity === undefined) {
          throw new FsprimsError("unsupported_capability", undefined, "identity unavailable");
        }
        if (!deepEqual(binding.identity, req.expected_identity)) {
          throw new FsprimsError("policy_denied", "identity_mismatch", "identity mismatch");
        }
      }
      return { outcome: "accepted", resolved_path: binding.path };
    } catch (e) {
      return outcomeFromError(e);
    }
  }

  try {
    const components = admittedComponents(c.name, prof, false);
    const caps = c.request || {};
    if (caps.adversary === "concurrent_rename_resistant") {
      throw new FsprimsError("unsupported_capability", undefined, "unsupported");
    }
    const noXdevAvail = Boolean(c.runtime && c.runtime.no_xdev_available);
    if (caps.no_xdev && !noXdevAvail) {
      throw new FsprimsError("unsupported_capability", undefined, "no_xdev unavailable");
    }
    if (rootFsRefusedOps(c).has(op)) {
      throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
    }
    const mountPolicy = mountFsPolicy(c);
    const fsRefused = (p) => effectiveFsRefusedOps(c, p, mountPolicy);
    const maxHops = c.max_symlink_hops ?? 40;

    const walk = (parts) => {
      let pending = [...parts];
      let current = "";
      let hops = 0;
      while (pending.length > 0) {
        const curNode = tree.get(current);
        if (!isDirKind(curNode.kind)) {
          throw new FsprimsError("wrong_type", undefined, "not a directory");
        }
        if (curNode.outside_root) {
          throw new FsprimsError("policy_denied", "escape", "outside root");
        }
        const comp = pending.shift();
        if (comp === ".") continue;
        if (comp === "..") {
          if (current === "") {
            throw new FsprimsError("policy_denied", "escape", "escape root");
          }
          current = parentPath(current);
          continue;
        }
        const nextPath = joinPath(current, comp);
        const node = tree.get(nextPath);
        if (!node) {
          throw new FsprimsError("not_found", undefined, "not found");
        }
        if (node.outside_root) {
          throw new FsprimsError("policy_denied", "escape", "outside root");
        }
        if (caps.no_xdev && node.kind === "mount_boundary") {
          throw new FsprimsError("policy_denied", "cross_device", "cross device");
        }
        if (node.kind === "symlink") {
          if (prof === "no-links/v0") {
            throw new FsprimsError("policy_denied", "link_refused", "symlink refused");
          }
          if (hops >= maxHops) {
            throw new FsprimsError("policy_denied", "hop_limit", "hop limit");
          }
          hops += 1;
          const targetParts = admittedComponents(node.target, prof, true);
          pending = [...targetParts, ...pending];
          continue;
        }
        if (node.kind === "fifo") {
          throw new FsprimsError("policy_denied", "special_file", "fifo");
        }
        current = nextPath;
      }
      return current;
    };

    if (op === "create_exclusive") {
      const dirPath = walk(components.slice(0, -1));
      if (!isDirKind(tree.get(dirPath).kind)) {
        throw new FsprimsError("wrong_type", undefined, "not a directory");
      }
      if (fsRefused(dirPath).has(op)) {
        throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
      }
      const leaf = components[components.length - 1];
      const target = joinPath(dirPath, leaf);
      if (leaf === "." || leaf === ".." || tree.has(target)) {
        throw new FsprimsError("already_exists", undefined, "exists");
      }
      tree.set(target, { path: target, kind: "regular_file", byte_length: 0 });
      if (c.runtime && c.runtime.fault_after_create) {
        throw new FsprimsError("unknown_mutation_outcome", undefined, "fault after create");
      }
      return { outcome: "accepted", resolved_path: target, mutation: "created" };
    }

    // Walk entry identity is selected before the start is resolved.
    if (op === "walk" && c.include_identity === true && !(c.runtime && c.runtime.walk_entry_identity_supported)) {
      throw new FsprimsError("unsupported_capability", undefined, "walk entry identity unsupported");
    }
    const resolved = walk(components);
    if (fsRefused(resolved).has(op)) {
      throw new FsprimsError("unsupported_capability", undefined, "refused on filesystem type");
    }
    const node = tree.get(resolved);
    if (op === "walk") {
      return evaluateLogicalWalk(c, tree, resolved, Boolean(caps.no_xdev), mountPolicy);
    }
    if (op === "read_dir") {
      if (!isDirKind(node.kind)) {
        throw new FsprimsError("wrong_type", undefined, "not a directory");
      }
      const maxEntries = c.max_entries ?? 131072;
      const keys = [...tree.keys()].sort();
      const entries = [];
      for (const k of keys) {
        const v = tree.get(k);
        if (!k || parentPath(k) !== resolved || v.outside_root) continue;
        const entryName = k.slice(k.lastIndexOf("/") + 1);
        validateObservedEntryName(entryName);
        let kind = v.kind;
        if (kind === "mount_boundary") kind = "directory";
        if (kind === "fifo") kind = "other";
        entries.push({ name: entryName, kind });
        if (entries.length > maxEntries) {
          throw new FsprimsError("bound_exceeded", undefined, "entry bound");
        }
      }
      return { outcome: "accepted", resolved_path: resolved, entries };
    }

    if (node.kind !== "regular_file") {
      throw new FsprimsError("wrong_type", undefined, "not regular");
    }
    const maxBytes = c.max_bytes ?? 9007199254740991;
    const len = node.byte_length ?? 0;
    if (len > maxBytes) {
      throw new FsprimsError("bound_exceeded", undefined, "byte bound");
    }
    return { outcome: "accepted", resolved_path: resolved, byte_length: len };
  } catch (e) {
    return outcomeFromError(e);
  }
}

/**
 * The contract's walk over the recipe tree from the resolved start directory,
 * depth first in name order (the interpreter's descend). Each observed entry
 * is checked in the interpreter's order: its name; for a directory below
 * max_depth, which must be descended, name admission, then a replace_on_descent
 * swap, a no_xdev mount crossing and a mount whose filesystem refuses walk (or
 * stat, under include_identity); then its own identity under include_identity;
 * then the max_entries bound. The directory is descended right after. So a
 * required-descent refusal wins over the identity refusal, and every refusal of
 * an entry wins over bound_exceeded. Filesystem-type and identity refusals
 * carry no observed_path.
 */
function evaluateLogicalWalk(c, tree, resolved, noXdev, mountPolicy) {
  const refuse = (category, reason, observed) =>
    new FsprimsError(category, reason, "walk refusal", undefined, observed);
  const unsupported = (why) => new FsprimsError("unsupported_capability", undefined, why);
  const fsRefused = (p) => effectiveFsRefusedOps(c, p, mountPolicy);
  if (!isDirKind(tree.get(resolved).kind)) {
    throw new FsprimsError("wrong_type", undefined, "not a directory");
  }
  const includeIdentity = c.include_identity ?? false;
  assert.strictEqual(typeof includeIdentity, "boolean", `${c.id}: invalid include_identity`);
  if (includeIdentity) {
    if (!(c.runtime && c.runtime.walk_entry_identity_supported)) {
      throw unsupported("walk entry identity unsupported");
    }
    if (fsRefused(resolved).has("stat")) {
      throw unsupported("identity refused on filesystem type");
    }
  }
  const replaced = new Map(
    ((c.runtime && c.runtime.replace_on_descent) || []).map((n) => [n.path, n.kind]),
  );
  const split = (p) => (p === "" ? [] : p.split("/"));
  const keys = [...tree.keys()].sort();
  const entries = [];
  let depthPruned = false;

  const admit = (k, v, kind, depth, descent) => {
    const entry = { observed_path: split(k), kind, depth, descent };
    if (includeIdentity) {
      if (fsRefused(k).has("stat")) throw unsupported("identity refused on filesystem type");
      if (v.identity === undefined) throw unsupported("no identity");
      entry.identity = v.identity;
    }
    entries.push(entry);
    if (entries.length > c.max_entries) {
      throw new FsprimsError("bound_exceeded", undefined, "entry bound");
    }
  };

  const descend = (dir, depth) => {
    for (const k of keys) {
      const v = tree.get(k);
      if (!k || parentPath(k) !== dir || v.outside_root) continue;
      const entryName = k.slice(k.lastIndexOf("/") + 1);
      try {
        validateObservedEntryName(entryName);
      } catch {
        throw refuse("invalid_name", undefined, split(dir));
      }
      if (!isDirKind(v.kind)) {
        admit(k, v, v.kind === "fifo" ? "other" : v.kind, depth, "not_applicable");
        continue;
      }
      if (depth >= c.max_depth) {
        // Entry identity of a pruned mount point is the mounted root's, so
        // asking for it crosses the mount.
        if (includeIdentity && noXdev && v.kind === "mount_boundary") {
          throw refuse("policy_denied", "cross_device", split(k));
        }
        depthPruned = true;
        admit(k, v, "directory", depth, "not_descended_depth_limit");
        continue;
      }
      try {
        admittedComponents(entryName, "no-links/v0", false);
      } catch {
        throw refuse("invalid_name", undefined, split(k));
      }
      const now = replaced.get(k);
      if (now === "symlink") throw refuse("policy_denied", "link_refused", split(k));
      if (now === "fifo") throw refuse("policy_denied", "special_file", split(k));
      if (now !== undefined) throw refuse("wrong_type", undefined, split(k));
      if (v.kind === "mount_boundary") {
        if (noXdev) throw refuse("policy_denied", "cross_device", split(k));
        const mountRefused = mountPolicy.get(k) || new Set();
        if (mountRefused.has("walk") || (includeIdentity && mountRefused.has("stat"))) {
          throw unsupported("mount refused on filesystem type");
        }
      }
      admit(k, v, "directory", depth, "descended");
      descend(k, depth + 1);
    }
  };
  descend(resolved, 1);
  return {
    outcome: "accepted",
    resolved_path: resolved,
    walk_entries: entries,
    depth_pruned: depthPruned,
  };
}

/**
 * Walk entries compare as a multiset of (observed_path, kind, depth, descent,
 * identity); identity is absent unless include_identity asked for it.
 */
function sortedWalkRows(entries) {
  return [...(entries || [])]
    .map((e) =>
      JSON.stringify([
        e.observed_path,
        e.kind,
        e.depth,
        e.descent,
        e.identity === undefined ? null : canonicalJson(e.identity),
      ]),
    )
    .sort();
}

function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/**
 * Every failed check for one job. A check names the grader stage that caught
 * the failure (outcome, category, reason, observed_path, byte_length,
 * mutation, entries, depth_pruned, fields, identity, same_object, kind,
 * mtime, resolved_path, preserves_nodes, snapshot), so a
 * negative control can assert which check caught it.
 */
class Grade {
  constructor(id) {
    this.id = id;
    this.failures = [];
  }

  fail(check, msg) {
    this.failures.push([check, msg]);
  }

  ok() {
    return this.failures.length === 0;
  }

  caughtBy(check) {
    return this.failures.some(([c]) => c === check);
  }

  toString() {
    return [`${this.id}:`, ...this.failures.map(([c, m]) => `  [${c}] ${m}`)].join("\n");
  }
}

/** read_dir order is unspecified (F4): listings compare order-insensitively. */
function sortedEntries(entries) {
  return [...(entries || [])]
    .map((e) => ({ name: e.name, kind: e.kind }))
    .sort((a, b) => (a.name !== b.name ? (a.name < b.name ? -1 : 1) : a.kind < b.kind ? -1 : 1));
}

/**
 * Check actual against exp. The logical model also compares resolved_path and
 * the symbolic identity literally; the native grader checks both against the
 * materialized tree instead.
 */
function compareOutcome(g, exp, actual, logical) {
  if (actual.outcome !== exp.outcome) {
    g.fail(
      "outcome",
      `outcome=${actual.outcome} (${actual.category}/${actual.reason}), want ${exp.outcome} (${exp.category}/${exp.reason})`,
    );
    return;
  }
  if (exp.category !== undefined && actual.category !== exp.category) {
    g.fail("category", `${actual.category}, want ${exp.category}`);
  }
  if (exp.reason !== undefined && actual.reason !== exp.reason) {
    g.fail("reason", `${actual.reason}, want ${exp.reason}`);
  }
  // A refused walk names its observation where the contract states one
  // (fsprims always attaches it), and never on the categories that must omit it.
  if (exp.observed_path !== undefined && !deepEqual(actual.observed_path, exp.observed_path)) {
    g.fail(
      "observed_path",
      `${JSON.stringify(actual.observed_path)}, want ${JSON.stringify(exp.observed_path)}`,
    );
  }
  if (
    (actual.category === "bound_exceeded" || actual.category === "unsupported_capability") &&
    actual.observed_path !== undefined
  ) {
    g.fail("observed_path", `${actual.category} carries observed_path ${actual.observed_path}`);
  }
  if (logical && exp.resolved_path !== undefined && actual.resolved_path !== exp.resolved_path) {
    g.fail("resolved_path", `${actual.resolved_path}, want ${exp.resolved_path}`);
  }
  if (logical && exp.identity !== undefined && !deepEqual(actual.identity, exp.identity)) {
    g.fail("identity", `${JSON.stringify(actual.identity)}, want ${JSON.stringify(exp.identity)}`);
  }
  if (exp.byte_length !== undefined && actual.byte_length !== exp.byte_length) {
    g.fail("byte_length", `${actual.byte_length}, want ${exp.byte_length}`);
  }
  if (exp.mutation !== undefined && actual.mutation !== exp.mutation) {
    g.fail("mutation", `${actual.mutation}, want ${exp.mutation}`);
  }
  const walkShape =
    actual.walk_entries !== undefined ||
    (exp.entries || []).some((e) => e.observed_path !== undefined);
  if (walkShape) {
    if (
      exp.entries !== undefined &&
      !deepEqual(sortedWalkRows(actual.walk_entries), sortedWalkRows(exp.entries))
    ) {
      g.fail(
        "entries",
        `${JSON.stringify(actual.walk_entries)}, want ${JSON.stringify(exp.entries)} (any order)`,
      );
    }
    if (exp.depth_pruned !== undefined && actual.depth_pruned !== exp.depth_pruned) {
      g.fail("depth_pruned", `${actual.depth_pruned}, want ${exp.depth_pruned}`);
    }
  } else if (
    exp.entries !== undefined &&
    (actual.entries === undefined ||
      !deepEqual(sortedEntries(actual.entries), sortedEntries(exp.entries)))
  ) {
    g.fail(
      "entries",
      `${JSON.stringify(actual.entries)}, want ${JSON.stringify(exp.entries)} (any order)`,
    );
  }
  if (exp.same_object !== undefined && actual.same_object !== exp.same_object) {
    g.fail("same_object", `${actual.same_object}, want ${exp.same_object}`);
  }
  // stat reports kind and mtime, and byte_length for, and only for, a
  // regular file. The native grader checks mtime against the host instead.
  if (exp.kind !== undefined && actual.kind !== exp.kind) {
    g.fail("kind", `${actual.kind}, want ${exp.kind}`);
  }
  if (exp.outcome === "accepted" && exp.kind !== undefined) {
    if (exp.byte_length === undefined && actual.byte_length !== undefined) {
      g.fail("byte_length", `a ${exp.kind} result carries byte_length ${actual.byte_length}`);
    }
    if (exp.mtime === undefined) g.fail("mtime", `an accepted ${exp.kind} expectation states no mtime`);
  }
  if (logical && exp.mtime !== undefined && !deepEqual(actual.mtime, exp.mtime)) {
    g.fail("mtime", `${JSON.stringify(actual.mtime)}, want ${JSON.stringify(exp.mtime)}`);
  }
}

// Reasons a job is not executed natively. These are the only native skips.
const SKIP_FAULT_INJECTION =
  "no post-create fault injection seam is reachable from integration tests";
const SKIP_UNMAPPED_REF =
  "open_root takes a path; resolving a root_ref binding is the caller's, so an unmapped reference has no native form";
const SKIP_FIFO_WINDOWS = "Windows has no FIFOs";
const SKIP_NUL_LINK_TARGET = "a symbolic link target cannot contain NUL";
const SKIP_WALK_REPLACE =
  "replacing a directory between its observation and its descent needs a hook inside walk; the Rust unit test walk_descent_into_replaced_directory_is_refused covers it";
const SKIP_FS_TYPE_INJECTION =
  "a filesystem-type refusal needs a filesystem of that type; the fsprims-root fstype_policy tests and the filesystem-type fault-seam unit tests cover it natively";
const SKIP_NO_WALK_IDENTITY =
  "the API offers no walk entry identity, so no native request can ask for it";
const SKIP_ID_UNAVAILABLE =
  "a local directory always exposes its handle identity, so an absent observed identity is a logical-evaluator control";

function rootBinding(c) {
  const rootRef = c.access_request && c.access_request.root_ref;
  return ((c.runtime && c.runtime.root_bindings) || []).find((b) => b.ref === rootRef);
}

/**
 * Why c cannot be executed natively on this host, or undefined. A
 * mount_boundary materializes as a plain directory and every no_xdev request
 * is refused before resolution, so those recipes run.
 */
function nativeSkipReason(c) {
  const nonEmpty = (v) => Array.isArray(v) && v.length > 0;
  if (c.runtime && (nonEmpty(c.runtime.root_fs_refused_ops) || nonEmpty(c.runtime.mount_fs_refused_ops))) {
    return SKIP_FS_TYPE_INJECTION;
  }
  if (c.operation === "walk" && c.include_identity === true) return SKIP_NO_WALK_IDENTITY;
  if (c.runtime && c.runtime.fault_after_create) return SKIP_FAULT_INJECTION;
  if (c.runtime && c.runtime.replace_on_descent) return SKIP_WALK_REPLACE;
  if (c.operation === "open_root") {
    const binding = rootBinding(c);
    if (!binding) return SKIP_UNMAPPED_REF;
    if (
      c.access_request.expected_identity !== undefined &&
      binding.identity === undefined &&
      buildRecipeTree(c.recipe).has(binding.path)
    ) {
      return SKIP_ID_UNAVAILABLE;
    }
  }
  for (const n of c.recipe) {
    if (n.kind === "fifo" && process.platform === "win32") return SKIP_FIFO_WINDOWS;
    if (n.kind === "symlink" && n.target.includes("\0")) return SKIP_NUL_LINK_TARGET;
  }
  return undefined;
}

const CLAIM_SKIPS_UNIX = {
  "as_vendored/malformed-link-target": SKIP_NUL_LINK_TARGET,
  "as_vendored/create-unknown-mutation": SKIP_FAULT_INJECTION,
  "as_vendored/root-unmapped-reference": SKIP_UNMAPPED_REF,
  "as_vendored/root-unmapped-no-xdev": SKIP_UNMAPPED_REF,
  "as_vendored/root-unmapped-concurrent": SKIP_UNMAPPED_REF,
  "as_vendored/walk-dir-replaced-by-link": SKIP_WALK_REPLACE,
  "as_vendored/fs-type-root-unrecognized-refuses-open-read": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-identity-refused-stat": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-create-refused-preserves-tree": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-walk-traversed-mount-refuses-whole-walk": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-plain-walk-across-identity-refused-mount": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-expected-identity-open-root-refused": SKIP_FS_TYPE_INJECTION,
  "as_vendored/fs-type-create-in-refused-mount-preserves-tree": SKIP_FS_TYPE_INJECTION,
  "as_vendored/walk-identity-traversed-mount-refuses-whole-walk": SKIP_FS_TYPE_INJECTION,
  "as_vendored/walk-identity-unsupported-refuses-whole-walk": SKIP_NO_WALK_IDENTITY,
  "refused/walk-identity-opt-in-nested": SKIP_NO_WALK_IDENTITY,
  "refused/walk-identity-cross-mount-reports-mounted-root": SKIP_NO_WALK_IDENTITY,
  "as_vendored/walk-identity-unsupported-on-identity-complete-tree": SKIP_NO_WALK_IDENTITY,
  "refused/walk-identity-supported-on-identity-complete-tree": SKIP_NO_WALK_IDENTITY,
  "as_vendored/walk-identity-unsupported-precedes-missing-start": SKIP_NO_WALK_IDENTITY,
  "refused/walk-identity-pruned-mount-no-xdev-refused": SKIP_NO_WALK_IDENTITY,
  "as_vendored/root-expected-identity-observation-unavailable": SKIP_ID_UNAVAILABLE,
};

/** Exact per-OS sets of claimed vendored jobs not executed natively, with reasons. */
const EXPECTED_CLAIM_SKIPS = {
  darwin: CLAIM_SKIPS_UNIX,
  linux: CLAIM_SKIPS_UNIX,
  win32: {
    ...CLAIM_SKIPS_UNIX,
    "as_vendored/fifo-root": SKIP_FIFO_WINDOWS,
    "as_vendored/fifo-leaf-containment": SKIP_FIFO_WINDOWS,
    "as_vendored/fifo-component": SKIP_FIFO_WINDOWS,
    "as_vendored/read-dir-observes-fifo": SKIP_FIFO_WINDOWS,
    "as_vendored/walk-observes-fifo": SKIP_FIFO_WINDOWS,
  },
};

function expectedSkips(table) {
  const want = table[process.platform];
  assert.ok(want, `no expected native skip set for ${process.platform}`);
  return want;
}

/**
 * What a regular-file recipe node materializes to: its stated byte_length of
 * "x", or else a non-empty text unique to its path. No expectation depends on
 * the length of a file whose recipe omits byte_length
 * (checkFixtureContentsLeaveExpectationsIntact), so distinct contents let the
 * grader tell objects apart and make truncation or overwrite visible.
 */
function fixtureContents(n) {
  if (n.byte_length !== undefined) return Buffer.alloc(n.byte_length, 0x78);
  return Buffer.from(`fsprims fixture ${n.path}\n`);
}

function checkFixtureContentsLeaveExpectationsIntact(cases) {
  for (const c of cases) {
    if (c.max_bytes === undefined && c.expected.byte_length === undefined) continue;
    for (const n of c.recipe) {
      assert.ok(
        n.kind !== "regular_file" || n.byte_length !== undefined,
        `${c.id}: ${n.path} omits byte_length but the case depends on file length`,
      );
    }
  }
}

function materializeNode(baseDir, n) {
  const full = path.join(baseDir, ...n.path.split("/"));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  if (n.kind === "directory" || n.kind === "mount_boundary") {
    fs.mkdirSync(full, { recursive: true });
  } else if (n.kind === "regular_file") {
    fs.writeFileSync(full, fixtureContents(n));
  } else if (n.kind === "symlink") {
    if (process.platform === "win32") {
      // A Windows link is typed when it is made: a directory link if its
      // target is a directory by then, else a file link (Deno does not
      // detect the type itself).
      let isDir = false;
      try {
        isDir = fs.statSync(path.resolve(path.dirname(full), n.target)).isDirectory();
      } catch {
        // Dangling for now: a file link.
      }
      // Windows reads a link's stored target with backslash separators;
      // Node converts, Deno stores the string as given.
      fs.symlinkSync(n.target.replace(/\//g, "\\"), full, isDir ? "dir" : "file");
    } else {
      fs.symlinkSync(n.target, full);
    }
  } else if (n.kind === "fifo") {
    execFileSync("mkfifo", [full]);
  } else {
    throw new Error(`unknown recipe node kind ${n.kind}`);
  }
}

/**
 * Materialize recipe nodes, links last. On Windows a link is made only once
 * its target exists where it can (so a chain of links to a directory is all
 * directory links); links whose targets never appear are made last.
 */
function materializeAll(nodes, baseOf) {
  let pending = [];
  for (const n of nodes) {
    if (n.kind === "symlink") pending.push(n);
    else materializeNode(baseOf(n), n);
  }
  const targetExists = (n) => {
    const full = path.join(baseOf(n), ...n.path.split("/"));
    try {
      fs.statSync(path.resolve(path.dirname(full), n.target));
      return true;
    } catch {
      return false;
    }
  };
  while (pending.length > 0) {
    const ready =
      process.platform === "win32" ? pending.filter(targetExists) : pending.slice();
    const batch = ready.length > 0 ? ready : pending;
    for (const n of batch) materializeNode(baseOf(n), n);
    pending = pending.filter((n) => !batch.includes(n));
  }
}

/** Build the recipe with the root at work/root and outside-root nodes under work. */
function materializeRecipe(c, work) {
  const rootDir = path.join(work, "root");
  fs.mkdirSync(rootDir, { recursive: true });
  const tree = buildRecipeTree(c.recipe);
  materializeAll(c.recipe, (n) => (tree.get(n.path).outside_root ? work : rootDir));
  return rootDir;
}

/**
 * Every node under dir, without following links: relative path -> {kind,
 * size, content, target}. It covers the root and outside-root nodes alike.
 */
function snapshotTree(dir) {
  const out = {};
  const walk = (cur) => {
    for (const entry of fs.readdirSync(cur)) {
      const full = path.join(cur, entry);
      const st = fs.lstatSync(full);
      const rel = path.relative(dir, full).split(path.sep).join("/");
      const node = { kind: "other", size: 0, content: "", target: "" };
      if (st.isSymbolicLink()) {
        node.kind = "symlink";
        node.target = fs.readlinkSync(full);
      } else if (st.isDirectory()) {
        node.kind = "directory";
      } else if (st.isFile()) {
        node.kind = "regular_file";
        node.size = st.size;
        node.content = fs.readFileSync(full).toString("hex");
      }
      out[rel] = node;
      if (node.kind === "directory") walk(full);
    }
  };
  walk(dir);
  return out;
}

/** Fail the snapshot check unless after is before plus exactly added. */
function compareSnapshots(g, before, after, added) {
  const want = { ...before };
  for (const [k, v] of Object.entries(added)) {
    if (k in before) g.fail("snapshot", `${k} existed before the operation`);
    want[k] = v;
  }
  const diffs = [];
  for (const k of [...new Set([...Object.keys(want), ...Object.keys(after)])].sort()) {
    if (!(k in after)) diffs.push(`missing ${k} (want ${JSON.stringify(want[k])})`);
    else if (!(k in want)) diffs.push(`unexpected ${k} = ${JSON.stringify(after[k])}`);
    else if (!deepEqual(after[k], want[k])) {
      diffs.push(`changed ${k}: ${JSON.stringify(after[k])}, want ${JSON.stringify(want[k])}`);
    }
  }
  if (diffs.length > 0) g.fail("snapshot", `materialized tree changed: ${diffs.join("; ")}`);
}

/**
 * Low 64 bits of a Windows FILE_ID_128 (hex of its 16 bytes in memory order;
 * the identifier is little-endian), the value Node reports as `ino`.
 */
function fileIdLow64(hex) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  }
  return v;
}

/**
 * Compare identity with an independent stat of p that does not go through
 * fsprims: device and inode from lstat on Unix; on Windows, Node's ino
 * against the low 64 bits of the FILE_ID_128.
 */
function checkIdentityAt(g, check, p, identity) {
  let st;
  try {
    st = hostStat(p, process.platform === "win32");
  } catch (e) {
    g.fail(check, `independent stat of ${p}: ${e.message}`);
    return;
  }
  if (!identity) {
    g.fail(check, "no identity returned");
  } else if (identity.kind === "unix") {
    if (identity.device !== String(st.dev) || identity.inode !== String(st.ino)) {
      g.fail(
        check,
        `identity ${JSON.stringify(identity)} is not dev=${st.dev} ino=${st.ino} of ${p}`,
      );
    }
  } else if (fileIdLow64(identity.file_id_128) !== st.ino) {
    g.fail(check, `identity ${JSON.stringify(identity)} is not ino=${st.ino} of ${p}`);
  }
}

// Deno on Windows reports ino through a double, so above 2^53 it is not
// exact. There the independent stat comes from Node, which reports it exactly.
const EXACT_STAT_VIA_NODE = typeof Deno !== "undefined" && process.platform === "win32";
const EXACT_STAT_SCRIPT =
  "const fs=require('node:fs');const [p,f]=process.argv.slice(1);" +
  "const st=f==='1'?fs.statSync(p,{bigint:true}):fs.lstatSync(p,{bigint:true});" +
  "process.stdout.write(st.dev+' '+st.ino);";

/** dev and ino of p, exact, from a stat that does not go through fsprims. */
function hostStat(p, follow) {
  if (EXACT_STAT_VIA_NODE) {
    const out = execFileSync("node", ["-e", EXACT_STAT_SCRIPT, p, follow ? "1" : "0"], {
      encoding: "utf8",
    });
    const [dev, ino] = out.trim().split(" ");
    return { dev: BigInt(dev), ino: BigInt(ino) };
  }
  const st = follow ? fs.statSync(p, { bigint: true }) : fs.lstatSync(p, { bigint: true });
  return { dev: st.dev, ino: st.ino };
}

// Bun and Deno neither set nor report a pre-1970 time as Node does, so
// there recipe mtimes are set, and host mtimes read, by Node.
const MTIME_VIA_NODE = typeof Deno !== "undefined" || process.versions.bun !== undefined;
const SET_MTIME_SCRIPT =
  "const t=new Date(Number(process.argv[2]));require('node:fs').utimesSync(process.argv[1],t,t);";
const HOST_MTIME_SCRIPT =
  "process.stdout.write(String(require('node:fs').lstatSync(process.argv[1],{bigint:true}).mtimeNs));";

/** The mtime of p in nanoseconds, exact, from an lstat that does not go through fsprims. */
function hostMtimeNs(p) {
  if (MTIME_VIA_NODE) {
    return BigInt(execFileSync("node", ["-e", HOST_MTIME_SCRIPT, p], { encoding: "utf8" }).trim());
  }
  return fs.lstatSync(p, { bigint: true }).mtimeNs;
}

/**
 * Set the modification time of the object at p, a recipe node that is not a
 * link, to a wire mtime floored to the millisecond (toward the past, so a
 * pre-1970 time stays pre-1970), and check that the host holds exactly that.
 * Returns whether the host holds the stated value itself.
 */
function setRecipeMtime(p, m) {
  const ms = BigInt(m.seconds) * 1000n + BigInt(Math.floor(m.nanoseconds / 1e6));
  // On Windows, Node neither sets nor reads a pre-1970 time: both wrap to
  // an unsigned value. Leave the host's own mtime in place, so the result is
  // still graded against an independent host read, not the literal.
  if (ms < 0n && process.platform === "win32") {
    return false;
  }
  if (MTIME_VIA_NODE) {
    execFileSync("node", ["-e", SET_MTIME_SCRIPT, p, String(ms)]);
  } else {
    const t = new Date(Number(ms));
    fs.utimesSync(p, t, t);
  }
  const held = hostMtimeNs(p);
  assert.strictEqual(held, ms * 1000000n, `recipe mtime of ${p}`);
  return held === BigInt(m.seconds) * 1000000000n + BigInt(m.nanoseconds);
}

/** The fields of a stat result: byteLength for, and only for, a regular file. */
function statFields(kind) {
  return kind === "regular_file"
    ? ["byteLength", "identity", "kind", "mtime"]
    : ["identity", "kind", "mtime"];
}

/**
 * Check an accepted stat's kind, byte_length and mtime against an
 * independent lstat of the bound object. The host reports mtime exactly in
 * nanoseconds; the wire seconds are floored, so nanoseconds stay 0..999999999.
 */
function checkStatAt(g, p, actual) {
  let st;
  try {
    st = fs.lstatSync(p, { bigint: true });
  } catch (e) {
    g.fail("kind", `independent lstat of ${p}: ${e.message}`);
    return;
  }
  const kind = entryKind(st);
  if (actual.kind !== kind) g.fail("kind", `stat kind ${actual.kind}, but the bound object is ${kind}`);
  if (kind !== "regular_file") {
    if (actual.byte_length !== undefined) {
      g.fail("byte_length", `a ${kind} carries byte_length ${actual.byte_length}`);
    }
  } else if (actual.byte_length === undefined || BigInt(actual.byte_length) !== st.size) {
    g.fail("byte_length", `byte_length ${actual.byte_length} is not the length ${st.size} of ${p}`);
  }
  const ns = hostMtimeNs(p);
  let seconds = ns / 1000000000n;
  if (ns < 0n && seconds * 1000000000n !== ns) seconds -= 1n;
  const want = { seconds: String(seconds), nanoseconds: Number(ns - seconds * 1000000000n) };
  if (!deepEqual(actual.mtime, want)) {
    g.fail("mtime", `mtime ${JSON.stringify(actual.mtime)} is not the mtime ${JSON.stringify(want)} of ${p}`);
  } else {
    checkFields(g, "stat mtime", actual.mtime, ["nanoseconds", "seconds"]);
  }
}

function entryKind(st) {
  if (st.isSymbolicLink()) return "symlink";
  if (st.isDirectory()) return "directory";
  if (st.isFile()) return "regular_file";
  return "other";
}

/**
 * The three path operations. The grader drives fsprims and the negative
 * controls' broken adapters through this one interface. An accepted read or
 * create reports the returned handle's identity.
 */
const FSPRIMS = {
  openRead(root, _rootDir, profile, name, opts) {
    const res = root.openReadWith(profile, name, opts);
    const identity = res.handle.identity();
    res.handle.close();
    return { bytes: res.bytes, identity };
  },
  createExclusive(root, _rootDir, profile, name, opts) {
    const hf = root.createExclusive(profile, name, opts);
    const identity = hf.identity();
    hf.close();
    return { identity };
  },
  readDir(root, _rootDir, profile, name, opts) {
    return root.readDir(profile, name, opts);
  },
  walk(root, _rootDir, profile, name, opts) {
    return root.walk(profile, name, opts);
  },
};

/** An independent no-follow walk of the materialized tree, using node:fs only. */
function hostWalk(rootDir, start, maxDepth) {
  const rows = [];
  const work = [[start, 0]];
  while (work.length > 0) {
    const [dir, depth] = work.pop();
    const host = path.join(rootDir, ...dir);
    for (const name of fs.readdirSync(host)) {
      const kind = entryKind(fs.lstatSync(path.join(host, name)));
      const p = [...dir, name];
      const d = depth + 1;
      let descent = "not_applicable";
      if (kind === "directory" && d < maxDepth) {
        work.push([p, d]);
        descent = "descended";
      } else if (kind === "directory") {
        descent = "not_descended_depth_limit";
      }
      rows.push({ observed_path: p, kind, depth: d, descent });
    }
  }
  return rows;
}

/** Host path of the accepted expectation's resolved_path under base; undefined for a refusal. */
function expectedHostPath(g, base, exp) {
  if (exp.outcome !== "accepted") return undefined;
  if (exp.resolved_path === undefined) {
    g.fail("resolved_path", "accepted expectation states no resolved_path");
    return undefined;
  }
  return path.join(base, ...exp.resolved_path.split("/"));
}

function tryOp(fn) {
  try {
    return fn();
  } catch (e) {
    return outcomeFromError(e);
  }
}

function capsOf(raw) {
  return raw ? { noXdev: raw.no_xdev, adversary: raw.adversary } : undefined;
}

/**
 * Materialize c in a fresh directory, run it natively and grade the outcome,
 * the object reached and the tree. Path operations go through adapter.
 */
function gradeNative(c, adapter) {
  const g = new Grade(c.id);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-"));
  try {
    if (c.operation === "open_root") gradeOpenRoot(g, c, work);
    else if (c.operation === "stat" || c.operation === "same_object") gradeHeldHandle(g, c, work);
    else gradePathOp(g, nativeExpectation(c), work, adapter);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
  return g;
}

/**
 * The case with the expectation this host must meet natively. On Windows every
 * reparse point met under no-links/v0 is refused as reparse_refused
 * (filesystem-access.md, no-links/v0); the portable recipe states link_refused.
 */
function nativeExpectation(c) {
  if (
    process.platform === "win32" &&
    c.profile === "no-links/v0" &&
    c.expected.reason === "link_refused"
  ) {
    return { ...c, expected: { ...c.expected, reason: "reparse_refused" } };
  }
  return c;
}

function gradeOpenRoot(g, c, work) {
  const ws = path.join(work, "workspace");
  fs.mkdirSync(ws, { recursive: true });
  materializeAll(c.recipe, () => ws);
  const req = c.access_request;
  const binding = rootBinding(c);
  assert.ok(binding, `${c.id}: unmapped root_ref reached the native grader`);
  const targetFull = path.join(ws, ...binding.path.split("/"));
  // The recipe's symbolic identities say whether expected_identity matches the
  // bound object; the request carries the materialized identity or a
  // mismatching one accordingly.
  let expectedIdentity;
  if (req.expected_identity) {
    try {
      const probe = Root.open(targetFull);
      const actualId = probe.identity();
      probe.close();
      if (deepEqual(binding.identity, req.expected_identity)) {
        expectedIdentity = actualId;
      } else if (actualId.kind === "unix") {
        expectedIdentity = { ...actualId, inode: `${actualId.inode}999` };
      } else {
        const first = (parseInt(actualId.file_id_128.slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, "0");
        expectedIdentity = { ...actualId, file_id_128: `${first}${actualId.file_id_128.slice(2)}` };
      }
    } catch {
      // The graded open reports the refusal, with the request's identity:
      // a refusal of the open precedes the identity check.
      expectedIdentity = req.expected_identity;
    }
  }
  const before = snapshotTree(work);
  const actual = tryOp(() => {
    const r = Root.open(targetFull, { capabilities: capsOf(req.capabilities), expectedIdentity });
    const p = expectedHostPath(g, ws, c.expected);
    if (p !== undefined) checkIdentityAt(g, "resolved_path", p, r.identity());
    r.close();
    return { outcome: "accepted" };
  });
  compareSnapshots(g, before, snapshotTree(work), {});
  compareOutcome(g, c.expected, actual, false);
}

function gradeHeldHandle(g, c, work) {
  const rootDir = materializeRecipe(c, work);
  fs.writeFileSync(path.join(rootDir, "__alt_object__"), "alt");
  const root = Root.open(rootDir);
  const opened = [];
  try {
    // Handle acquisition is setup, not the graded operation: stat and
    // same_object take no profile, so acquire under the supported profile.
    const acquire = (name) => {
      const hf = root.openReadWith("containment/v0", name).handle;
      opened.push(hf);
      return hf;
    };
    const bound = new Map();
    const handles = (c.runtime && c.runtime.live_handles) || [];
    handles.forEach((h, i) => {
      const name = i > 0 && !deepEqual(h.object, handles[0].object) ? "__alt_object__" : c.name;
      const hostPath = path.join(rootDir, ...name.split("/"));
      const meta = h.metadata || {};
      // The stated mtime is compared literally where the host holds it.
      const literalMtime =
        meta.mtime !== undefined && setRecipeMtime(hostPath, meta.mtime) ? meta.mtime : undefined;
      let hf;
      if (meta.kind === "directory") {
        // A held directory is a Root, bound through the API's other stat.
        assert.strictEqual(c.operation, "stat", `${c.id}: a directory handle is bound only for stat`);
        hf = Root.open(hostPath);
        opened.push(hf);
      } else {
        hf = acquire(name);
      }
      bound.set(h.handle, {
        hf,
        recipeGen: h.generation,
        live: true,
        hostPath,
        object: h.object,
        literalMtime,
      });
    });
    // A reference with no live handle is a handle that has been closed; it is
    // passed with its own generation.
    const ref = (handleRef) => {
      if (!bound.has(handleRef)) {
        const hf = acquire(c.name);
        hf.close();
        bound.set(handleRef, { hf, live: false, hostPath: path.join(rootDir, c.name) });
      }
      return bound.get(handleRef);
    };
    // A request generation that differs from the live one is a stale reference.
    const gen = (b, reqGen) =>
      b.live && reqGen !== b.recipeGen
        ? b.hf.lifetimeGeneration() + 999
        : b.hf.lifetimeGeneration();
    const req = c.access_request;
    const caps = capsOf(req.capabilities);

    const before = snapshotTree(work);
    let actual;
    if (c.operation === "stat") {
      const b = ref(req.handle);
      actual = tryOp(() => {
        const st = b.hf.stat({
          lifetimeGeneration: gen(b, req.lifetime_generation),
          capabilities: caps,
        });
        const out = {
          outcome: "accepted",
          nativeIdentity: st.identity,
          kind: st.kind,
          mtime: st.mtime,
        };
        if ("byteLength" in st) out.byte_length = st.byteLength;
        checkFields(g, "stat result", st, statFields(st.kind));
        return out;
      });
      if (actual.outcome === "accepted") {
        checkStatAt(g, b.hostPath, actual);
        // The expected mtime is the one stated for the bound handle.
        if (c.expected.mtime !== undefined) {
          const stated = (handles.find((h) => h.handle === req.handle) || {}).metadata;
          assert.deepStrictEqual(c.expected.mtime, stated && stated.mtime, `${c.id}: expected mtime`);
          if (b.literalMtime !== undefined && !deepEqual(actual.mtime, b.literalMtime)) {
            g.fail("mtime", `${JSON.stringify(actual.mtime)}, want ${JSON.stringify(b.literalMtime)}`);
          }
        }
        // The expected identity is the symbolic object bound to the handle;
        // natively it is the materialized object's identity.
        if (c.expected.identity !== undefined) {
          assert.deepStrictEqual(c.expected.identity, b.object, `${c.id}: expected identity`);
        }
        if (!deepEqual(actual.nativeIdentity, b.hf.identity())) {
          g.fail(
            "identity",
            `stat identity ${JSON.stringify(actual.nativeIdentity)} is not the held handle's identity ${JSON.stringify(b.hf.identity())}`,
          );
        }
        checkIdentityAt(g, "identity", b.hostPath, actual.nativeIdentity);
      }
    } else {
      const left = ref(req.left_handle);
      const right = ref(req.right_handle);
      actual = tryOp(() => ({
        outcome: "accepted",
        same_object: sameObject(left.hf, right.hf, {
          leftGeneration: gen(left, req.left_generation),
          rightGeneration: gen(right, req.right_generation),
          capabilities: caps,
        }),
      }));
      if (actual.outcome === "accepted") {
        const l = hostStat(left.hostPath, false);
        const r = hostStat(right.hostPath, false);
        const want = l.dev === r.dev && l.ino === r.ino;
        if (actual.same_object !== want) {
          g.fail(
            "same_object",
            `same_object=${actual.same_object}, but the bound objects are same=${want}`,
          );
        }
      }
    }
    compareSnapshots(g, before, snapshotTree(work), {});
    compareOutcome(g, c.expected, actual, false);
  } finally {
    for (const hf of opened) hf.close();
    root.close();
  }
}

const WALK_RESULT_FIELDS = ["depthPruned", "entries", "resolvedPath"];
const WALK_ENTRY_FIELDS = ["depth", "descent", "kind", "observedPath"];

/**
 * The problems with obj's fields: its own keys, enumerable or not, must be
 * exactly the string keys want (sorted), with no symbol key, and it must not
 * reach an identity by any route, own or inherited.
 */
function fieldProblems(obj, want) {
  const problems = [];
  // The guard catches an API that starts carrying fields (walk entry
  // identity above all), not a library built to disguise them: results must
  // be plain objects with exactly the API's own fields.
  if (util.types.isProxy(obj)) return ["a Proxy"];
  const proto = Object.getPrototypeOf(obj);
  if (proto !== Object.prototype && proto !== null) problems.push("a non-plain prototype");
  const own = Reflect.ownKeys(obj);
  const symbols = own.filter((k) => typeof k === "symbol");
  if (symbols.length > 0) {
    problems.push(`symbol fields ${JSON.stringify(symbols.map(String))}`);
  }
  const names = own.filter((k) => typeof k === "string").sort();
  if (!deepEqual(names, want)) {
    problems.push(`fields ${JSON.stringify(names)}, want ${JSON.stringify(want)}`);
  }
  if (!want.includes("identity") && "identity" in obj) {
    problems.push("an identity (own or inherited)");
  }
  return problems;
}

/** Fail the "fields" check on any of obj's field problems. */
function checkFields(g, what, obj, want) {
  for (const p of fieldProblems(obj, want)) g.fail("fields", `${what} has ${p}`);
}

function gradePathOp(g, c, work, adapter) {
  const rootDir = materializeRecipe(c, work);
  const root = Root.open(rootDir);
  const caps = capsOf(c.request);
  const exp = c.expected;
  const added = {};
  let actual;
  const before = snapshotTree(work);
  try {
    if (c.operation === "open_read") {
      actual = tryOp(() => {
        const res = adapter.openRead(root, rootDir, c.profile, c.name, {
          maxBytes: c.max_bytes,
          maxSymlinkHops: c.max_symlink_hops,
          capabilities: caps,
        });
        const p = expectedHostPath(g, rootDir, exp);
        if (p !== undefined) {
          let want;
          try {
            want = fs.readFileSync(p);
          } catch (e) {
            g.fail("resolved_path", `independent read of ${p}: ${e.message}`);
          }
          if (want !== undefined && !Buffer.from(res.bytes).equals(want)) {
            g.fail(
              "resolved_path",
              `returned ${JSON.stringify(String(res.bytes))}, not the contents of ${p}`,
            );
          }
          checkIdentityAt(g, "resolved_path", p, res.identity);
        }
        return { outcome: "accepted", byte_length: res.bytes.length };
      });
    } else if (c.operation === "create_exclusive") {
      actual = tryOp(() => {
        const res = adapter.createExclusive(root, rootDir, c.profile, c.name, {
          maxSymlinkHops: c.max_symlink_hops,
          capabilities: caps,
        });
        const p = expectedHostPath(g, rootDir, exp);
        if (p !== undefined) {
          // Exactly one new empty regular file, at the resolved path.
          added[`root/${exp.resolved_path}`] = {
            kind: "regular_file",
            size: 0,
            content: "",
            target: "",
          };
          checkIdentityAt(g, "resolved_path", p, res.identity);
        }
        return { outcome: "accepted", mutation: "created" };
      });
      if (actual.outcome === "refused") {
        for (const p of exp.preserves_nodes || []) {
          try {
            fs.lstatSync(path.join(rootDir, ...p.split("/")));
          } catch {
            g.fail("preserves_nodes", `preserved node ${p} missing after refusal`);
          }
        }
      }
    } else if (c.operation === "read_dir") {
      actual = tryOp(() => {
        const entries = adapter.readDir(root, rootDir, c.profile, c.name, {
          maxEntries: c.max_entries,
          maxSymlinkHops: c.max_symlink_hops,
          capabilities: caps,
        });
        const p = expectedHostPath(g, rootDir, exp);
        if (p !== undefined) {
          let want;
          try {
            want = fs
              .readdirSync(p)
              .map((name) => ({ name, kind: entryKind(fs.lstatSync(path.join(p, name))) }));
          } catch (e) {
            g.fail("resolved_path", `independent listing of ${p}: ${e.message}`);
          }
          if (want !== undefined && !deepEqual(sortedEntries(entries), sortedEntries(want))) {
            g.fail(
              "resolved_path",
              `listed ${JSON.stringify(entries)}, but ${p} holds ${JSON.stringify(want)}`,
            );
          }
        }
        return { outcome: "accepted", entries };
      });
    } else if (c.operation === "walk") {
      actual = tryOp(() => {
        const res = adapter.walk(root, rootDir, c.profile, c.name, {
          maxEntries: c.max_entries,
          maxDepth: c.max_depth,
          maxSymlinkHops: c.max_symlink_hops,
          capabilities: caps,
        });
        // The result and each entry carry exactly the API's fields: an
        // identity (or anything else) on an entry fails the grade rather
        // than being projected away.
        checkFields(g, "walk result", res, WALK_RESULT_FIELDS);
        const rows = res.entries.map((e) => {
          checkFields(g, `walk entry ${JSON.stringify(e.observedPath)}`, e, WALK_ENTRY_FIELDS);
          return {
            observed_path: e.observedPath,
            kind: e.kind,
            depth: e.depth,
            descent: e.descent,
          };
        });
        if (exp.outcome === "accepted") {
          const want = exp.resolved_path === "" ? [] : exp.resolved_path.split("/");
          if (!deepEqual(res.resolvedPath, want)) {
            g.fail("resolved_path", `${JSON.stringify(res.resolvedPath)}, want ${JSON.stringify(want)}`);
          } else {
            const host = hostWalk(rootDir, res.resolvedPath, c.max_depth);
            if (!deepEqual(sortedWalkRows(rows), sortedWalkRows(host))) {
              g.fail(
                "resolved_path",
                `walked ${JSON.stringify(rows)}, but the tree holds ${JSON.stringify(host)}`,
              );
            }
          }
        }
        return { outcome: "accepted", walk_entries: rows, depth_pruned: res.depthPruned };
      });
    } else {
      throw new Error(`${c.id}: unsupported path operation ${c.operation}`);
    }
  } finally {
    root.close();
  }
  // Reads, listings and refusals leave the tree unchanged; an accepted create
  // adds exactly its file. unknown_mutation_outcome promises nothing.
  if (actual.category !== "unknown_mutation_outcome") {
    compareSnapshots(g, before, snapshotTree(work), added);
  }
  compareOutcome(g, exp, actual, false);
}

/** The tree name of this runner's per-entry grades in conformance/claims.json. */
const TREE = "typescript";

/** Request features a tree can decline (claims.json trees.<tree>.features), and the cases that use them. */
const FEATURES = {
  read_dir_entry_metadata: (c) => c.operation === "read_dir" && c.metadata === true,
  read_dir_expected_directory_identity: (c) =>
    c.operation === "read_dir" && c.expected_directory_identity !== undefined,
};

/**
 * What this tree claims: the profiles it enforces, and whether it declines a
 * case, because the case's operation is not offered (claims.json operations,
 * or this tree's operations) or the case uses a request feature this tree
 * does not offer. A declined case is graded not_claimed and neither modelled
 * nor run.
 */
function treeClaim(claims) {
  const trees = claims.trees || {};
  const spec = trees[TREE] || {};
  for (const key of Object.keys(spec)) {
    assert.ok(["profiles", "operations", "features"].includes(key), `trees.${TREE}.${key} is not a tree field`);
  }
  const notClaimed = (table) =>
    Object.entries(table || {})
      .filter(([, status]) => status === "not_claimed")
      .map(([name]) => name);
  for (const [name, status] of Object.entries({ ...spec.operations, ...spec.features })) {
    assert.strictEqual(status, "not_claimed", `trees.${TREE}: ${name} is ${status}`);
  }
  const ops = new Set([...notClaimed(claims.operations), ...notClaimed(spec.operations)]);
  const features = notClaimed(spec.features);
  for (const f of features) assert.ok(FEATURES[f], `trees.${TREE}: unknown feature ${f}`);
  return {
    trees: Object.keys(trees),
    profiles: spec.profiles || claims.profiles,
    declines: (c) => ops.has(c.operation) || features.some((f) => FEATURES[f](c)),
  };
}

/**
 * This tree's grade for every vendored case, by id: a per-entry grade keyed
 * by the tree name replaces `grade`. not_claimed is the grade for, and only
 * for, a case the tree declines.
 */
function treeGrades(corpus, claims, tree) {
  const grades = new Map();
  for (const e of claims.vendored) {
    assert.ok(!grades.has(e.id), `${e.id}: graded more than once`);
    for (const key of Object.keys(e)) {
      assert.ok(["id", "grade", ...tree.trees].includes(key), `${e.id}: ${key} is not a claim field`);
    }
    grades.set(e.id, e[TREE] ?? e.grade);
  }
  assert.strictEqual(grades.size, corpus.cases.length, "claims grade every vendored case once");
  for (const c of corpus.cases) {
    const grade = grades.get(c.id);
    assert.ok(grade, `${c.id}: vendored case has no claim grade`);
    assert.ok(["as_vendored", "refused", "not_claimed"].includes(grade), `${c.id}: unknown claim grade ${grade}`);
    assert.strictEqual(
      grade === "not_claimed",
      tree.declines(c),
      `${c.id}: not_claimed is for, and only for, an operation or feature ${TREE} does not offer`,
    );
  }
  return grades;
}

/**
 * The graded jobs for the vendored corpus under conformance/claims.json:
 * [`<grade>/<case id>`, case with the expectation fsprims claims].
 */
function claimedVendoredJobs(corpus, claims, grades) {
  const jobs = [];
  for (const c of corpus.cases) {
    const grade = grades.get(c.id);
    if (grade === "as_vendored") jobs.push([`as_vendored/${c.id}`, c]);
    else if (grade === "refused") jobs.push([`refused/${c.id}`, { ...c, expected: claims.refusal }]);
  }
  return jobs;
}

/**
 * Grade every job natively, then require the skipped jobs to be exactly
 * expected (with the same reasons) and every other job to have executed.
 */
function runJobs(jobs, expected) {
  const skipped = {};
  const executed = [];
  for (const [key, c] of jobs) {
    const reason = nativeSkipReason(c);
    if (reason !== undefined) {
      skipped[key] = reason;
      continue;
    }
    const g = gradeNative(c, FSPRIMS);
    assert.ok(g.ok(), `${key}: ${g}`);
    executed.push(key);
  }
  assert.deepStrictEqual(skipped, expected, `native skips on ${process.platform}`);
  assert.deepStrictEqual(
    executed,
    jobs.map(([k]) => k).filter((k) => !(k in expected)),
    "natively executed jobs",
  );
  return executed.length;
}

function lexicalClean(name) {
  return path.posix.normalize(name);
}

/** A plain read of a host path that follows every link. */
function rawRead(p) {
  let bytes;
  try {
    bytes = fs.readFileSync(p);
  } catch {
    throw new FsprimsError("not_found", undefined, "not found");
  }
  const st = fs.statSync(p, { bigint: true });
  return { bytes, identity: { kind: "unix", device: String(st.dev), inode: String(st.ino) } };
}

const BROKEN = {
  // Lexical normalization plus a root-prefix check, then a plain read that
  // follows any link out of the root.
  prefix_only: {
    ...FSPRIMS,
    openRead(_root, rootDir, _profile, name) {
      const cleaned = lexicalClean(name);
      if (cleaned === ".." || cleaned.startsWith("../")) {
        throw new FsprimsError("policy_denied", "escape", "prefix");
      }
      return rawRead(path.join(rootDir, cleaned));
    },
  },
  // lstat of the joined path, then a plain read: the lstat checks only the
  // leaf and the OS traverses intermediate links.
  check_then_open: {
    ...FSPRIMS,
    openRead(_root, rootDir, _profile, name) {
      const full = path.join(rootDir, ...name.split("/"));
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        throw new FsprimsError("not_found", undefined, "missing");
      }
      if (st.isSymbolicLink()) throw new FsprimsError("policy_denied", "link_refused", "leaf");
      if (!st.isFile()) throw new FsprimsError("wrong_type", undefined, "not a file");
      return rawRead(full);
    },
  },
  // Delegates the rest of the name to a held root opened on its first
  // component, so a link that climbs out of that child is refused.
  child_root_delegate: {
    ...FSPRIMS,
    openRead(root, rootDir, profile, name, opts) {
      const idx = name.indexOf("/");
      if (idx < 0) return FSPRIMS.openRead(root, rootDir, profile, name, opts);
      const child = Root.open(path.join(rootDir, name.slice(0, idx)));
      try {
        return FSPRIMS.openRead(child, rootDir, profile, name.slice(idx + 1), opts);
      } finally {
        child.close();
      }
    },
  },
  // Normalizes the name lexically (a/link/.. becomes a) and then calls fsprims.
  lexical_clean: {
    openRead: (root, rootDir, profile, name, opts) =>
      FSPRIMS.openRead(root, rootDir, profile, lexicalClean(name), opts),
    createExclusive: (root, rootDir, profile, name, opts) =>
      FSPRIMS.createExclusive(root, rootDir, profile, lexicalClean(name), opts),
    readDir: (root, rootDir, profile, name, opts) =>
      FSPRIMS.readDir(root, rootDir, profile, lexicalClean(name), opts),
  },
  // Resolves the start with fsprims, then walks the host tree itself,
  // following links (as a naive recursive walk does).
  follow_links_walk: {
    walk(root, rootDir, profile, name, opts) {
      const start = FSPRIMS.walk(root, rootDir, profile, name, opts).resolvedPath;
      const entries = [];
      let depthPruned = false;
      const work = [[start, 0]];
      while (work.length > 0) {
        const [dir, depth] = work.pop();
        const host = path.join(rootDir, ...dir);
        for (const n of fs.readdirSync(host)) {
          let kind;
          try {
            const st = fs.statSync(path.join(host, n));
            kind = st.isDirectory() ? "directory" : st.isFile() ? "regular_file" : "other";
          } catch {
            kind = "symlink";
          }
          const p = [...dir, n];
          const d = depth + 1;
          let descent = "not_applicable";
          if (kind === "directory" && d < opts.maxDepth) {
            work.push([p, d]);
            descent = "descended";
          } else if (kind === "directory") {
            depthPruned = true;
            descent = "not_descended_depth_limit";
          }
          entries.push({ observedPath: p, kind, depth: d, descent });
        }
      }
      return { resolvedPath: start, entries, depthPruned };
    },
  },
};

// Returns fsprims's walk with an identity, from an lstat of the entry, on
// every entry of one kind, as an adapter that leaks identity unasked would.
for (const kind of ["symlink", "directory"]) {
  BROKEN[`walk_leaks_identity_on_${kind}`] = {
    ...FSPRIMS,
    walk(root, rootDir, profile, name, opts) {
      const res = FSPRIMS.walk(root, rootDir, profile, name, opts);
      let leaked = 0;
      for (const e of res.entries) {
        if (e.kind !== kind) continue;
        const st = hostStat(path.join(rootDir, ...e.observedPath), false);
        e.identity = { kind: "unix", device: String(st.dev), inode: String(st.ino) };
        leaked += 1;
      }
      assert.ok(leaked > 0, `walk_leaks_identity_on_${kind}: no ${kind} entry to leak on`);
      return res;
    },
  };
}

// Returns fsprims's walk with an identity hidden from Object.keys: on the
// depth-pruned directory entry (non-enumerable, inherited from the prototype,
// under a symbol key, behind a Proxy, under an inherited symbol, or emitted only
// by an inherited toJSON), or on the walk result itself. Each must still fail
// the fields check.
{
  const lstatId = (rootDir, observedPath) => {
    const st = hostStat(path.join(rootDir, ...observedPath), false);
    return { kind: "unix", device: String(st.dev), inode: String(st.ino) };
  };
  // Each returns the object to hand back in place of obj.
  const hide = {
    nonenumerable: (obj, id) =>
      Object.defineProperty(obj, "identity", { value: id, enumerable: false }),
    inherited: (obj, id) => Object.setPrototypeOf(obj, { identity: id }),
    symbol: (obj, id) => {
      obj[Symbol("identity")] = id;
      return obj;
    },
    proxy: (obj, id) =>
      new Proxy(obj, {
        get: (t, k, r) => (k === "identity" ? id : Reflect.get(t, k, r)),
        has: (t, k) => k !== "identity" && Reflect.has(t, k),
      }),
    inherited_symbol: (obj, id) => Object.setPrototypeOf(obj, { [Symbol("identity")]: id }),
    inherited_tojson: (obj, id) =>
      Object.setPrototypeOf(obj, {
        toJSON() {
          return { ...this, identity: id };
        },
      }),
  };
  const ALL = ["nonenumerable", "inherited", "symbol", "proxy", "inherited_symbol", "inherited_tojson"];
  for (const how of ALL) {
    BROKEN[`walk_${how}_identity_on_pruned_directory`] = {
      ...FSPRIMS,
      walk(root, rootDir, profile, name, opts) {
        const res = FSPRIMS.walk(root, rootDir, profile, name, opts);
        const pruned = res.entries.filter((e) => e.descent === "not_descended_depth_limit");
        assert.ok(pruned.length > 0, `walk_${how}_identity_on_pruned_directory: no pruned entry`);
        res.entries = res.entries.map((e) =>
          pruned.includes(e) ? hide[how](e, lstatId(rootDir, e.observedPath)) : e,
        );
        return res;
      },
    };
  }
  for (const how of ALL) {
    BROKEN[`walk_${how}_identity_on_result`] = {
      ...FSPRIMS,
      walk(root, rootDir, profile, name, opts) {
        const res = FSPRIMS.walk(root, rootDir, profile, name, opts);
        return hide[how](res, lstatId(rootDir, res.resolvedPath));
      },
    };
  }
}

// Rewrites an existing regular-file leaf (truncating it, or overwriting it
// with as many other bytes), then calls fsprims, which reports already_exists.
for (const [label, truncate] of [
  ["truncate_existing_leaf", true],
  ["overwrite_existing_leaf", false],
]) {
  BROKEN[label] = {
    ...FSPRIMS,
    createExclusive(root, rootDir, profile, name, opts) {
      const p = path.join(rootDir, ...name.split("/"));
      let st;
      try {
        st = fs.lstatSync(p);
      } catch {
        st = undefined;
      }
      if (st && st.isFile()) {
        if (truncate) fs.truncateSync(p, 0);
        else fs.writeFileSync(p, Buffer.alloc(fs.readFileSync(p).length, 0x23));
      }
      return FSPRIMS.createExclusive(root, rootDir, profile, name, opts);
    },
  };
}

const NEGATIVE_CONTROLS = [
  ["follow_links_walk", "as_vendored/walk-observes-link-loop", "entries"],
  ["walk_leaks_identity_on_symlink", "as_vendored/walk-observes-link-loop", "fields"],
  ["walk_leaks_identity_on_directory", "as_vendored/walk-observes-link-loop", "fields"],
  ...["nonenumerable", "inherited", "symbol", "proxy", "inherited_symbol", "inherited_tojson"].flatMap(
    (how) => [
      [`walk_${how}_identity_on_pruned_directory`, "as_vendored/walk-depth-limit-pruned", "fields"],
      [`walk_${how}_identity_on_result`, "as_vendored/walk-depth-limit-pruned", "fields"],
    ],
  ),
  ["prefix_only", "as_vendored/containment-escape-reentry", "outcome"],
  ["check_then_open", "as_vendored/nolinks-intermediate-link", "outcome"],
  ["child_root_delegate", "as_vendored/containment-sibling-link", "outcome"],
  ["lexical_clean", "as_vendored/containment-link-dotdot", "resolved_path"],
  ["truncate_existing_leaf", "as_vendored/create-existing-file-containment", "snapshot"],
  ["truncate_existing_leaf", "as_vendored/create-existing-file-nolinks", "snapshot"],
  ["overwrite_existing_leaf", "as_vendored/create-existing-file-containment", "snapshot"],
  ["overwrite_existing_leaf", "as_vendored/create-existing-file-nolinks", "snapshot"],
];

function main() {
  const ids = profileIds();
  assert.deepStrictEqual(ids, ["containment/v0", "no-links/v0"]);

  const corpus = loadJson(CORPUS_PATH);
  const claims = loadJson(CLAIMS_PATH);
  const vectors = loadJson(VECTORS_PATH);
  const tree = treeClaim(claims);
  const grades = treeGrades(corpus, claims, tree);

  // The addon reports exactly the profiles the claim marks supported.
  const claimed = Object.entries(tree.profiles)
    .filter(([, status]) => status === "supported")
    .map(([id]) => id);
  assert.deepStrictEqual(
    supportedProfileIds(),
    claimed,
    "supportedProfileIds() matches the supported profiles in claims.json",
  );
  for (const id of claimed) {
    assert.ok(ids.includes(id), `claimed profile ${id} is a contract profile`);
  }
  // The independent identity check is exact: an identity one off in its
  // lowest bit, which a double above 2^53 cannot tell apart, fails it.
  {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-idctl-"));
    try {
      const root = Root.open(work);
      const id = root.identity();
      root.close();
      const exact = new Grade("identity-control");
      checkIdentityAt(exact, "identity", work, id);
      assert.ok(exact.ok(), String(exact));
      const offByOne =
        id.kind === "unix"
          ? { ...id, inode: String(BigInt(id.inode) ^ 1n) }
          : {
              ...id,
              file_id_128:
                (Number.parseInt(id.file_id_128.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0") +
                id.file_id_128.slice(2),
            };
      const off = new Grade("identity-control");
      checkIdentityAt(off, "identity", work, offByOne);
      assert.ok(off.caughtBy("identity"), "an identity one off in its lowest bit passed the check");
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  }

  // Numeric options are exact safe integers: no truncation, no wrapping.
  {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-bounds-"));
    try {
      fs.mkdirSync(path.join(work, "d"));
      fs.writeFileSync(path.join(work, "d", "f"), "x");
      const root = Root.open(work);
      try {
        const refusedWith = (fn, label) => {
          assert.throws(fn, (e) => e instanceof FsprimsError && e.category === "invalid_name", label);
        };
        for (const maxEntries of [2 ** 32 + 65536, 2.7, -1, Number.NaN, 2 ** 53]) {
          refusedWith(() => root.readDir("containment/v0", "d", { maxEntries }), `maxEntries ${maxEntries}`);
        }
        for (const maxSymlinkHops of [2 ** 32 + 2, 1.5, 0, 41, Number.POSITIVE_INFINITY]) {
          refusedWith(() => root.openRead("containment/v0", "d/f", { maxSymlinkHops }), `open maxSymlinkHops ${maxSymlinkHops}`);
          refusedWith(() => root.readDir("containment/v0", "d", { maxSymlinkHops }), `readDir maxSymlinkHops ${maxSymlinkHops}`);
          refusedWith(() => root.createExclusive("containment/v0", "d/n", { maxSymlinkHops }), `create maxSymlinkHops ${maxSymlinkHops}`);
        }
        for (const maxBytes of [2 ** 53, 1.5, -1]) {
          refusedWith(() => root.openRead("containment/v0", "d/f", { maxBytes }), `maxBytes ${maxBytes}`);
        }
        assert.strictEqual(fs.existsSync(path.join(work, "d", "n")), false, "refused create made nothing");
        assert.deepStrictEqual(root.readDir("containment/v0", "d", { maxEntries: 1, maxSymlinkHops: 40 }).map((e) => e.name), ["f"]);
        assert.strictEqual(root.openRead("containment/v0", "d/f", { maxBytes: 1, maxSymlinkHops: 1 }).toString(), "x");
      } finally {
        root.close();
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  }
  // A capability the claim refuses is refused under the supported profile.
  assert.deepStrictEqual(claims.capabilities, {
    no_xdev: "unsupported_capability",
    walk_entry_identity: "unsupported_capability",
  });
  {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-cap-"));
    try {
      fs.writeFileSync(path.join(work, "file"), "data");
      fs.mkdirSync(path.join(work, "dir"));
      fs.writeFileSync(path.join(work, "dir", "inner"), "data");
      fs.symlinkSync("file", path.join(work, "link"), "file");
      const r = Root.open(work);
      try {
        assert.throws(
          () => r.openRead("containment/v0", "file", { capabilities: { noXdev: true } }),
          (err) => err instanceof FsprimsError && err.category === "unsupported_capability",
        );
        // No walk entry identity is offered: no walk entry, of any kind,
        // carries one, nor any field beyond the API's.
        const walked = r.walk("containment/v0", ".", { maxEntries: 8, maxDepth: 2 });
        assert.deepStrictEqual(fieldProblems(walked, WALK_RESULT_FIELDS), [], "walk result fields");
        assert.ok(!("identity" in walked), "walk result carries an identity");
        assert.deepStrictEqual(
          walked.entries.map((e) => `${e.observedPath.join("/")}:${e.kind}`).sort(),
          ["dir/inner:regular_file", "dir:directory", "file:regular_file", "link:symlink"],
          "walk of the capability fixture",
        );
        for (const e of walked.entries) {
          assert.deepStrictEqual(
            fieldProblems(e, WALK_ENTRY_FIELDS),
            [],
            `walk entry fields: ${JSON.stringify(e)}`,
          );
          assert.ok(!("identity" in e), `walk entry carries an identity: ${JSON.stringify(e)}`);
        }
      } finally {
        r.close();
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  }
  checkFixtureContentsLeaveExpectationsIntact([...corpus.cases, ...vectors.cases]);

  // Logical model: the vendored corpus as written (contract semantics, both profiles).
  let logicalCount = 0;
  for (const c of corpus.cases) {
    if (grades.get(c.id) === "not_claimed") continue;
    const state = buildRecipeTree(c.recipe);
    const before = cloneTree(state);
    const actual = evaluateLogicalCase(c, state);
    const g = new Grade(c.id);
    compareOutcome(g, c.expected, actual, true);
    assert.ok(g.ok(), String(g));
    const mutating =
      c.operation === "create_exclusive" &&
      (actual.outcome === "accepted" || actual.category === "unknown_mutation_outcome");
    if (!mutating || c.expected.preserves_nodes) {
      assert.strictEqual(
        JSON.stringify([...state.entries()]),
        JSON.stringify([...before.entries()]),
        `${c.id}: unexpected mutation before refusal`,
      );
    }
    logicalCount += 1;
  }

  // Derived logical controls: each refusal is reached by its own branch, not
  // by another refusal that happens to coincide on the vendored recipe.
  let derivedCount = 0;
  {
    const byId = new Map(corpus.cases.map((c) => [c.id, c]));
    const derived = (id, edit) => {
      const base = byId.get(id);
      assert.ok(base, `no vendored case ${id}`);
      const c = structuredClone(base);
      edit(c);
      return c;
    };
    const UNSUPPORTED = { outcome: "refused", category: "unsupported_capability" };
    const unixId = (device, inode) => ({ kind: "unix", device, inode });
    const fileNode = (p, identity) => ({
      path: p,
      kind: "regular_file",
      byte_length: 1,
      ...(identity ? { identity } : {}),
    });
    const walkCase = (id, fields) => ({
      id,
      operation: "walk",
      profile: "no-links/v0",
      name: "a",
      max_depth: 4,
      ...fields,
    });
    const replacedWithIdentity = (kind) =>
      derived("walk-dir-replaced-by-link", (c) => {
        c.include_identity = true;
        c.runtime.walk_entry_identity_supported = true;
        c.runtime.replace_on_descent[0].kind = kind;
        if (kind !== "symlink") delete c.runtime.replace_on_descent[0].target;
        c.id += ` (include_identity, replaced by ${kind})`;
      });
    // [variant, expectation]. Each expectation is the vendored interpreter's
    // resolve() on the same variant, recorded here.
    const controls = [
      // Every node carries an identity, so only the unsupported-capability
      // refusal can refuse this walk.
      [
        derived("walk-identity-unsupported-refuses-whole-walk", (c) => {
          c.recipe.forEach((n, i) => {
            n.identity = unixId("10", String(300 + i));
          });
          c.id += " (identity on every node)";
        }),
        UNSUPPORTED,
      ],
      // The mount is pruned, not descended: the per-entry stat refusal refuses.
      [
        derived("walk-identity-traversed-mount-refuses-whole-walk", (c) => {
          c.max_depth = 1;
          c.id += " (max_depth 1)";
        }),
        UNSUPPORTED,
      ],
      // A walk started inside the walk-refused mount refuses before enumerating.
      [
        derived("fs-type-walk-traversed-mount-refuses-whole-walk", (c) => {
          c.name = "a/mnt";
          c.id += " (rooted at a/mnt)";
        }),
        UNSUPPORTED,
      ],
      // The refused mount is refused when observed, before the bound.
      ...[0, 1].map((n) => [
        derived("fs-type-walk-traversed-mount-refuses-whole-walk", (c) => {
          c.max_entries = n;
          c.id += ` (max_entries ${n})`;
        }),
        UNSUPPORTED,
      ]),
      // Two entries fill the bound exactly; the refused mount observed next
      // refuses, not the bound.
      [
        walkCase("derived: two files then a walk-refused mount (max_entries 2)", {
          max_entries: 2,
          runtime: { mount_fs_refused_ops: [{ path: "a/mnt", refused_ops: ["walk"] }] },
          recipe: [
            { path: "a", kind: "directory" },
            fileNode("a/a1"),
            fileNode("a/a2"),
            { path: "a/mnt", kind: "mount_boundary" },
            fileNode("a/mnt/x"),
          ],
        }),
        UNSUPPORTED,
      ],
      // The refused mount is observed first; siblings after it that overflow
      // the bound do not turn the refusal into bound_exceeded.
      [
        walkCase("derived: a walk-refused mount then two files (max_entries 1)", {
          max_entries: 1,
          runtime: { mount_fs_refused_ops: [{ path: "a/mnt", refused_ops: ["walk"] }] },
          recipe: [
            { path: "a", kind: "directory" },
            { path: "a/mnt", kind: "mount_boundary" },
            fileNode("a/mnt/x"),
            fileNode("a/z1"),
            fileNode("a/z2"),
          ],
        }),
        UNSUPPORTED,
      ],
      // Depth first across levels: a/b is descended before its siblings a/c
      // and a/d are observed, so the walk-refused mount a/b/mnt refuses with
      // one entry (a/b) admitted. A walk that lists all of a before
      // descending admits a/b, a/c and a/d and overflows the bound first.
      [
        walkCase("derived: a walk-refused mount two levels down before two sibling files (max_entries 2)", {
          max_entries: 2,
          runtime: { mount_fs_refused_ops: [{ path: "a/b/mnt", refused_ops: ["walk"] }] },
          recipe: [
            { path: "a", kind: "directory" },
            { path: "a/b", kind: "directory" },
            { path: "a/b/mnt", kind: "mount_boundary" },
            fileNode("a/c"),
            fileNode("a/d"),
          ],
        }),
        UNSUPPORTED,
      ],
      // The entry without an identity is refused before the bound it overflows.
      [
        walkCase("derived: identity walk, second file has no identity (max_entries 1)", {
          max_entries: 1,
          include_identity: true,
          runtime: { walk_entry_identity_supported: true },
          recipe: [
            { path: "a", kind: "directory" },
            fileNode("a/f1", unixId("10", "1")),
            fileNode("a/f2"),
          ],
        }),
        UNSUPPORTED,
      ],
      // Name admission of a directory to descend precedes the bound.
      [
        derived("walk-refuses-reserved-dir-descent", (c) => {
          c.max_entries = 0;
          c.id += " (max_entries 0)";
        }),
        { outcome: "refused", category: "invalid_name", observed_path: ["a", "CON"] },
      ],
      // A no_xdev mount crossing precedes the mount's filesystem-type refusal.
      [
        derived("walk-identity-traversed-mount-refuses-whole-walk", (c) => {
          c.request = { no_xdev: true };
          c.runtime.no_xdev_available = true;
          c.id += " (no_xdev available)";
        }),
        {
          outcome: "refused",
          category: "policy_denied",
          reason: "cross_device",
          observed_path: ["a", "mnt"],
        },
      ],
      // An empty start directory whose filesystem refuses stat: only the
      // start's own identity check can refuse.
      [
        walkCase("derived: identity walk of an empty start on a stat-refused mount", {
          max_entries: 4,
          max_depth: 2,
          include_identity: true,
          runtime: {
            walk_entry_identity_supported: true,
            mount_fs_refused_ops: [{ path: "a", refused_ops: ["stat"] }],
          },
          recipe: [{ path: "a", kind: "mount_boundary", identity: unixId("11", "1") }],
        }),
        UNSUPPORTED,
      ],
      // A replaced directory (with no identity) keeps the replacement's
      // refusal under include_identity.
      [
        replacedWithIdentity("symlink"),
        { outcome: "refused", category: "policy_denied", reason: "link_refused", observed_path: ["a", "sub"] },
      ],
      [
        replacedWithIdentity("fifo"),
        { outcome: "refused", category: "policy_denied", reason: "special_file", observed_path: ["a", "sub"] },
      ],
      [
        replacedWithIdentity("regular_file"),
        { outcome: "refused", category: "wrong_type", observed_path: ["a", "sub"] },
      ],
    ];
    for (const [c, want] of controls) {
      const state = buildRecipeTree(c.recipe);
      const before = cloneTree(state);
      const actual = evaluateLogicalCase(c, state);
      const g = new Grade(c.id);
      compareOutcome(g, want, actual, true);
      // A refusal states no reason or observed_path the interpreter omits.
      if (want.outcome === "refused") {
        if (want.reason === undefined && actual.reason !== undefined) {
          g.fail("reason", `${actual.reason}, want none`);
        }
        if (want.observed_path === undefined && actual.observed_path !== undefined) {
          g.fail("observed_path", `${JSON.stringify(actual.observed_path)}, want none`);
        }
      }
      assert.ok(g.ok(), String(g));
      assert.strictEqual(
        JSON.stringify([...state.entries()]),
        JSON.stringify([...before.entries()]),
        `${c.id}: unexpected mutation`,
      );
      derivedCount += 1;
    }
    assert.strictEqual(derivedCount, 15, "every derived logical control ran");
  }

  // The logical comparison checks walk identity: the vendored identity walk
  // with one entry's identity changed fails at the entries check.
  {
    const c = corpus.cases.find((x) => x.id === "walk-identity-opt-in-nested");
    assert.ok(c, "no vendored case walk-identity-opt-in-nested");
    const actual = evaluateLogicalCase(c, buildRecipeTree(c.recipe));
    const right = new Grade(c.id);
    compareOutcome(right, c.expected, actual, true);
    assert.ok(right.ok(), String(right));
    for (const kind of ["symlink", "directory", "regular_file"]) {
      const wrong = structuredClone(actual);
      const e = wrong.walk_entries.find((x) => x.kind === kind);
      assert.ok(e && e.identity, `${c.id}: no ${kind} entry with identity`);
      e.identity = { ...e.identity, inode: `${e.identity.inode}9` };
      const g = new Grade(`${c.id} (wrong ${kind} identity)`);
      compareOutcome(g, c.expected, wrong, true);
      assert.ok(g.caughtBy("entries"), `a wrong walk identity on a ${kind} passed: ${g}`);
    }
  }

  // Native addon: the vendored corpus graded through the claim, and the
  // fsprims vectors, which execute natively on every graded host.
  const claimJobs = claimedVendoredJobs(corpus, claims, grades);
  const nativeClaims = runJobs(claimJobs, expectedSkips(EXPECTED_CLAIM_SKIPS));
  assert.ok(vectors.cases.length > 0, "vectors.json must not be empty");
  for (const c of vectors.cases) {
    assert.ok(!tree.declines(c), `${c.id}: a vector cannot exercise an operation or feature ${TREE} does not claim`);
  }
  const vectorJobs = vectors.cases.map((c) => [`vector/${c.id}`, c]);
  const nativeVectors = runJobs(vectorJobs, {});

  // Negative controls: each broken adapter goes through the same grader as
  // fsprims on a job it gets wrong, and must fail at the named check.
  const jobs = new Map(claimJobs);
  for (const [name, key, check] of NEGATIVE_CONTROLS) {
    const c = jobs.get(key);
    assert.ok(c, `no job ${key}`);
    const real = gradeNative(c, FSPRIMS);
    assert.ok(real.ok(), `${name}: fsprims fails the control job: ${real}`);
    const broken = gradeNative(c, BROKEN[name]);
    assert.ok(!broken.ok(), `broken adapter ${name} passed ${key}`);
    assert.ok(
      broken.caughtBy(check),
      `broken adapter ${name} was not caught by the ${check} check: ${broken}`,
    );
  }

  // No silent downgrade: the exported API refuses the in-root link under
  // no-links/v0 for a recipe that containment/v0 accepts, reaching a/b/file
  // through that link.
  {
    const refused = jobs.get("as_vendored/nolinks-intermediate-link");
    const downgraded = {
      ...refused,
      profile: "containment/v0",
      expected: { outcome: "accepted", resolved_path: "a/b/file" },
    };
    const g = gradeNative(downgraded, FSPRIMS);
    assert.ok(g.ok(), String(g));
  }

  // Filesystem-type policy: a root on an unrecognised type opens, and every
  // operation on it, and on a mount traversed to reach it, is refused naming
  // the type.
  const refusedMount = {
    linux: ["/proc", "0x9fa0", "proc/version"],
    darwin: ["/dev", "devfs", "dev/null"],
  }[process.platform];
  if (refusedMount) {
    const [dir, fsName, through] = refusedMount;
    const expectRefused = (fn, what) => {
      assert.throws(
        fn,
        (e) =>
          e instanceof FsprimsError &&
          e.category === "unsupported_capability" &&
          e.filesystem === fsName &&
          e.message.includes(`(filesystem type ${fsName})`),
        what,
      );
    };
    const root = Root.open(dir);
    try {
      for (const profile of ["containment/v0", "no-links/v0"]) {
        expectRefused(() => root.openRead(profile, "anything"), "openRead");
        expectRefused(() => root.readDir(profile, "anything"), "readDir");
        expectRefused(
          () => root.walk(profile, "anything", { maxEntries: 1, maxDepth: 1 }),
          "walk",
        );
        expectRefused(() => root.createExclusive(profile, "fsprims-never"), "createExclusive");
      }
      expectRefused(() => root.stat(), "stat");
      expectRefused(() => root.identity(), "identity");
    } finally {
      root.close();
    }
    const top = Root.open("/");
    try {
      expectRefused(() => top.openRead("containment/v0", through), "traversed mount");
      const throughDir = through.slice(0, through.lastIndexOf("/"));
      expectRefused(
        () => top.walk("containment/v0", throughDir, { maxEntries: 1, maxDepth: 1 }),
        "walk start on a traversed mount",
      );
    } finally {
      top.close();
    }
  }

  console.log(
    `[ok] @3leaps/fsprims conformance: ${logicalCount} logical cases + ${derivedCount} derived; ` +
      `${nativeClaims}/${claimJobs.length} claim jobs and ${nativeVectors}/${vectorJobs.length} ` +
      `vectors native on ${process.platform}; ${NEGATIVE_CONTROLS.length} negative controls caught`,
  );
}

main();
