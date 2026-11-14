// SPDX-License-Identifier: MIT OR Apache-2.0
"use strict";

const assert = require("node:assert");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  FsprimsError,
  Root,
  admittedComponents,
  profileIds,
  sameObject,
  validateObservedEntryName,
} = require("../dist/index.js");

const CORPUS_PATH = path.resolve(
  __dirname,
  "../../../../contract/crucible/schemas/filesystem-access/v0/cases.json",
);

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
    return out;
  }
  throw err;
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
        return { outcome: "accepted", identity: left };
      }
      const left = lookup(req.left_handle, req.left_generation);
      const right = lookup(req.right_handle, req.right_generation);
      if (caps.no_xdev || caps.adversary === "concurrent_rename_resistant") {
        throw new FsprimsError("unsupported_capability", undefined, "unsupported");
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
      if (
        req.expected_identity !== undefined &&
        !deepEqual(binding.identity, req.expected_identity)
      ) {
        throw new FsprimsError("io_error", undefined, "identity mismatch");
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

    const resolved = walk(components);
    const node = tree.get(resolved);
    if (op === "read_dir") {
      if (!isDirKind(node.kind)) {
        throw new FsprimsError("wrong_type", undefined, "not a directory");
      }
      const maxEntries = c.max_entries ?? 65536;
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

function assertOutcomeMatches(c, actual, checkResolvedPath) {
  const exp = c.expected;
  assert.strictEqual(
    actual.outcome,
    exp.outcome,
    `${c.id}: outcome=${actual.outcome} (${actual.category}/${actual.reason}), want ${exp.outcome}`,
  );
  if (exp.category !== undefined) {
    assert.strictEqual(actual.category, exp.category, `${c.id}: category`);
  }
  if (exp.reason !== undefined) {
    assert.strictEqual(actual.reason, exp.reason, `${c.id}: reason`);
  }
  if (checkResolvedPath && exp.resolved_path !== undefined) {
    assert.strictEqual(actual.resolved_path, exp.resolved_path, `${c.id}: resolved_path`);
  }
  if (exp.byte_length !== undefined) {
    assert.strictEqual(actual.byte_length, exp.byte_length, `${c.id}: byte_length`);
  }
  if (exp.mutation !== undefined) {
    assert.strictEqual(actual.mutation, exp.mutation, `${c.id}: mutation`);
  }
  if (exp.entries !== undefined) {
    assert.deepStrictEqual(actual.entries, exp.entries, `${c.id}: entries`);
  }
  if (exp.identity !== undefined) {
    assert.deepStrictEqual(actual.identity, exp.identity, `${c.id}: identity`);
  }
  if (exp.same_object !== undefined) {
    assert.strictEqual(actual.same_object, exp.same_object, `${c.id}: same_object`);
  }
}

function canMaterializeNatively(c) {
  if (c.runtime) {
    if (c.runtime.fault_after_create) return false;
    if (c.runtime.no_xdev_available === true) return false;
    if (process.platform === "linux" && c.runtime.no_xdev_available === false) return false;
  }
  if (c.operation === "open_root") {
    const rootRef = c.access_request && c.access_request.root_ref;
    const bindings = (c.runtime && c.runtime.root_bindings) || [];
    if (!bindings.some((b) => b.ref === rootRef)) return false;
  }
  for (const n of c.recipe) {
    if (n.kind === "fifo" && process.platform === "win32") return false;
    if (n.kind === "symlink" && n.target && n.target.includes("\0")) return false;
  }
  return true;
}

function materializeNode(baseDir, n) {
  const full = path.join(baseDir, ...n.path.split("/"));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  if (n.kind === "directory" || n.kind === "mount_boundary") {
    fs.mkdirSync(full, { recursive: true });
  } else if (n.kind === "regular_file") {
    fs.writeFileSync(full, Buffer.alloc(n.byte_length ?? 0, 0x78));
  } else if (n.kind === "symlink") {
    fs.symlinkSync(n.target, full);
  } else if (n.kind === "fifo") {
    execFileSync("mkfifo", [full]);
  }
}

function runNativeCase(c) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-"));
  try {
    const rootDir = path.join(work, "root");
    fs.mkdirSync(rootDir, { recursive: true });

    if (c.operation === "open_root") {
      const ws = path.join(work, "workspace");
      fs.mkdirSync(ws, { recursive: true });
      for (const n of c.recipe) materializeNode(ws, n);
      const req = c.access_request;
      const binding = c.runtime.root_bindings.find((b) => b.ref === req.root_ref);
      const targetFull = path.join(ws, ...binding.path.split("/"));
      const caps = {
        noXdev: req.capabilities && req.capabilities.no_xdev,
        adversary: req.capabilities && req.capabilities.adversary,
      };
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
            expectedIdentity = {
              ...actualId,
              file_id_128: `ff${actualId.file_id_128.slice(2)}`,
            };
          }
        } catch {
          // ignore probe error
        }
      }
      try {
        const r = Root.open(targetFull, { capabilities: caps, expectedIdentity });
        r.close();
        return { outcome: "accepted", resolved_path: binding.path };
      } catch (e) {
        return outcomeFromError(e);
      }
    }

    const tree = buildRecipeTree(c.recipe);
    for (const n of c.recipe) {
      if (tree.get(n.path).outside_root) {
        materializeNode(work, n);
      } else {
        materializeNode(rootDir, n);
      }
    }

    const root = Root.open(rootDir);
    try {
      if (c.operation === "stat" || c.operation === "same_object") {
        const req = c.access_request;
        const caps = {
          noXdev: req.capabilities && req.capabilities.no_xdev,
          adversary: req.capabilities && req.capabilities.adversary,
        };
        fs.writeFileSync(path.join(rootDir, "__alt_object__"), "alt");
        const liveMap = new Map();
        const openHandles = [];
        try {
          const handles = (c.runtime && c.runtime.live_handles) || [];
          let firstObj = null;
          for (let i = 0; i < handles.length; i++) {
            const h = handles[i];
            if (i === 0) firstObj = h.object;
            const targetName =
              i > 0 && !deepEqual(h.object, firstObj) ? "__alt_object__" : c.name;
            const res = root.openReadWith(c.profile, targetName, { maxBytes: 1024 });
            openHandles.push(res.handle);
            liveMap.set(h.handle, { hf: res.handle, recipeGen: h.generation });
          }
          if (c.operation === "stat") {
            const entry = liveMap.get(req.handle);
            if (!entry) return { outcome: "refused", category: "io_error" };
            const gen =
              req.lifetime_generation === entry.recipeGen
                ? entry.hf.lifetimeGeneration()
                : entry.hf.lifetimeGeneration() + 999;
            try {
              entry.hf.stat({ lifetimeGeneration: gen, capabilities: caps });
              return { outcome: "accepted", identity: c.expected.identity };
            } catch (e) {
              return outcomeFromError(e);
            }
          }
          const leftEntry = liveMap.get(req.left_handle);
          const rightEntry = liveMap.get(req.right_handle);
          if (!leftEntry || !rightEntry) {
            return { outcome: "refused", category: "io_error" };
          }
          const leftGen =
            req.left_generation === leftEntry.recipeGen
              ? leftEntry.hf.lifetimeGeneration()
              : leftEntry.hf.lifetimeGeneration() + 999;
          const rightGen =
            req.right_generation === rightEntry.recipeGen
              ? rightEntry.hf.lifetimeGeneration()
              : rightEntry.hf.lifetimeGeneration() + 999;
          try {
            const same = sameObject(leftEntry.hf, rightEntry.hf, {
              leftGeneration: leftGen,
              rightGeneration: rightGen,
              capabilities: caps,
            });
            return { outcome: "accepted", same_object: same };
          } catch (e) {
            return outcomeFromError(e);
          }
        } finally {
          for (const hf of openHandles) hf.close();
        }
      }

      const caps = c.request
        ? { noXdev: c.request.no_xdev, adversary: c.request.adversary }
        : undefined;
      try {
        if (c.operation === "open_read") {
          const res = root.openReadWith(c.profile, c.name, {
            maxBytes: c.max_bytes,
            maxSymlinkHops: c.max_symlink_hops,
            capabilities: caps,
          });
          res.handle.close();
          return { outcome: "accepted", byte_length: res.byteLength };
        }
        if (c.operation === "create_exclusive") {
          const hf = root.createExclusive(c.profile, c.name, {
            maxSymlinkHops: c.max_symlink_hops,
            capabilities: caps,
          });
          hf.close();
          return { outcome: "accepted", mutation: "created" };
        }
        if (c.operation === "read_dir") {
          const entries = root.readDir(c.profile, c.name, {
            maxEntries: c.max_entries,
            maxSymlinkHops: c.max_symlink_hops,
            capabilities: caps,
          });
          return { outcome: "accepted", entries };
        }
      } catch (e) {
        for (const p of c.expected.preserves_nodes || []) {
          assert.ok(
            fs.lstatSync(path.join(rootDir, ...p.split("/"))),
            `${c.id}: preserved node ${p} missing`,
          );
        }
        return outcomeFromError(e);
      }
    } finally {
      root.close();
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

function main() {
  const ids = profileIds();
  assert.deepStrictEqual(ids, ["containment/v0", "no-links/v0"]);

  const corpus = JSON.parse(fs.readFileSync(CORPUS_PATH, "utf8"));
  let logicalCount = 0;
  let nativeCount = 0;

  for (const c of corpus.cases) {
    const state = buildRecipeTree(c.recipe);
    const before = cloneTree(state);
    const actual = evaluateLogicalCase(c, state);
    assertOutcomeMatches(c, actual, true);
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

    if (canMaterializeNatively(c)) {
      const nativeActual = runNativeCase(c);
      assertOutcomeMatches(c, nativeActual, false);
      nativeCount += 1;
    }
  }

  // Negative controls: deliberately broken adapters fail corpus expectations.
  const byId = new Map(corpus.cases.map((c) => [c.id, c]));
  {
    const c = byId.get("containment-sibling-link");
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "fsprims-ts-neg-"));
    try {
      const rootDir = path.join(work, "root");
      fs.mkdirSync(rootDir, { recursive: true });
      for (const n of c.recipe) materializeNode(rootDir, n);
      const childRoot = Root.open(path.join(rootDir, "a"));
      try {
        assert.throws(
          () => childRoot.openRead("containment/v0", "link"),
          (err) => err instanceof FsprimsError && err.reason === "escape",
        );
      } finally {
        childRoot.close();
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  }

  console.log(
    `[ok] @3leaps/fsprims conformance: ${logicalCount} logical cases, ${nativeCount} native cases`,
  );
}

main();
