#!/usr/bin/env python3
"""Standalone logical contract controls; recipes never resolve host paths.

The graph models stable-tree semantics, not native filesystem qualification.
Only the separate native helper invokes primitive OS availability probes.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import posixpath
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "schemas/filesystem-access/v0"
DIRECTORIES = {"directory", "mount_boundary"}


class Refusal(Exception):
    def __init__(
        self,
        category,
        reason=None,
        observed_path=None,
        temporary_state=None,
        leftover_path=None,
    ):
        self.category = category
        self.reason = reason
        self.observed_path = observed_path
        self.temporary_state = temporary_state
        self.leftover_path = leftover_path
        super().__init__(category if reason is None else f"{category}:{reason}")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def constant(_):
        raise AssertionError("non-JSON numeric constant")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def scalar(value):
    if not isinstance(value, str):
        raise Refusal("invalid_name")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise Refusal("invalid_name") from None


def rooted(value):
    return value.startswith(("/", "\\")) or bool(re.match(r"^[A-Za-z]:", value))


def admitted_components(value, profile, *, link_target=False):
    """F1/F3 ordering; preserve every physical dot/parent component."""
    scalar(value)
    if "\x00" in value:
        raise Refusal("invalid_name")
    if rooted(value):
        if link_target:
            raise Refusal("policy_denied", "escape")
        raise Refusal("invalid_name")
    if not value or len(value) > 4096 or "\\" in value or ":" in value:
        raise Refusal("invalid_name")
    components = value.split("/")
    for component in components:
        if not component:
            raise Refusal("invalid_name")
        if component in (".", ".."):
            if profile == "no-links/v0":
                raise Refusal("invalid_name")
            continue
        stem = component.rstrip(" .").split(".", 1)[0].rstrip(" ")
        # Only ASCII case-insensitivity belongs to reserved-name recognition.
        stem = stem.translate(
            str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        )
        reserved = stem in {"CON", "PRN", "AUX", "NUL"} or (
            len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3] in "123456789¹²³"
        )
        if reserved or component.endswith((".", " ")):
            raise Refusal("invalid_name")
    return components


def parent(path):
    return path.rsplit("/", 1)[0] if "/" in path else ""


def join(current, component):
    return current + "/" + component if current else component


def _entry_exists_in_dir(tree, directory, name, case_insensitive=False):
    target = join(directory, name)
    if target in tree:
        return True
    if not case_insensitive:
        return False
    low = name.lower()
    for key in tree:
        if not key or parent(key) != directory or tree[key].get("outside_root"):
            continue
        if key.rsplit("/", 1)[-1].lower() == low:
            return True
    return False


def recipe_tree(nodes):
    tree = {"": {"path": "", "kind": "directory"}}
    for node in nodes:
        path = node["path"]
        require(path not in tree, "duplicate recipe path")
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", path) is not None,
            "unsafe recipe path",
        )
        require(
            all(part not in ("", ".", "..") for part in path.split("/")),
            "unsafe recipe component",
        )
        ancestor = parent(path)
        require(
            ancestor in tree and tree[ancestor]["kind"] in DIRECTORIES,
            "missing recipe parent",
        )
        item = copy.deepcopy(node)
        if tree[ancestor].get("outside_root"):
            require(item.get("outside_root", True), "in-root node below outside parent")
            item["outside_root"] = True
        tree[path] = item
    return tree


def walk(components, tree, profile, capabilities, max_hops):
    pending, current, hops = list(components), "", 0
    while pending:
        require(current in tree, "resolver lost held object")
        if tree[current]["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type")
        if tree[current].get("outside_root"):
            raise Refusal("policy_denied", "escape")
        component = pending.pop(0)
        if component == ".":
            continue
        if component == "..":
            if current == "":
                raise Refusal("policy_denied", "escape")
            current = parent(current)
            continue
        next_path = join(current, component)
        node = tree.get(next_path)
        if node is None:
            raise Refusal("not_found")
        if node.get("outside_root"):
            raise Refusal("policy_denied", "escape")
        if capabilities.get("no_xdev") and node["kind"] == "mount_boundary":
            raise Refusal("policy_denied", "cross_device")
        if node["kind"] == "symlink":
            if profile == "no-links/v0":
                raise Refusal("policy_denied", "link_refused")
            if hops >= max_hops:
                raise Refusal("policy_denied", "hop_limit")
            hops += 1
            pending = (
                admitted_components(node["target"], profile, link_target=True) + pending
            )
            continue  # Expand relative to the link's containing physical directory.
        if node["kind"] == "fifo":
            raise Refusal("policy_denied", "special_file")
        current = next_path
    return current


def _mount_fs_policy(runtime):
    policy = {}
    for item in runtime.get("mount_fs_refused_ops", []):
        mpath = item["path"]
        require(mpath not in policy, "duplicate mount_fs_refused_ops path: " + mpath)
        policy[mpath] = set(item["refused_ops"])
    return policy


def _validate_filesystem_policy_table(table):
    """Enforce (filesystem, operation) key uniqueness and return policy map."""
    indexed = {}
    for row in table:
        key = (row["filesystem"], row["operation"])
        if key in indexed:
            raise AssertionError(f"duplicate filesystem_policy key: {key}")
        indexed[key] = row["disposition"]
    return indexed


def _policy_allows_guarantee(
    policy_map,
    filesystem,
    operation,
    *,
    expected_identity=False,
    include_identity=False,
    walk_entry_identity_claimed=False,
):
    """Evaluate composed guarantee eligibility from a (filesystem, operation) table."""
    if policy_map.get((filesystem, operation)) != "allowed":
        return False
    if operation == "open_root" and expected_identity:
        return policy_map.get((filesystem, "stat")) == "allowed"
    if operation == "walk" and include_identity:
        return (
            walk_entry_identity_claimed
            and policy_map.get((filesystem, "stat")) == "allowed"
        )
    return True


def _effective_fs_refused_ops(path, runtime, mount_policy):
    """Return the refused-op set for the deepest enclosing mount, else root."""
    cur = path
    while cur:
        if cur in mount_policy:
            return mount_policy[cur]
        cur = parent(cur)
    return set(runtime.get("root_fs_refused_ops", []))


def held_result(case):
    request = case.get("access_request")
    require(isinstance(request, dict), "held operation needs access_request")
    require(request["operation"] == case["operation"], "request/operation mismatch")
    table = {}
    for item in case.get("runtime", {}).get("live_handles", []):
        require(item["handle"] not in table, "duplicate live handle reference")
        table[item["handle"]] = item

    def lookup(ref, generation):
        item = table.get(ref)
        if item is None or item["generation"] != generation:
            raise Refusal("io_error")
        return item["object"]

    if case["operation"] == "stat":
        left = lookup(request["handle"], request["lifetime_generation"])
    else:
        left = lookup(request["left_handle"], request["left_generation"])
        right = lookup(request["right_handle"], request["right_generation"])
    # Reference validity precedes capability selection even in mixed-fault cases.
    requested = request.get("capabilities", {})
    if (
        requested.get("no_xdev")
        or requested.get("adversary") == "concurrent_rename_resistant"
    ):
        raise Refusal("unsupported_capability")
    if case["operation"] in case.get("runtime", {}).get("root_fs_refused_ops", []):
        raise Refusal("unsupported_capability")
    if case["operation"] == "stat":
        return {"outcome": "accepted", "identity": left}
    if left["kind"] != right["kind"]:
        raise Refusal("unsupported_capability")
    return {"outcome": "accepted", "same_object": left == right}


def resolve(case, state=None):
    """Evaluate inputs only. Expected results are never consulted here."""
    operation = case["operation"]
    embedded = case.get("access_request")
    if operation in ("open_root", "stat", "same_object"):
        require(isinstance(embedded, dict), "root/held operation needs access_request")
        require(embedded["operation"] == operation, "request/operation mismatch")
        require(
            not any(
                key in case
                for key in (
                    "request",
                    "max_bytes",
                    "max_entries",
                    "max_depth",
                    "max_symlink_hops",
                )
            ),
            "duplicate root/held request fields",
        )
    else:
        require(embedded is None, "path operation uses flat request fields only")
    tree = recipe_tree(case["recipe"]) if state is None else state
    if operation in ("stat", "same_object"):
        return held_result(case)
    name, profile = case["name"], case["profile"]
    runtime = case.get("runtime", {})
    if operation == "open_root":
        bindings = {}
        for binding in runtime.get("root_bindings", []):
            require(binding["ref"] not in bindings, "duplicate root reference")
            bindings[binding["ref"]] = binding
        binding = bindings.get(embedded["root_ref"])
        if binding is None:
            raise Refusal("io_error")
        requested = embedded["capabilities"]
        if (
            requested.get("no_xdev")
            or requested.get("adversary") == "concurrent_rename_resistant"
        ):
            raise Refusal("unsupported_capability")
        root_fs_refused = runtime.get("root_fs_refused_ops", [])
        if operation in root_fs_refused:
            raise Refusal("unsupported_capability")
        expected_identity = case.get("access_request", {}).get("expected_identity")
        if expected_identity is not None and "stat" in root_fs_refused:
            raise Refusal("unsupported_capability")
        root_path = binding["path"]
        node = tree.get(root_path)
        if node is None:
            raise Refusal("not_found")
        if node["kind"] == "symlink":
            raise Refusal("policy_denied", "link_refused")
        if node["kind"] == "fifo":
            raise Refusal("policy_denied", "special_file")
        if node["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type")
        expected_identity = case.get("access_request", {}).get("expected_identity")
        if (
            expected_identity is not None
            and binding.get("identity") != expected_identity
        ):
            raise Refusal("io_error")
        return {"outcome": "accepted", "resolved_path": root_path}

    components = admitted_components(name, profile)
    capabilities = case.get("request", {})
    # This evaluator is a stable-tree model; no flag can upgrade it to a
    # concurrent native resolver or prove a larger operation's atomicity.
    if capabilities.get("adversary") == "concurrent_rename_resistant":
        raise Refusal("unsupported_capability")
    if capabilities.get("no_xdev") and not runtime.get("no_xdev_available", False):
        raise Refusal("unsupported_capability")
    if operation in runtime.get("root_fs_refused_ops", []):
        raise Refusal("unsupported_capability")
    mount_fs_refused = _mount_fs_policy(runtime)
    max_hops = case.get("max_symlink_hops", 40)
    require(type(max_hops) is int and 1 <= max_hops <= 40, "invalid hop budget")
    if operation == "create_exclusive":
        directory = walk(components[:-1], tree, profile, capabilities, max_hops)
        if tree[directory]["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type")
        if operation in _effective_fs_refused_ops(directory, runtime, mount_fs_refused):
            raise Refusal("unsupported_capability")
        leaf = components[-1]
        target = join(directory, leaf)
        if leaf in (".", "..") or target in tree:
            raise Refusal("already_exists")
        tree[target] = {"path": target, "kind": "regular_file", "byte_length": 0}
        if runtime.get("fault_after_create", False):
            raise Refusal("unknown_mutation_outcome")
        return {"outcome": "accepted", "resolved_path": target, "mutation": "created"}

    if operation == "write_atomic_exclusive":
        max_bytes = case["max_bytes"]
        content_length = case["content_length"]
        require(
            type(max_bytes) is int and 0 <= max_bytes <= 67108864,
            "invalid write_atomic_exclusive max_bytes",
        )
        require(
            type(content_length) is int and content_length >= 0,
            "invalid write_atomic_exclusive content_length",
        )
        req_dur = case.get("durability") or {}
        sync_data = bool(req_dur.get("sync_data", False))
        sync_parent = bool(req_dur.get("sync_parent", False))
        if not runtime.get("publish_supported", True):
            raise Refusal("unsupported_capability", temporary_state="not_created")
        sup_dur = runtime.get(
            "durability_support", {"sync_data": True, "sync_parent": True}
        )
        if (sync_data and not sup_dur.get("sync_data", False)) or (
            sync_parent and not sup_dur.get("sync_parent", False)
        ):
            raise Refusal("unsupported_capability", temporary_state="not_created")
        actual_len = runtime.get("actual_content_length", content_length)
        if actual_len != content_length:
            raise Refusal("io_error", temporary_state="not_created")
        if "content_digest" in case and "actual_content_digest" in runtime:
            if runtime["actual_content_digest"] != case["content_digest"]:
                raise Refusal("io_error", temporary_state="not_created")
        if content_length > max_bytes:
            raise Refusal("bound_exceeded", temporary_state="not_created")
        try:
            directory = walk(components[:-1], tree, profile, capabilities, max_hops)
        except Refusal as err:
            raise Refusal(
                err.category, err.reason, temporary_state="not_created"
            ) from None
        if tree[directory]["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type", temporary_state="not_created")
        if operation in _effective_fs_refused_ops(directory, runtime, mount_fs_refused):
            raise Refusal("unsupported_capability", temporary_state="not_created")
        leaf = components[-1]
        target = join(directory, leaf)
        temp_kind = runtime.get("temp_kind", "named")
        temp_name = runtime.get("temp_name", ".tmp-atomic-001")
        dir_segments = directory.split("/") if directory else []
        temp_obs_path = [*dir_segments, temp_name]
        temp_path = join(directory, temp_name)
        fault_stage = runtime.get("fault_stage")

        if temp_kind == "unnamed":
            require(
                fault_stage not in ("cleanup", "sync_parent_and_cleanup")
                and not runtime.get("pre_publish_cleanup_failed", False),
                "unnamed temp cannot have named cleanup fault",
            )
        else:
            ci = runtime.get("case_insensitive_parent", False)
            # Disjoint, exclusive staging in the held parent before publication.
            if temp_name == leaf or (ci and temp_name.lower() == leaf.lower()):
                raise Refusal("io_error", temporary_state="not_created")
            if _entry_exists_in_dir(tree, directory, temp_name, ci):
                raise Refusal("io_error", temporary_state="not_created")

        if fault_stage in ("before_publish", "sync_data"):
            if temp_kind == "unnamed":
                raise Refusal("io_error", temporary_state="not_applicable")
            if runtime.get("pre_publish_cleanup_failed", False):
                tree[temp_path] = {
                    "path": temp_path,
                    "kind": "regular_file",
                    "byte_length": content_length,
                }
                raise Refusal(
                    "io_error",
                    temporary_state="leftover",
                    leftover_path=temp_obs_path,
                )
            raise Refusal("io_error", temporary_state="removed")

        ci = runtime.get("case_insensitive_parent", False)
        if runtime.get("concurrent_create_before_publish", False):
            if not _entry_exists_in_dir(tree, directory, leaf, ci):
                tree[target] = {
                    "path": target,
                    "kind": "regular_file",
                    "byte_length": 5,
                }

        if leaf in (".", "..") or _entry_exists_in_dir(tree, directory, leaf, ci):
            tstate = "not_applicable" if temp_kind == "unnamed" else "removed"
            raise Refusal("already_exists", temporary_state=tstate)

        if fault_stage == "publish_indeterminate":
            if runtime.get("publish_unknown_actually_published", True):
                tree[target] = {
                    "path": target,
                    "kind": "regular_file",
                    "byte_length": content_length,
                }
            tstate = "not_applicable" if temp_kind == "unnamed" else "unknown"
            raise Refusal("unknown_mutation_outcome", temporary_state=tstate)

        tree[target] = {
            "path": target,
            "kind": "regular_file",
            "byte_length": content_length,
        }

        cleanup_failed = temp_kind == "named" and fault_stage in (
            "cleanup",
            "sync_parent_and_cleanup",
        )
        parent_sync_failed = sync_parent and fault_stage in (
            "sync_parent",
            "sync_parent_and_cleanup",
        )
        if temp_kind == "unnamed":
            temp_cleanup = "not_applicable"
        elif cleanup_failed:
            temp_cleanup = "leftover"
            tree[temp_path] = {
                "path": temp_path,
                "kind": "regular_file",
                "byte_length": content_length,
            }
        else:
            temp_cleanup = "removed"

        dur_achieved = {
            "data_synced": sync_data,
            "parent_synced": sync_parent and not parent_sync_failed,
        }
        if parent_sync_failed:
            pub_status = "published_durability_unmet"
        elif cleanup_failed:
            pub_status = "published_cleanup_failed"
        else:
            pub_status = "complete"
        res = {
            "outcome": "accepted",
            "resolved_path": target,
            "mutation": "published",
            "byte_length": content_length,
            "publish_status": pub_status,
            "temporary_cleanup": temp_cleanup,
            "durability_achieved": dur_achieved,
        }
        if temp_cleanup == "leftover":
            res["leftover_path"] = temp_obs_path
        return res

    path = walk(components, tree, profile, capabilities, max_hops)
    if operation in _effective_fs_refused_ops(path, runtime, mount_fs_refused):
        raise Refusal("unsupported_capability")
    node = tree[path]
    if operation == "read_dir":
        if node["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type")
        entries = []
        for key in sorted(tree):
            if not key or parent(key) != path or tree[key].get("outside_root"):
                continue
            entry_name = key.rsplit("/", 1)[-1]
            scalar(entry_name)
            kind = tree[key]["kind"]
            entries.append(
                {
                    "name": entry_name,
                    "kind": "directory"
                    if kind == "mount_boundary"
                    else "other"
                    if kind == "fifo"
                    else kind,
                }
            )
            if len(entries) > case.get("max_entries", 65536):
                raise Refusal("bound_exceeded")
        return {"outcome": "accepted", "resolved_path": path, "entries": entries}
    if operation == "walk":
        if node["kind"] not in DIRECTORIES:
            raise Refusal("wrong_type")
        max_entries = case["max_entries"]
        max_depth = case["max_depth"]
        include_identity = case.get("include_identity", False)
        require(type(include_identity) is bool, "invalid include_identity")
        if include_identity:
            if not runtime.get("walk_entry_identity_supported", False):
                raise Refusal("unsupported_capability")
            if "stat" in _effective_fs_refused_ops(path, runtime, mount_fs_refused):
                raise Refusal("unsupported_capability")
        require(
            type(max_entries) is int and 0 <= max_entries <= 131072,
            "invalid max_entries",
        )
        require(
            type(max_depth) is int and 1 <= max_depth <= 256,
            "invalid max_depth",
        )
        replace_map = {
            item["path"]: item for item in runtime.get("replace_on_descent", [])
        }
        start_segments = path.split("/") if path else []
        entries = []
        depth_pruned = False

        def build_entry(key, obs_segments, obs_kind, depth, descent, child):
            item = {
                "observed_path": obs_segments,
                "kind": obs_kind,
                "depth": depth,
                "descent": descent,
            }
            if include_identity:
                if "stat" in _effective_fs_refused_ops(key, runtime, mount_fs_refused):
                    raise Refusal("unsupported_capability")
                ident = child.get("identity")
                if ident is None:
                    raise Refusal("unsupported_capability")
                item["identity"] = ident
            return item

        def descend(dir_path, depth, prefix_segments):
            nonlocal depth_pruned
            for key in sorted(tree):
                if not key or parent(key) != dir_path or tree[key].get("outside_root"):
                    continue
                entry_name = key.rsplit("/", 1)[-1]
                scalar(entry_name)
                child = tree[key]
                raw_kind = child["kind"]
                obs_kind = (
                    "directory"
                    if raw_kind == "mount_boundary"
                    else "other"
                    if raw_kind == "fifo"
                    else raw_kind
                )
                obs_segments = [*prefix_segments, entry_name]
                if raw_kind in DIRECTORIES:
                    if depth == max_depth:
                        depth_pruned = True
                        entries.append(
                            build_entry(
                                key,
                                obs_segments,
                                "directory",
                                depth,
                                "not_descended_depth_limit",
                                child,
                            )
                        )
                        if len(entries) > max_entries:
                            raise Refusal("bound_exceeded")
                    else:
                        # Portable F1 admission applies to directories that must be descended.
                        try:
                            admitted_components(entry_name, "no-links/v0")
                        except Refusal as err:
                            raise Refusal(
                                err.category, err.reason, observed_path=obs_segments
                            ) from None
                        replaced = replace_map.get(key)
                        if replaced is not None:
                            if replaced["kind"] == "symlink":
                                raise Refusal(
                                    "policy_denied",
                                    "link_refused",
                                    observed_path=obs_segments,
                                )
                            if replaced["kind"] == "fifo":
                                raise Refusal(
                                    "policy_denied",
                                    "special_file",
                                    observed_path=obs_segments,
                                )
                            raise Refusal("wrong_type", observed_path=obs_segments)
                        if capabilities.get("no_xdev") and raw_kind == "mount_boundary":
                            raise Refusal(
                                "policy_denied",
                                "cross_device",
                                observed_path=obs_segments,
                            )
                        if raw_kind == "mount_boundary":
                            refused_mount_ops = mount_fs_refused.get(key, set())
                            if "walk" in refused_mount_ops or (
                                include_identity and "stat" in refused_mount_ops
                            ):
                                raise Refusal("unsupported_capability")
                        entries.append(
                            build_entry(
                                key,
                                obs_segments,
                                "directory",
                                depth,
                                "descended",
                                child,
                            )
                        )
                        if len(entries) > max_entries:
                            raise Refusal("bound_exceeded")
                        descend(key, depth + 1, obs_segments)
                else:
                    entries.append(
                        build_entry(
                            key,
                            obs_segments,
                            obs_kind,
                            depth,
                            "not_applicable",
                            child,
                        )
                    )
                    if len(entries) > max_entries:
                        raise Refusal("bound_exceeded")

        descend(path, 1, start_segments)
        return {
            "outcome": "accepted",
            "resolved_path": path,
            "depth_pruned": depth_pruned,
            "entries": entries,
        }
    require(operation == "open_read", "unknown modeled operation")
    if node["kind"] != "regular_file":
        raise Refusal("wrong_type")
    length = node.get("byte_length", 0)
    if length > case.get("max_bytes", 9007199254740991):
        raise Refusal("bound_exceeded")
    return {"outcome": "accepted", "resolved_path": path, "byte_length": length}


def same_json(left, right):
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            same_json(left[key], right[key]) for key in left
        )
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            same_json(a, b) for a, b in zip(left, right)
        )
    return type(left) is type(right) and left == right


def check_case(case, evaluator=resolve):
    state = recipe_tree(case["recipe"])
    before = copy.deepcopy(state)
    try:
        actual = evaluator(case, state)
    except Refusal as refusal:
        actual = {"outcome": "refused", "category": refusal.category}
        if refusal.reason is not None:
            actual["reason"] = refusal.reason
        if (
            case["operation"] == "walk"
            and refusal.observed_path is not None
            and refusal.category
            in ("invalid_name", "wrong_type", "policy_denied", "io_error", "not_found")
        ):
            actual["observed_path"] = refusal.observed_path
        if case["operation"] == "write_atomic_exclusive":
            if refusal.temporary_state is not None:
                actual["temporary_state"] = refusal.temporary_state
            if refusal.leftover_path is not None:
                actual["leftover_path"] = refusal.leftover_path
    expected = case["expected"]
    require(isinstance(actual, dict), case["id"] + ": non-object result")
    actual_outcome = actual.get("outcome")
    if actual_outcome == "refused":
        allowed_keys = (
            {"outcome", "category", "reason"}
            if actual.get("category") == "policy_denied"
            else {"outcome", "category"}
        )
        optional_keys = set()
        if case["operation"] == "walk" and actual.get("category") in (
            "invalid_name",
            "wrong_type",
            "policy_denied",
            "io_error",
            "not_found",
        ):
            optional_keys.add("observed_path")
        elif case["operation"] == "write_atomic_exclusive":
            optional_keys.update({"temporary_state", "leftover_path"})
        actual_keys = set(actual.keys())
        require(
            allowed_keys <= actual_keys <= (allowed_keys | optional_keys),
            case["id"] + ": refusal carries prohibited fields",
        )
    elif actual_outcome == "accepted":
        op_keys = {
            "open_root": {"outcome", "resolved_path"},
            "open_read": {"outcome", "resolved_path", "byte_length"},
            "create_exclusive": {"outcome", "resolved_path", "mutation"},
            "write_atomic_exclusive": {
                "outcome",
                "resolved_path",
                "mutation",
                "byte_length",
                "publish_status",
                "temporary_cleanup",
                "durability_achieved",
            },
            "read_dir": {"outcome", "resolved_path", "entries"},
            "walk": {"outcome", "resolved_path", "depth_pruned", "entries"},
            "stat": {"outcome", "identity"},
            "same_object": {"outcome", "same_object"},
        }
        expected_keys = set(op_keys[case["operation"]])
        if (
            case["operation"] == "write_atomic_exclusive"
            and actual.get("temporary_cleanup") == "leftover"
        ):
            expected_keys.add("leftover_path")
        require(
            set(actual.keys()) == expected_keys,
            case["id"] + ": accepted result carries prohibited or missing fields",
        )
    else:
        raise AssertionError(case["id"] + ": invalid outcome")
    for key, value in expected.items():
        if key == "preserves_nodes":
            continue
        if key == "entries" and case["operation"] == "walk":
            actual_entries = actual.get("entries")
            require(isinstance(actual_entries, list), case["id"] + ": entries")

            def entry_key(item):
                return (
                    tuple(item.get("observed_path", ())),
                    item.get("kind", ""),
                    item.get("depth", 0),
                    item.get("descent", ""),
                    json.dumps(item["identity"], sort_keys=True)
                    if "identity" in item
                    else "",
                )

            require(
                same_json(
                    sorted(actual_entries, key=entry_key),
                    sorted(value, key=entry_key),
                ),
                case["id"] + ": entries",
            )
            continue
        require(same_json(actual.get(key), value), case["id"] + ": " + key)
    # Enforce leftover_path consistency on write_atomic_exclusive refusals.
    if actual_outcome == "refused" and case["operation"] == "write_atomic_exclusive":
        if actual.get("temporary_state") == "leftover":
            require(
                "leftover_path" in actual,
                case["id"]
                + ": refusal temporary_state leftover requires leftover_path",
            )
        else:
            require(
                "leftover_path" not in actual,
                case["id"]
                + ": refusal leftover_path forbidden unless temporary_state leftover",
            )
    # Graph mutation invariants bound to exact reported paths and byte lengths.
    added = set(state) - set(before)
    require(
        all(state.get(key) == value for key, value in before.items()),
        case["id"]
        + ": mutation-before-refusal: operation mutated or removed pre-existing node",
    )
    if case["operation"] == "write_atomic_exclusive":
        # Every added node must be an in-root regular file with matching path field.
        for p in added:
            require(
                state[p].get("path") == p
                and not state[p].get("outside_root", False)
                and state[p].get("kind") == "regular_file",
                case["id"]
                + ": added atomic node must be in-root regular_file with matching path",
            )
        # Independently resolve expected parent & target from pre-operation graph when valid.
        exp_dir = None
        exp_target = None
        try:
            comps = admitted_components(case["name"], case["profile"])
            exp_dir = walk(
                comps[:-1],
                before,
                case["profile"],
                case.get("request", {}),
                case.get("max_symlink_hops", 40),
            )
            if before[exp_dir]["kind"] in DIRECTORIES:
                exp_target = join(exp_dir, comps[-1])
        except Refusal:
            exp_dir = None
            exp_target = None

        if actual_outcome == "accepted":
            target_path = actual["resolved_path"]
            exp_len = case["content_length"]
            require(
                exp_target is not None and target_path == exp_target,
                case["id"]
                + ": resolved_path mismatch with independently resolved target",
            )
            require(
                actual["byte_length"] == exp_len,
                case["id"] + ": reported byte_length != content_length",
            )
            expected_added = {target_path}
            if actual["temporary_cleanup"] == "leftover":
                leftover_str = "/".join(actual["leftover_path"])
                require(
                    parent(leftover_str) == parent(target_path)
                    and leftover_str != target_path,
                    case["id"] + ": leftover must be a distinct sibling in same parent",
                )
                expected_added.add(leftover_str)
            require(
                added == expected_added,
                case["id"] + ": published graph paths mismatch reported result",
            )
            for p in expected_added:
                require(
                    state[p].get("byte_length") == exp_len,
                    case["id"] + ": published/leftover node length mismatch",
                )
        elif actual.get("category") == "unknown_mutation_outcome":
            actually_pub = case.get("runtime", {}).get(
                "publish_unknown_actually_published", True
            )
            if actually_pub:
                require(
                    exp_target is not None
                    and added == {exp_target}
                    and state[exp_target].get("byte_length") == case["content_length"],
                    case["id"] + ": published indeterminate graph mismatch",
                )
            else:
                require(
                    added == set(),
                    case["id"] + ": unpublished indeterminate must not add nodes",
                )
        elif actual.get("temporary_state") == "leftover":
            leftover_str = "/".join(actual["leftover_path"])
            require(
                exp_dir is not None
                and parent(leftover_str) == exp_dir
                and leftover_str != exp_target
                and added == {leftover_str}
                and state[leftover_str].get("byte_length") == case["content_length"],
                case["id"] + ": refusal leftover graph mismatch",
            )
        elif case.get("runtime", {}).get("concurrent_create_before_publish", False):
            require(
                exp_target is not None
                and added == {exp_target}
                and state[exp_target].get("byte_length") == 5,
                case["id"] + ": competitor final entry relocated or overwritten",
            )
        else:
            require(state == before, case["id"] + ": mutation-before-refusal")
    else:
        mutating = case["operation"] == "create_exclusive" and (
            actual["outcome"] == "accepted"
            or actual.get("category") == "unknown_mutation_outcome"
        )
        if not mutating or "preserves_nodes" in expected:
            require(state == before, case["id"] + ": mutation-before-refusal")
        if mutating:
            require(
                len(added) == 1,
                case["id"] + ": create must add exactly one node",
            )
            require(
                state[next(iter(added))]["kind"] == "regular_file",
                case["id"] + ": nonregular create",
            )
    for path in expected.get("preserves_nodes", []):
        require(path in state, case["id"] + ": missing preserved node")
    return actual


def controls():
    corpus = strict((BASE / "cases.json").read_text(encoding="utf-8"))
    schema = runpy.run_path(str(ROOT / "scripts/filesystem-access-schema-controls.py"))
    require(schema["run_schema_controls"]() > 0, "schema controls")
    native = runpy.run_path(str(ROOT / "scripts/filesystem-access-native-probes.py"))
    native["run_native_probes"]()
    require(
        len({case["id"] for case in corpus["cases"]}) == len(corpus["cases"]),
        "duplicate case id",
    )
    for case in corpus["cases"]:
        check_case(case)

    # Deliberately broken evaluators must fail the same authored expectations.
    witnesses = 0
    for case in corpus["cases"]:
        if case["expected"]["outcome"] == "refused":

            def accept_everything(value, state):
                return {"outcome": "accepted"}

            try:
                check_case(case, accept_everything)
            except AssertionError:
                witnesses += 1
            else:
                raise AssertionError("false acceptance survived corpus")
    case = next(
        value for value in corpus["cases"] if value["id"] == "create-dangling-link"
    )

    def mutate_before_refusal(value, state):
        state["a/new"]["target"] = "changed"
        raise Refusal("already_exists")

    try:
        check_case(case, mutate_before_refusal)
    except AssertionError as error:
        require(
            "mutation-before-refusal" in str(error), "mutation failed for wrong reason"
        )
        witnesses += 1
    else:
        raise AssertionError("mutation before refusal survived")

    indexed = {case["id"]: case for case in corpus["cases"]}

    duplicate = copy.deepcopy(indexed["root-expected-identity"])
    duplicate["runtime"]["root_bindings"].append(
        copy.deepcopy(duplicate["runtime"]["root_bindings"][0])
    )
    try:
        resolve(duplicate)
    except AssertionError as error:
        require(str(error) == "duplicate root reference", "wrong duplicate failure")
        witnesses += 1
    else:
        raise AssertionError("duplicate root reference accepted")

    def collapsed(value, state):
        changed = copy.deepcopy(value)
        changed["name"] = posixpath.normpath(value["name"])
        return resolve(changed, state)

    def unbounded(value, state):
        changed = copy.deepcopy(value)
        changed["max_bytes"] = 9007199254740991
        return resolve(changed, state)

    def ignore_mounts(value, state):
        changed = copy.deepcopy(value)
        changed["request"]["no_xdev"] = False
        return resolve(changed, state)

    def ignore_root_reference(value, state):
        changed = copy.deepcopy(value)
        changed["runtime"]["root_bindings"] = [
            {"ref": changed["access_request"]["root_ref"], "path": changed["name"]}
        ]
        return resolve(changed, state)

    def capabilities_before_references(value, state):
        requested = value["access_request"]["capabilities"]
        if (
            requested.get("no_xdev")
            or requested.get("adversary") == "concurrent_rename_resistant"
        ):
            raise Refusal("unsupported_capability")
        return resolve(value, state)

    def walk_follows_links(value, state):
        res = resolve(value, state)
        if res["outcome"] == "accepted":
            res = copy.deepcopy(res)
            res["entries"].append(
                {
                    "observed_path": ["a", "link", "secret"],
                    "kind": "regular_file",
                    "depth": 2,
                    "descent": "not_applicable",
                }
            )
        return res

    def walk_rejoins_from_root(value, state):
        # Broken adapter joins observed segments and re-resolves from root instead of
        # descending handle-relative no-follow, missing a start-link or replacement fault.
        changed = copy.deepcopy(value)
        changed.get("runtime", {}).pop("replace_on_descent", None)
        return resolve(changed, state)

    def walk_partial_on_overflow(value, state):
        changed = copy.deepcopy(value)
        limit = changed["max_entries"]
        changed["max_entries"] = 65536
        full = resolve(changed, state)
        full["entries"] = full["entries"][:limit]
        return full

    def walk_duplicate_entry(value, state):
        res = resolve(value, state)
        if res["outcome"] == "accepted" and res["entries"]:
            res = copy.deepcopy(res)
            res["entries"].append(copy.deepcopy(res["entries"][0]))
        return res

    def walk_hides_depth_pruned(value, state):
        res = resolve(value, state)
        if res["outcome"] == "accepted":
            res = copy.deepcopy(res)
            res["depth_pruned"] = False
        return res

    def walk_refusal_with_partial_payload(value, state):
        try:
            return resolve(value, state)
        except Refusal as refusal:
            leaked = {
                "outcome": "refused",
                "category": refusal.category,
                "entries": [],
                "depth_pruned": False,
            }
            if refusal.reason is not None:
                leaked["reason"] = refusal.reason
            return leaked

    def walk_accepted_with_extra_fields(value, state):
        res = copy.deepcopy(resolve(value, state))
        res["error"] = {"category": "io_error"}
        res["host_path"] = "/outside"
        return res

    def walk_fs_refusal_borrows_cross_device(value, state):
        try:
            return resolve(value, state)
        except Refusal as refusal:
            if refusal.category == "unsupported_capability":
                raise Refusal("policy_denied", "cross_device") from None
            raise

    def stat_fs_refusal_returns_fallback_identity(value, state):
        try:
            return resolve(value, state)
        except Refusal as refusal:
            if refusal.category == "unsupported_capability":
                return {
                    "outcome": "accepted",
                    "identity": {"kind": "unix", "device": "0", "inode": "0"},
                }
            raise

    def ignore_mount_policy_on_resolution(value, state):
        stripped = copy.deepcopy(value)
        stripped.get("runtime", {}).pop("mount_fs_refused_ops", None)
        return resolve(stripped, state)

    def ignore_expected_identity_fs_refusal(value, state):
        stripped = copy.deepcopy(value)
        stripped.get("runtime", {}).pop("root_fs_refused_ops", None)
        return resolve(stripped, state)

    def walk_drops_one_identity(value, state):
        res = copy.deepcopy(resolve(value, state))
        del res["entries"][0]["identity"]
        return res

    def walk_leaks_identity_when_not_requested(value, state):
        res = copy.deepcopy(resolve(value, state))
        res["entries"][0]["identity"] = {"kind": "unix", "device": "1", "inode": "1"}
        return res

    for name, broken in (
        ("containment-link-dotdot", collapsed),
        ("read-byte-bound", unbounded),
        ("no-xdev-crossing", ignore_mounts),
        ("root-reference-selects-link", ignore_root_reference),
        ("stat-stale-no-xdev", capabilities_before_references),
        ("same-stale-concurrent", capabilities_before_references),
        ("root-unmapped-no-xdev", capabilities_before_references),
        ("walk-observes-outside-link-containment", walk_follows_links),
        ("walk-observes-link-loop", walk_follows_links),
        ("walk-dir-replaced-by-link", walk_rejoins_from_root),
        ("walk-entry-overflow-second-branch", walk_partial_on_overflow),
        ("walk-entry-overflow-second-branch", walk_refusal_with_partial_payload),
        ("walk-dir-replaced-by-link", walk_refusal_with_partial_payload),
        ("walk-mount-refused-no-xdev", walk_refusal_with_partial_payload),
        ("walk-nested-tree", walk_duplicate_entry),
        ("walk-nested-tree", walk_accepted_with_extra_fields),
        ("walk-nested-tree", walk_leaks_identity_when_not_requested),
        ("walk-depth-limit-pruned", walk_hides_depth_pruned),
        ("walk-identity-opt-in-nested", walk_drops_one_identity),
        (
            "walk-identity-traversed-mount-refuses-whole-walk",
            walk_refusal_with_partial_payload,
        ),
        (
            "fs-type-walk-traversed-mount-refuses-whole-walk",
            walk_fs_refusal_borrows_cross_device,
        ),
        (
            "fs-type-walk-traversed-mount-refuses-whole-walk",
            walk_refusal_with_partial_payload,
        ),
        (
            "fs-type-identity-refused-stat",
            stat_fs_refusal_returns_fallback_identity,
        ),
        (
            "fs-type-expected-identity-open-root-refused",
            ignore_expected_identity_fs_refusal,
        ),
        (
            "fs-type-create-in-refused-mount-preserves-tree",
            ignore_mount_policy_on_resolution,
        ),
    ):
        try:
            check_case(indexed[name], broken)
        except AssertionError:
            witnesses += 1
        else:
            raise AssertionError(name + ": broken evaluator survived")

    # Semantic controls for filesystem_policy (filesystem, operation) uniqueness and composition.
    sample_policy = [
        {"filesystem": "ext4", "operation": "open_root", "disposition": "allowed"},
        {"filesystem": "ext4", "operation": "stat", "disposition": "allowed"},
        {"filesystem": "ext4", "operation": "walk", "disposition": "allowed"},
        {"filesystem": "overlayfs", "operation": "open_root", "disposition": "allowed"},
        {"filesystem": "overlayfs", "operation": "walk", "disposition": "allowed"},
        {"filesystem": "overlayfs", "operation": "stat", "disposition": "refused"},
    ]
    pmap = _validate_filesystem_policy_table(sample_policy)
    require(
        _policy_allows_guarantee(pmap, "overlayfs", "open_root"),
        "plain open_root allowed on overlayfs",
    )
    require(
        not _policy_allows_guarantee(
            pmap, "overlayfs", "open_root", expected_identity=True
        ),
        "expected-identity open_root requires allowed stat row",
    )
    require(
        _policy_allows_guarantee(pmap, "overlayfs", "walk"),
        "plain walk allowed on overlayfs",
    )
    require(
        not _policy_allows_guarantee(
            pmap,
            "overlayfs",
            "walk",
            include_identity=True,
            walk_entry_identity_claimed=True,
        ),
        "identity walk refused when stat row is refused",
    )
    require(
        not _policy_allows_guarantee(
            pmap,
            "ext4",
            "walk",
            include_identity=True,
            walk_entry_identity_claimed=False,
        ),
        "identity walk requires walk_entry_identity cell claim",
    )
    require(
        _policy_allows_guarantee(
            pmap,
            "ext4",
            "walk",
            include_identity=True,
            walk_entry_identity_claimed=True,
        ),
        "identity walk allowed when walk + stat allowed and cell claims walk_entry_identity",
    )
    try:
        _validate_filesystem_policy_table(
            sample_policy
            + [
                {
                    "filesystem": "overlayfs",
                    "operation": "stat",
                    "disposition": "allowed",
                }
            ]
        )
    except AssertionError:
        witnesses += 1
    else:
        raise AssertionError("conflicting duplicate filesystem_policy key survived")

    # Depth-pruned identity refusal: max_depth=1 on an identity-refused mount still refuses whole walk.
    pruned_id_case = copy.deepcopy(
        indexed["walk-identity-traversed-mount-refuses-whole-walk"]
    )
    pruned_id_case["max_depth"] = 1
    check_case(pruned_id_case)

    # Walk rooted directly inside a walk-refused mount refuses before enumerating.
    rooted_mnt_case = copy.deepcopy(
        indexed["fs-type-walk-traversed-mount-refuses-whole-walk"]
    )
    rooted_mnt_case["name"] = "a/mnt"
    check_case(rooted_mnt_case)

    # Deep-start boundary control: 513-component admitted start name + 1 child = 514 components.
    deep_parts = ["a"] * 513
    deep_tree = {"": {"path": "", "kind": "directory"}}
    cur = ""
    for part in deep_parts:
        cur = join(cur, part)
        deep_tree[cur] = {"path": cur, "kind": "directory"}
    deep_file = join(cur, "f")
    deep_tree[deep_file] = {"path": deep_file, "kind": "regular_file", "byte_length": 1}
    deep_case = {
        "id": "walk-deep-start-boundary",
        "operation": "walk",
        "profile": "no-links/v0",
        "name": "/".join(deep_parts),
        "max_entries": 1,
        "max_depth": 1,
        "recipe": [],
        "expected": {"outcome": "accepted"},
    }
    deep_res = resolve(deep_case, deep_tree)
    require(
        deep_res["outcome"] == "accepted"
        and len(deep_res["entries"]) == 1
        and len(deep_res["entries"][0]["observed_path"]) == 514,
        "deep-start boundary walk failed",
    )

    # Unrepresentable entry name inside walked dir refuses invalid_name with observed_path omitted.
    unrep_tree = {
        "": {"path": "", "kind": "directory"},
        "a": {"path": "a", "kind": "directory"},
        "a/\ud800": {"path": "a/\ud800", "kind": "regular_file", "byte_length": 1},
    }
    try:
        resolve(
            {
                "id": "walk-unrepresentable-entry",
                "operation": "walk",
                "profile": "no-links/v0",
                "name": "a",
                "max_entries": 16,
                "max_depth": 2,
                "recipe": [],
                "expected": {"outcome": "refused", "category": "invalid_name"},
            },
            unrep_tree,
        )
    except Refusal as refusal:
        require(
            refusal.category == "invalid_name" and refusal.observed_path is None,
            "unrepresentable entry must omit observed_path",
        )
    else:
        raise AssertionError("unrepresentable entry accepted")

    # 131,072 exact-fit and 131,073 overflow boundary controls for walk.
    ceiling_tree = {
        "": {"path": "", "kind": "directory"},
        "a": {"path": "a", "kind": "directory"},
    }
    for idx in range(131072):
        p = f"a/f{idx}"
        ceiling_tree[p] = {"path": p, "kind": "regular_file", "byte_length": 0}
    ceiling_case = {
        "id": "walk-ceiling-131072",
        "operation": "walk",
        "profile": "no-links/v0",
        "name": "a",
        "max_entries": 131072,
        "max_depth": 1,
        "recipe": [],
        "expected": {"outcome": "accepted"},
    }
    exact_res = resolve(ceiling_case, ceiling_tree)
    require(
        exact_res["outcome"] == "accepted" and len(exact_res["entries"]) == 131072,
        "131072 exact-fit walk failed",
    )
    ceiling_tree["a/f131072"] = {
        "path": "a/f131072",
        "kind": "regular_file",
        "byte_length": 0,
    }
    try:
        resolve(ceiling_case, ceiling_tree)
    except Refusal as refusal:
        require(
            refusal.category == "bound_exceeded" and refusal.observed_path is None,
            "131073 overflow must refuse bound_exceeded with no observed_path",
        )
    else:
        raise AssertionError("131073 walk overflow accepted")

    # Reserved/aliasing observed_path entries must never be promoted to admitted inputs.
    obs_reserved = check_case(indexed["walk-observes-reserved-file"])
    reserved_joined = "/".join(obs_reserved["entries"][0]["observed_path"])
    try:
        admitted_components(reserved_joined, "no-links/v0")
    except Refusal as refusal:
        require(refusal.category == "invalid_name", "reserved observed promoted")
        witnesses += 1
    else:
        raise AssertionError("observed reserved path promoted to admitted name")

    # Broken-adapter mutation witnesses for write_atomic_exclusive.
    def broken_replace_existing(value, state):
        state["a/exist.txt"] = {
            "path": "a/exist.txt",
            "kind": "regular_file",
            "byte_length": value["content_length"],
        }
        return {
            "outcome": "accepted",
            "resolved_path": "a/exist.txt",
            "mutation": "published",
            "byte_length": value["content_length"],
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": False, "parent_synced": False},
        }

    def broken_partial_content(value, state):
        res = resolve(value, state)
        res["byte_length"] = value["content_length"] - 1
        return res

    def broken_follow_final_link(value, state):
        state["a/target.txt"]["byte_length"] = value["content_length"]
        return {
            "outcome": "accepted",
            "resolved_path": "a/target.txt",
            "mutation": "published",
            "byte_length": value["content_length"],
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": False, "parent_synced": False},
        }

    def broken_false_durability(value, state):
        res = resolve(value, state)
        res["durability_achieved"]["parent_synced"] = True
        return res

    def broken_check_then_rename_fallback(value, state):
        state["a/out.bin"] = {
            "path": "a/out.bin",
            "kind": "regular_file",
            "byte_length": value["content_length"],
        }
        return {
            "outcome": "accepted",
            "resolved_path": "a/out.bin",
            "mutation": "published",
            "byte_length": value["content_length"],
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": False, "parent_synced": False},
        }

    def broken_cleanup_failed_as_refusal(value, state):
        raise Refusal("io_error", temporary_state="leftover")

    def broken_ignore_digest_mismatch(value, state):
        patched = copy.deepcopy(value)
        patched.pop("content_digest", None)
        return resolve(patched, state)

    def broken_truncate_graph_bytes(value, state):
        res = resolve(value, state)
        state[res["resolved_path"]]["byte_length"] = 0
        return res

    def broken_wrong_graph_path(value, state):
        res = resolve(value, state)
        node = state.pop(res["resolved_path"])
        state["a/wrong.bin"] = {**node, "path": "a/wrong.bin"}
        return res

    def broken_leftover_outside_parent(value, state):
        res = resolve(value, state)
        lf = "/".join(res["leftover_path"])
        node = state.pop(lf)
        state[".tmp-escaped"] = {**node, "path": ".tmp-escaped"}
        res["leftover_path"] = [".tmp-escaped"]
        return res

    def broken_check_then_replace_concurrent(value, state):
        state["a/out.bin"] = {
            "path": "a/out.bin",
            "kind": "regular_file",
            "byte_length": value["content_length"],
        }
        return {
            "outcome": "accepted",
            "resolved_path": "a/out.bin",
            "mutation": "published",
            "byte_length": value["content_length"],
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": False, "parent_synced": False},
        }

    def broken_infer_success_from_sentinel(value, state):
        return {
            "outcome": "accepted",
            "resolved_path": "a/out.bin",
            "mutation": "published",
            "byte_length": value["content_length"],
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": True, "parent_synced": False},
        }

    def broken_already_exists_on_sync_fault(value, state):
        raise Refusal("already_exists", temporary_state="removed")

    for cid, broken_fn, label in (
        (
            "atomic-publish-existing-file-refused",
            broken_replace_existing,
            "replace existing",
        ),
        ("atomic-publish-absent", broken_partial_content, "partial content"),
        (
            "atomic-publish-existing-link-refused",
            broken_follow_final_link,
            "follow final link",
        ),
        (
            "atomic-publish-parent-sync-failed-with-cleanup-failed",
            broken_false_durability,
            "false durability claim",
        ),
        (
            "atomic-publish-unsupported-no-replace",
            broken_check_then_rename_fallback,
            "check-then-rename fallback",
        ),
        (
            "atomic-publish-cleanup-failed",
            broken_cleanup_failed_as_refusal,
            "cleanup-failed reported as refusal",
        ),
        (
            "atomic-publish-digest-mismatch-refused",
            broken_ignore_digest_mismatch,
            "ignore content_digest mismatch",
        ),
        (
            "atomic-publish-absent",
            broken_truncate_graph_bytes,
            "truncated graph byte_length",
        ),
        (
            "atomic-publish-absent",
            broken_wrong_graph_path,
            "published at wrong graph path",
        ),
        (
            "atomic-publish-cleanup-failed",
            broken_leftover_outside_parent,
            "leftover outside parent",
        ),
        (
            "atomic-publish-concurrent-create-before-publish",
            broken_check_then_replace_concurrent,
            "check-then-replace concurrent competitor",
        ),
        (
            "atomic-publish-pre-publish-sync-data-fault-sentinel",
            broken_infer_success_from_sentinel,
            "infer success from concurrent sentinel",
        ),
        (
            "atomic-publish-pre-publish-sync-data-fault-sentinel",
            broken_already_exists_on_sync_fault,
            "already_exists on pre-publish sync fault",
        ),
    ):
        try:
            check_case(indexed[cid], broken_fn)
        except AssertionError:
            witnesses += 1
        else:
            raise AssertionError(f"broken atomic adapter survived: {label}")

    # Unnamed temp parity: rejects impossible named-cleanup faults (post- and pre-publish); allows sync_parent durability_unmet.
    for bad_rt, bad_id in (
        (
            {"temp_kind": "unnamed", "fault_stage": "cleanup"},
            "unnamed-cleanup-impossible",
        ),
        (
            {
                "temp_kind": "unnamed",
                "fault_stage": "before_publish",
                "pre_publish_cleanup_failed": True,
            },
            "unnamed-pre-publish-cleanup-impossible",
        ),
        (
            {
                "temp_kind": "unnamed",
                "fault_stage": "sync_data",
                "pre_publish_cleanup_failed": True,
            },
            "unnamed-sync-data-cleanup-impossible",
        ),
    ):
        try:
            resolve(
                {
                    "id": bad_id,
                    "operation": "write_atomic_exclusive",
                    "profile": "no-links/v0",
                    "name": "a/u.bin",
                    "max_bytes": 16,
                    "content_length": 4,
                    "runtime": bad_rt,
                    "recipe": [],
                    "expected": {"outcome": "accepted"},
                },
                {
                    "": {"path": "", "kind": "directory"},
                    "a": {"path": "a", "kind": "directory"},
                },
            )
        except AssertionError:
            witnesses += 1
        else:
            raise AssertionError(f"unnamed temp accepted impossible fault: {bad_id}")

    # Additional graph-binding witnesses: outside_root, indeterminate wrong-path/inverted, competitor relocated.
    def broken_outside_root_publish(value, state):
        res = resolve(value, state)
        state[res["resolved_path"]]["outside_root"] = True
        return res

    def broken_indeterminate_wrong_path(value, state):
        state["outside/wrong.bin"] = {
            "path": "outside/wrong.bin",
            "kind": "regular_file",
            "byte_length": 0,
        }
        raise Refusal("unknown_mutation_outcome", temporary_state="unknown")

    def broken_indeterminate_inverted(value, state):
        state["a/out.bin"] = {
            "path": "a/out.bin",
            "kind": "regular_file",
            "byte_length": value["content_length"],
        }
        raise Refusal("unknown_mutation_outcome", temporary_state="unknown")

    def broken_competitor_relocated(value, state):
        state["escaped-competitor"] = {
            "path": "escaped-competitor",
            "kind": "regular_file",
            "byte_length": 5,
        }
        raise Refusal("already_exists", temporary_state="removed")

    for cid, broken_fn, label in (
        (
            "atomic-publish-absent",
            broken_outside_root_publish,
            "outside_root published node",
        ),
        (
            "atomic-publish-indeterminate-outcome",
            broken_indeterminate_wrong_path,
            "indeterminate wrong path/length",
        ),
        (
            "atomic-publish-indeterminate-unpublished",
            broken_indeterminate_inverted,
            "indeterminate inverted published state",
        ),
        (
            "atomic-publish-concurrent-create-before-publish",
            broken_competitor_relocated,
            "competitor relocated",
        ),
    ):
        try:
            check_case(indexed[cid], broken_fn)
        except AssertionError:
            witnesses += 1
        else:
            raise AssertionError(f"broken atomic graph witness survived: {label}")

    # Case-insensitive existing directory & symlink alias collisions for temp_name and final leaf.
    for kind, extra in (("directory", {}), ("symlink", {"target": "nowhere.txt"})):
        ci_tree = {
            "": {"path": "", "kind": "directory"},
            "a": {"path": "a", "kind": "directory"},
            "a/existing-temp": {"path": "a/existing-temp", "kind": kind, **extra},
        }
        try:
            resolve(
                {
                    "id": f"ci-temp-alias-{kind}",
                    "operation": "write_atomic_exclusive",
                    "profile": "no-links/v0",
                    "name": "a/out.bin",
                    "max_bytes": 16,
                    "content_length": 4,
                    "runtime": {
                        "temp_name": "EXISTING-TEMP",
                        "case_insensitive_parent": True,
                    },
                    "recipe": [],
                    "expected": {"outcome": "refused", "category": "io_error"},
                },
                ci_tree,
            )
        except Refusal as err:
            require(err.category == "io_error", f"ci temp alias {kind} wrong category")
            witnesses += 1
        else:
            raise AssertionError(f"ci temp alias {kind} accepted")
    unnamed_dur = resolve(
        {
            "id": "unnamed-sync-parent-unmet",
            "operation": "write_atomic_exclusive",
            "profile": "no-links/v0",
            "name": "a/u2.bin",
            "max_bytes": 16,
            "content_length": 4,
            "durability": {"sync_data": True, "sync_parent": True},
            "runtime": {"temp_kind": "unnamed", "fault_stage": "sync_parent"},
            "recipe": [],
            "expected": {"outcome": "accepted"},
        },
        {
            "": {"path": "", "kind": "directory"},
            "a": {"path": "a", "kind": "directory"},
        },
    )
    require(
        unnamed_dur["publish_status"] == "published_durability_unmet"
        and unnamed_dur["temporary_cleanup"] == "not_applicable"
        and unnamed_dur["durability_achieved"]
        == {"data_synced": True, "parent_synced": False},
        "unnamed temp sync_parent durability_unmet mismatch",
    )
    witnesses += 1

    # Leftover temporary entry remains visible in walk/read_dir (never hidden).
    leftover_state = recipe_tree(indexed["atomic-publish-cleanup-failed"]["recipe"])
    leftover_res = resolve(indexed["atomic-publish-cleanup-failed"], leftover_state)
    require(
        leftover_res["leftover_path"] == ["a", ".tmp-atomic-leftover"],
        "leftover_path mismatch",
    )
    walk_after = resolve(
        {
            "id": "walk-sees-leftover",
            "operation": "walk",
            "profile": "no-links/v0",
            "name": "a",
            "max_entries": 16,
            "max_depth": 2,
            "recipe": [],
            "expected": {"outcome": "accepted"},
        },
        leftover_state,
    )
    seen_paths = {tuple(e["observed_path"]) for e in walk_after["entries"]}
    require(
        ("a", "out.bin") in seen_paths and ("a", ".tmp-atomic-leftover") in seen_paths,
        "leftover temp entry hidden from walk",
    )
    witnesses += 1

    for bad in ("CON", "COM¹.txt", "a:stream", "a.", "a ", "a\\b", "a//b", "\ud800"):
        try:
            admitted_components(bad, "containment/v0")
        except Refusal as refusal:
            require(refusal.category == "invalid_name", "bad alias category")
        else:
            raise AssertionError("invalid name accepted")
    for raw in ('{"a":1,"a":2}', '{"x":NaN}', '{"x":Infinity}'):
        try:
            strict(raw)
        except AssertionError:
            pass
        else:
            raise AssertionError("non-JSON input accepted")
    print(
        f"[ok] filesystem-access logical controls: {len(corpus['cases'])} cases, {witnesses} mutation witnesses"
    )


if __name__ == "__main__":
    controls()
