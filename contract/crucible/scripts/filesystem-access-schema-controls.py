#!/usr/bin/env python3
"""Repository schema controls; Goneat is the sole external validator invoked."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

FAMILY = Path(__file__).resolve().parents[1] / "schemas/filesystem-access/v0"
CONTRACT = "filesystem-access/v0"


def require(ok, label):
    if not ok:
        raise AssertionError(label)


def run_schema_controls():
    validator = shutil.which("goneat")
    require(validator is not None, "goneat is required for schema controls")
    count = 0
    failures = []
    with tempfile.TemporaryDirectory(prefix="filesystem-access-schema-") as directory:
        data = Path(directory) / "instance.json"

        def check(schema, value, expected, label):
            nonlocal count
            data.write_text(json.dumps(value, ensure_ascii=True), encoding="utf-8")
            result = subprocess.run(
                [
                    validator,
                    "validate",
                    "data",
                    "--schema-file",
                    str(FAMILY / (schema + ".schema.json")),
                    "--ref-dir",
                    str(FAMILY),
                    "--data",
                    str(data),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=30,
            )
            try:
                report, _ = json.JSONDecoder().raw_decode(
                    (result.stdout if result.stdout.strip() else result.stderr).lstrip()
                )
            except (ValueError, TypeError) as error:
                raise AssertionError(
                    f"{label}: validator did not return a report: {result.stderr[:500]}"
                ) from error
            if report.get("valid") is not expected:
                failures.append(
                    f"{label}: expected valid={expected}, got {report.get('valid')}"
                )
                count += 1
                return
            require(
                result.returncode == (0 if expected else 1),
                f"{label}: validator execution failure",
            )
            if not expected:
                require(
                    bool(report.get("errors")), f"{label}: refusal lacks schema errors"
                )
            count += 1

        request_base = {"contract": CONTRACT, "capabilities": {}}
        requests = [
            {**request_base, "operation": "open_root", "root_ref": "root:fixture"},
            {
                **request_base,
                "operation": "open_read",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "no-links/v0",
                "name": "dir/file",
                "max_bytes": 5,
            },
            {
                **request_base,
                "operation": "open_regular",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "no-links/v0",
                "name": "dir/file",
            },
            {
                **request_base,
                "operation": "lookup",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "containment/v0",
                "name": "dir/file",
            },
            {
                **request_base,
                "operation": "create_exclusive",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "containment/v0",
                "name": "dir/new",
            },
            {
                **request_base,
                "operation": "write_atomic_exclusive",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "no-links/v0",
                "name": "dir/published.json",
                "max_bytes": 67108864,
                "content_length": 128,
                "content_digest": "sha256:" + "0" * 64,
                "durability": {"sync_data": True, "sync_parent": False},
            },
            {
                **request_base,
                "operation": "read_dir",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "no-links/v0",
                "name": "dir",
                "max_entries": 5,
            },
            {
                **request_base,
                "operation": "walk",
                "root_handle": "handle:root",
                "lifetime_generation": 1,
                "profile": "no-links/v0",
                "name": "dir",
                "max_entries": 5,
                "max_depth": 2,
            },
            {
                **request_base,
                "operation": "stat",
                "handle": "handle:file",
                "lifetime_generation": 1,
            },
            {
                **request_base,
                "operation": "same_object",
                "left_handle": "handle:a",
                "left_generation": 1,
                "right_handle": "handle:b",
                "right_generation": 2,
            },
        ]
        for request in requests:
            op = request["operation"]
            check("access-request", request, True, op + " request")
            check(
                "access-request",
                {**request, "host_path": "/outside"},
                False,
                op + " host-path injection",
            )
            missing = dict(request)
            del missing["operation"]
            check("access-request", missing, False, op + " missing operation")
        for value in ("", "/bad", "a\\b", "CON", "a\u0000b"):
            check(
                "access-request",
                {**requests[1], "name": value},
                True,
                "raw negative name",
            )
        for key, value in (
            ("max_bytes", -1),
            ("max_bytes", True),
            ("max_entries", 2),
            ("max_symlink_hops", 41),
            ("max_symlink_hops", 0),
            ("lifetime_generation", 0),
            ("profile", "invented/v0"),
        ):
            check(
                "access-request",
                {**requests[1], key: value},
                False,
                "request invalid " + key,
            )
        for index, key in (
            (1, "max_bytes"),
            (5, "max_bytes"),
            (5, "content_length"),
            (6, "max_entries"),
            (7, "max_entries"),
            (7, "max_depth"),
            (9, "right_generation"),
        ):
            value = dict(requests[index])
            del value[key]
            check("access-request", value, False, "missing " + key)
        walk_req = next(r for r in requests if r["operation"] == "walk")
        atomic_req = next(
            r for r in requests if r["operation"] == "write_atomic_exclusive"
        )
        create_req = next(r for r in requests if r["operation"] == "create_exclusive")
        open_reg_req = next(r for r in requests if r["operation"] == "open_regular")
        lookup_req = next(r for r in requests if r["operation"] == "lookup")
        for bad_depth in (0, -1, 257, True):
            check(
                "access-request",
                {**walk_req, "max_depth": bad_depth},
                False,
                "walk invalid max_depth " + repr(bad_depth),
            )
        check(
            "access-request",
            {**walk_req, "max_bytes": 10},
            False,
            "walk forbids max_bytes",
        )
        check(
            "access-request",
            {**walk_req, "max_entries": 131072},
            True,
            "walk max_entries at 131072 ceiling",
        )
        check(
            "access-request",
            {**walk_req, "max_entries": 131073},
            False,
            "walk max_entries above 131072 ceiling",
        )
        check(
            "access-request",
            {**atomic_req, "max_bytes": 67108864, "content_length": 67108864},
            True,
            "write_atomic_exclusive 64 MiB exact fit",
        )
        check(
            "access-request",
            {**atomic_req, "max_bytes": 0, "content_length": 0},
            True,
            "write_atomic_exclusive empty buffer",
        )
        check(
            "access-request",
            {**atomic_req, "max_bytes": 67108865, "content_length": 67108865},
            False,
            "write_atomic_exclusive max_bytes above 64 MiB ceiling",
        )
        check(
            "access-request",
            {**create_req, "content_length": 10},
            False,
            "create_exclusive forbids content_length",
        )
        check(
            "access-request",
            {**create_req, "durability": {"sync_data": True}},
            False,
            "create_exclusive forbids durability",
        )
        for req_item in (open_reg_req, lookup_req):
            for forbidden_k, forbidden_v in (
                ("max_bytes", 10),
                ("max_entries", 10),
                ("max_depth", 2),
                ("metadata", True),
                (
                    "expected_directory_identity",
                    {"kind": "unix", "device": "1", "inode": "2"},
                ),
            ):
                check(
                    "access-request",
                    {**req_item, forbidden_k: forbidden_v},
                    False,
                    f"{req_item['operation']} forbids {forbidden_k}",
                )
        # write_atomic_exclusive accepted & refused result schema controls
        atomic_ok = {
            "outcome": "accepted",
            "operation": "write_atomic_exclusive",
            "handle": "handle:pub",
            "lifetime_generation": 1,
            "mutation": "published",
            "byte_length": 67108864,
            "publish_status": "complete",
            "temporary_cleanup": "removed",
            "durability_achieved": {"data_synced": True, "parent_synced": False},
        }
        check(
            "access-result", atomic_ok, True, "write_atomic_exclusive complete result"
        )
        check(
            "access-result",
            {
                **atomic_ok,
                "publish_status": "published_cleanup_failed",
                "temporary_cleanup": "leftover",
                "leftover_path": ["dir", ".tmp-atomic-001"],
            },
            True,
            "write_atomic_exclusive published_cleanup_failed with leftover_path",
        )
        check(
            "access-result",
            {
                **atomic_ok,
                "publish_status": "published_cleanup_failed",
                "temporary_cleanup": "leftover",
            },
            False,
            "write_atomic_exclusive leftover missing leftover_path",
        )
        check(
            "access-result",
            {
                **atomic_ok,
                "publish_status": "complete",
                "temporary_cleanup": "leftover",
                "leftover_path": ["dir", ".tmp-atomic-001"],
            },
            False,
            "write_atomic_exclusive complete forbids leftover",
        )
        check(
            "access-result",
            {
                **atomic_ok,
                "publish_status": "published_durability_unmet",
                "durability_achieved": {"data_synced": True, "parent_synced": False},
            },
            True,
            "write_atomic_exclusive published_durability_unmet valid",
        )
        check(
            "access-result",
            {
                **atomic_ok,
                "publish_status": "published_durability_unmet",
                "durability_achieved": {"data_synced": True, "parent_synced": True},
            },
            False,
            "write_atomic_exclusive durability_unmet forbids parent_synced true",
        )
        check(
            "access-result",
            {
                "outcome": "refused",
                "operation": "write_atomic_exclusive",
                "error": {"category": "unknown_mutation_outcome"},
                "temporary_state": "unknown",
            },
            True,
            "write_atomic_exclusive unknown_mutation_outcome refusal",
        )
        check(
            "access-result",
            {
                "outcome": "refused",
                "operation": "write_atomic_exclusive",
                "error": {"category": "io_error"},
                "temporary_state": "leftover",
                "leftover_path": ["dir", ".tmp-atomic-001"],
            },
            True,
            "write_atomic_exclusive refusal with leftover_path",
        )
        check(
            "access-result",
            {
                "outcome": "refused",
                "operation": "write_atomic_exclusive",
                "error": {"category": "io_error"},
                "temporary_state": "leftover",
            },
            False,
            "write_atomic_exclusive refusal leftover missing leftover_path",
        )
        read_dir_req = next(r for r in requests if r["operation"] == "read_dir")
        check(
            "access-request",
            {**read_dir_req, "max_entries": 100000},
            True,
            "read_dir max_entries at 100000",
        )
        check(
            "access-request",
            {**read_dir_req, "max_entries": 131072},
            True,
            "read_dir max_entries at 131072 ceiling",
        )
        check(
            "access-request",
            {**read_dir_req, "max_entries": 131073},
            False,
            "read_dir max_entries above 131072 ceiling",
        )
        check(
            "access-request",
            {**read_dir_req, "max_depth": 2},
            False,
            "read_dir forbids max_depth",
        )

        for name in ("a", "dir/file.txt", "caf\u00e9", "cafe\u0301", "file-name"):
            check("root-relative-name", name, True, "admitted " + name)
        for name in (
            "",
            "/a",
            "a/",
            "a//b",
            "a\\b",
            "a\u0000b",
            "a:stream",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "CON",
            "nul.txt",
            "LPT1",
            "COM¹.txt",
            "a/NuL.x",
            "file.",
            "file ",
        ):
            check(
                "root-relative-name",
                name,
                False,
                "structural name refusal " + repr(name),
            )
        for name in ("CON", "file.", "a\\b", "file ", "caf\u00e9"):
            check("observed-name", name, True, "observed non-admitted name")
        for name in ("", ".", "..", "a/b", "a\u0000b"):
            check("observed-name", name, False, "invalid observed entry")
        for path_parts in (
            ["a"],
            ["sub", "CON"],
            ["sub", "file."],
            ["a\\b", "caf\u00e9"],
            ["a"] * 514,
        ):
            check(
                "observed-relative-path",
                path_parts,
                True,
                "observed relative path",
            )
        for bad_parts in (
            [],
            [""],
            ["."],
            [".."],
            ["a/b"],
            ["a", "b\u0000c"],
            "a/b",
        ):
            check(
                "observed-relative-path",
                bad_parts,
                False,
                "invalid observed relative path",
            )

        identity = {"kind": "unix", "device": "1", "inode": "23"}
        parent_identity = {"kind": "unix", "device": "1", "inode": "2"}
        sample_mtime = {"seconds": "1766050000", "nanoseconds": 123456789}
        handle = {"handle": "handle:result", "lifetime_generation": 1}
        results = [
            {
                "outcome": "accepted",
                "operation": "open_root",
                **handle,
                "identity": identity,
            },
            {
                "outcome": "accepted",
                "operation": "open_read",
                **handle,
                "byte_length": 5,
            },
            {
                "outcome": "accepted",
                "operation": "open_regular",
                **handle,
                "identity": identity,
                "byte_length": 5,
                "mtime": sample_mtime,
                "parent_identity": parent_identity,
            },
            {
                "outcome": "accepted",
                "operation": "lookup",
                "kind": "regular_file",
                "byte_length": 5,
                "identity": identity,
                "mtime": sample_mtime,
                "parent_identity": parent_identity,
            },
            {
                "outcome": "accepted",
                "operation": "create_exclusive",
                **handle,
                "mutation": "created",
            },
            {
                "outcome": "accepted",
                "operation": "read_dir",
                "entries": [{"name": "CON", "kind": "symlink"}],
            },
            {
                "outcome": "accepted",
                "operation": "walk",
                "depth_pruned": False,
                "entries": [
                    {
                        "observed_path": ["dir", "sub"],
                        "kind": "directory",
                        "depth": 1,
                        "descent": "descended",
                    },
                    {
                        "observed_path": ["dir", "CON"],
                        "kind": "symlink",
                        "depth": 1,
                        "descent": "not_applicable",
                    },
                ],
            },
            {
                "outcome": "accepted",
                "operation": "stat",
                "kind": "regular_file",
                "byte_length": 5,
                "identity": identity,
                "mtime": sample_mtime,
            },
            {"outcome": "accepted", "operation": "same_object", "same_object": False},
        ]
        walk_pruned_result = {
            "outcome": "accepted",
            "operation": "walk",
            "depth_pruned": True,
            "entries": [
                {
                    "observed_path": ["dir", "sub"],
                    "kind": "directory",
                    "depth": 1,
                    "descent": "not_descended_depth_limit",
                }
            ],
        }
        check("access-result", walk_pruned_result, True, "walk pruned result")
        for bad_walk, label in (
            (
                {**walk_pruned_result, "depth_pruned": False},
                "walk depth_pruned false with pruned entry",
            ),
            (
                {
                    **next(r for r in results if r["operation"] == "walk"),
                    "depth_pruned": True,
                },
                "walk depth_pruned true with no pruned entry",
            ),
            (
                {
                    "outcome": "accepted",
                    "operation": "walk",
                    "depth_pruned": False,
                    "entries": [
                        {
                            "observed_path": ["dir", "sub"],
                            "kind": "directory",
                            "depth": 1,
                            "descent": "not_applicable",
                        }
                    ],
                },
                "walk directory with not_applicable descent",
            ),
            (
                {
                    "outcome": "accepted",
                    "operation": "walk",
                    "depth_pruned": False,
                    "entries": [
                        {
                            "observed_path": ["dir", "link"],
                            "kind": "symlink",
                            "depth": 1,
                            "descent": "descended",
                        }
                    ],
                },
                "walk symlink with descended",
            ),
            (
                {
                    "outcome": "accepted",
                    "operation": "walk",
                    "depth_pruned": False,
                    "entries": [
                        {
                            "observed_path": ["dir", "f"],
                            "kind": "regular_file",
                            "depth": 1,
                            "descent": "not_applicable",
                            "identity": {"kind": "unix", "device": "1"},
                        }
                    ],
                },
                "walk entry rejects malformed identity",
            ),
        ):
            check("access-result", bad_walk, False, label)
        for result in results:
            op = result["operation"]
            check("access-result", result, True, op + " result")
            check(
                "access-result",
                {"outcome": "accepted", "operation": op},
                False,
                op + " missing payload",
            )
            check(
                "access-result",
                {**result, "error": {"category": "io_error"}},
                False,
                op + " success with error",
            )
        for reason in (
            "escape",
            "link_refused",
            "reparse_refused",
            "special_file",
            "cross_device",
            "hop_limit",
        ):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": "open_read",
                    "error": {"category": "policy_denied", "reason": reason},
                },
                True,
                "policy " + reason,
            )
        for allowed_op in ("open_root", "read_dir"):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": allowed_op,
                    "error": {
                        "category": "policy_denied",
                        "reason": "identity_mismatch",
                    },
                },
                True,
                f"identity_mismatch allowed on {allowed_op}",
            )
        for disallowed_op in (
            "open_read",
            "open_regular",
            "lookup",
            "walk",
            "create_exclusive",
            "write_atomic_exclusive",
        ):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": disallowed_op,
                    "error": {
                        "category": "policy_denied",
                        "reason": "identity_mismatch",
                    },
                },
                False,
                f"identity_mismatch forbidden on {disallowed_op}",
            )
        for category in (
            "invalid_name",
            "unsupported_capability",
            "not_found",
            "already_exists",
            "wrong_type",
            "bound_exceeded",
            "io_error",
            "unknown_mutation_outcome",
        ):
            result = {
                "outcome": "refused",
                "operation": "create_exclusive",
                "error": {"category": category},
            }
            check("access-result", result, True, "error " + category)
            check(
                "access-result",
                {**result, "error": {"category": category, "reason": "escape"}},
                False,
                "reason on " + category,
            )
        for category in (
            "invalid_name",
            "wrong_type",
            "io_error",
            "not_found",
        ):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": "walk",
                    "error": {"category": category},
                    "observed_path": ["a", "CON"],
                },
                True,
                "walk refusal observed_path allowed on " + category,
            )
        check(
            "access-result",
            {
                "outcome": "refused",
                "operation": "walk",
                "error": {"category": "policy_denied", "reason": "link_refused"},
                "observed_path": ["a", "sub"],
            },
            True,
            "walk refusal observed_path allowed on policy_denied",
        )
        for category in ("bound_exceeded", "unsupported_capability"):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": "walk",
                    "error": {"category": category},
                    "observed_path": ["a", "sub"],
                },
                False,
                "walk refusal observed_path forbidden on " + category,
            )
        for non_walk in ("read_dir", "open_read", "create_exclusive"):
            check(
                "access-result",
                {
                    "outcome": "refused",
                    "operation": non_walk,
                    "error": {"category": "invalid_name"},
                    "observed_path": ["a", "sub"],
                },
                False,
                "non-walk refusal observed_path forbidden on " + non_walk,
            )
        for error in (
            {"category": "policy_denied"},
            {"category": "policy_denied", "reason": "ads_ambiguity"},
            {"category": "io_error", "message": "/outside/path"},
            {"category": "invented"},
        ):
            check(
                "access-result",
                {"outcome": "refused", "operation": "open_read", "error": error},
                False,
                "closed error vocabulary",
            )
        for op in ("stat", "same_object"):
            for category in ("io_error", "unsupported_capability"):
                check(
                    "access-result",
                    {
                        "outcome": "refused",
                        "operation": op,
                        "error": {"category": category},
                    },
                    True,
                    "held-handle refusal " + category,
                )
            for category in (
                "invalid_name",
                "bound_exceeded",
                "already_exists",
                "unknown_mutation_outcome",
            ):
                check(
                    "access-result",
                    {
                        "outcome": "refused",
                        "operation": op,
                        "error": {"category": category},
                    },
                    False,
                    "impossible held-handle error",
                )
        stat_result = next(r for r in results if r["operation"] == "stat")
        windows_identity = {
            "kind": "windows",
            "volume_serial": "000000000000000A",
            "file_id_128": "0" * 32,
        }
        check(
            "access-result",
            {**stat_result, "identity": windows_identity},
            True,
            "full-width Windows identity",
        )
        check(
            "access-result",
            {**stat_result, "identity": {**windows_identity, "volume_serial": "A"}},
            False,
            "noncanonical Windows serial",
        )
        for bad_identity in (
            {**identity, "inode": "01"},
            {**identity, "inode": 23},
            {"kind": "windows", "volume_serial": "1", "file_id_128": "short"},
        ):
            check(
                "access-result",
                {**stat_result, "identity": bad_identity},
                False,
                "identity precision",
            )

        cell = {
            "os": "linux",
            "arch": "arm64",
            "filesystem": "ext4",
            "backend": "linux-openat-walk",
            "operation": "open_read",
            "profile": "no-links/v0",
            "observation_point": "final_open",
            "adversary_level": "stable_tree",
            "enforcement": "manual_stepwise",
            "kernel_mechanism": "openat-directory-nofollow",
            "evidence_refs": ["evidence:fixture"],
            "no_xdev": False,
        }
        report = {
            "capabilities": ["contract: filesystem-access/v0"],
            "report_id": "fixture",
            "cells": [cell],
        }
        check("capability-report", report, True, "manual qualified shape")
        for change in (
            {"adversary_level": "concurrent_rename_resistant"},
            {"enforcement": "kernel_atomic"},
            {"os": "windows"},
            {"evidence_refs": []},
            {"operation": "stat"},
        ):
            check(
                "capability-report",
                {**report, "cells": [{**cell, **change}]},
                False,
                "invalid claim " + repr(change),
            )
        atomic = {
            **cell,
            "backend": "linux-openat2",
            "enforcement": "kernel_atomic",
            "adversary_level": "concurrent_rename_resistant",
            "kernel_mechanism": "openat2-beneath",
        }
        check(
            "capability-report",
            {**report, "cells": [atomic]},
            True,
            "atomic final-open shape",
        )
        check(
            "capability-report",
            {**report, "cells": [{**atomic, "operation": "create_exclusive"}]},
            True,
            "atomic create shape",
        )
        for operation, point in (
            ("create_exclusive", "parent_admission"),
            ("open_regular", "final_open"),
            ("lookup", "final_observation"),
            ("read_dir", "directory_enumeration"),
            ("walk", "directory_enumeration"),
            ("stat", "held_handle_stat"),
            ("same_object", "identity_comparison"),
            ("open_root", "root_open"),
        ):
            check(
                "capability-report",
                {
                    **report,
                    "cells": [
                        {**atomic, "operation": operation, "observation_point": point}
                    ],
                },
                False,
                "atomic backend cannot qualify " + operation + " at " + point,
            )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "walk",
                        "observation_point": "directory_enumeration",
                    }
                ],
            },
            True,
            "manual walk stable_tree shape",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "walk",
                        "observation_point": "final_open",
                    }
                ],
            },
            False,
            "walk observation mismatch",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "create_exclusive",
                        "observation_point": "identity_comparison",
                    }
                ],
            },
            False,
            "create observation mismatch",
        )
        for os_name, arch_name, fs_name, backend_name, mech in (
            ("linux", "amd64", "ext4", "linux-openat-walk", "linkat_no_replace"),
            ("darwin", "arm64", "apfs", "darwin-openat-walk", "renameatx_np_noreplace"),
            (
                "windows",
                "amd64",
                "ntfs",
                "windows-ntcreatefile-walk",
                "nt_set_information_file_link_no_replace",
            ),
            (
                "windows",
                "arm64",
                "ntfs",
                "windows-ntcreatefile-walk",
                "nt_set_information_file_link_no_replace",
            ),
        ):
            check(
                "capability-report",
                {
                    **report,
                    "cells": [
                        {
                            **cell,
                            "os": os_name,
                            "arch": arch_name,
                            "filesystem": fs_name,
                            "backend": backend_name,
                            "operation": "write_atomic_exclusive",
                            "observation_point": "final_publish",
                            "publish_mechanism": mech,
                            "durability_support": {
                                "sync_data": True,
                                "sync_parent": os_name != "windows",
                            },
                        }
                    ],
                },
                True,
                f"write_atomic_exclusive cell {os_name}/{arch_name}",
            )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "write_atomic_exclusive",
                        "observation_point": "final_publish",
                    }
                ],
            },
            False,
            "write_atomic_exclusive cell missing publish_mechanism and durability_support",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "create_exclusive",
                        "observation_point": "final_open",
                        "publish_mechanism": "linkat_no_replace",
                        "durability_support": {"sync_data": True, "sync_parent": True},
                    }
                ],
            },
            False,
            "create_exclusive cell forbids publish_mechanism",
        )
        for key in cell:
            changed = dict(cell)
            del changed[key]
            if key != "no_xdev":
                check(
                    "capability-report",
                    {**report, "cells": [changed]},
                    False,
                    "claim missing " + key,
                )
        corpus = json.loads((FAMILY / "cases.json").read_text(encoding="utf-8"))
        check("cases", corpus, True, "published recipe corpus")
        check("cases", {**corpus, "cases": []}, False, "empty recipe corpus")
        for case in corpus["cases"]:
            if case["operation"] in ("open_root", "stat", "same_object"):
                for change in ("mismatch", "duplicate", "missing"):
                    bad_case = copy.deepcopy(case)
                    if change == "mismatch":
                        bad_case["operation"] = "read_dir"
                    elif change == "duplicate":
                        bad_case["request"] = {"no_xdev": True}
                    else:
                        del bad_case["access_request"]
                    check(
                        "cases",
                        {**corpus, "cases": [bad_case]},
                        False,
                        "root/held request source " + change,
                    )
        root_case = next(c for c in corpus["cases"] if c["operation"] == "open_root")
        for missing in ("runtime", "root_bindings"):
            bad_case = copy.deepcopy(root_case)
            if missing == "runtime":
                del bad_case["runtime"]
            else:
                del bad_case["runtime"]["root_bindings"]
            check(
                "cases",
                {**corpus, "cases": [bad_case]},
                False,
                "missing root binding table " + missing,
            )
        for key, invalid in (
            ("ref", "../root"),
            ("path", "../outside"),
            ("host_path", "/outside"),
        ):
            bad_case = copy.deepcopy(root_case)
            bad_case["runtime"]["root_bindings"][0][key] = invalid
            check(
                "cases",
                {**corpus, "cases": [bad_case]},
                False,
                "invalid root binding " + key,
            )
        path_case = next(c for c in corpus["cases"] if c["operation"] == "open_read")
        for guarantee in (
            {"no_xdev": True},
            {"adversary": "concurrent_rename_resistant"},
        ):
            bad_case = copy.deepcopy(path_case)
            bad_case["request"] = {}
            bad_case["access_request"] = {**requests[1], "capabilities": guarantee}
            check(
                "cases",
                {**corpus, "cases": [bad_case]},
                False,
                "embedded path request cannot weaken guarantee",
            )
        bad_case = copy.deepcopy(
            next(c for c in corpus["cases"] if c["operation"] == "stat")
        )
        bad_case["operation"] = "open_root"
        check(
            "cases",
            {**corpus, "cases": [bad_case]},
            False,
            "root/held operation mismatch",
        )
        bad = copy.deepcopy(corpus)
        bad["cases"][0]["recipe"][0]["host_path"] = "/outside"
        check("cases", bad, False, "recipe host-path injection")
        for path in ("a/../escape", "a//b", "a\\b", "/outside", "a/."):
            bad = copy.deepcopy(corpus)
            bad["cases"][0]["recipe"][0]["path"] = path
            check("cases", bad, False, "unsafe recipe location")
        for extra in ({"category": "io_error"}, {"reason": "escape"}):
            bad = copy.deepcopy(corpus)
            bad["cases"][0]["expected"].update(extra)
            check("cases", bad, False, "success with expected error")

        # Optional filesystem_policy table controls on capability-report
        base_cell = {
            "os": "linux",
            "arch": "x86_64",
            "filesystem": "ext4",
            "backend": "linux-openat-walk",
            "operation": "open_read",
            "profile": "no-links/v0",
            "observation_point": "final_open",
            "adversary_level": "stable_tree",
            "enforcement": "manual_stepwise",
            "kernel_mechanism": "openat(O_NOFOLLOW|O_NONBLOCK)",
            "evidence_refs": ["evidence:linux-ext4-read"],
        }
        valid_policy_report = {
            "capabilities": ["contract: filesystem-access/v0"],
            "report_id": "report-fs-policy-1",
            "cells": [
                base_cell,
                {
                    **base_cell,
                    "operation": "open_regular",
                    "observation_point": "final_open",
                },
                {
                    **base_cell,
                    "operation": "lookup",
                    "observation_point": "final_observation",
                },
            ],
            "filesystem_policy": [
                {
                    "filesystem": "ext4",
                    "operation": "open_read",
                    "disposition": "allowed",
                    "evidence": "graded_cell",
                    "evidence_refs": ["evidence:linux-ext4-read"],
                },
                {
                    "filesystem": "overlayfs",
                    "operation": "open_read",
                    "disposition": "allowed",
                    "evidence": "ungraded_allowed",
                    "stated_limit": "lower layers verified only when mountinfo is readable",
                },
                {
                    "filesystem": "virtiofs",
                    "operation": "open_read",
                    "disposition": "refused",
                    "evidence": "refused_by_policy",
                },
                {
                    "filesystem": "ext4",
                    "operation": "open_regular",
                    "disposition": "allowed",
                    "evidence": "graded_cell",
                    "evidence_refs": ["evidence:linux-ext4-read"],
                },
                {
                    "filesystem": "ext4",
                    "operation": "lookup",
                    "disposition": "allowed",
                    "evidence": "graded_cell",
                    "evidence_refs": ["evidence:linux-ext4-read"],
                },
                {
                    "filesystem": "ext4",
                    "operation": "stat",
                    "disposition": "allowed",
                    "evidence": "graded_cell",
                    "evidence_refs": ["evidence:linux-ext4-read"],
                },
            ],
        }
        check("capability-report", valid_policy_report, True, "valid filesystem_policy")
        bad_graded_no_refs = copy.deepcopy(valid_policy_report)
        del bad_graded_no_refs["filesystem_policy"][0]["evidence_refs"]
        check(
            "capability-report",
            bad_graded_no_refs,
            False,
            "graded_cell requires evidence_refs",
        )
        bad_refused_wrong_evidence = copy.deepcopy(valid_policy_report)
        bad_refused_wrong_evidence["filesystem_policy"][2]["evidence"] = (
            "ungraded_allowed"
        )
        check(
            "capability-report",
            bad_refused_wrong_evidence,
            False,
            "refused requires refused_by_policy",
        )
        bad_ungraded_with_refs = copy.deepcopy(valid_policy_report)
        bad_ungraded_with_refs["filesystem_policy"][1]["evidence_refs"] = [
            "evidence:extra"
        ]
        check(
            "capability-report",
            bad_ungraded_with_refs,
            False,
            "ungraded_allowed forbids evidence_refs",
        )

        # Opt-in walk entry identity schema controls
        walk_req_id = {
            **request_base,
            "operation": "walk",
            "root_handle": "handle:root",
            "lifetime_generation": 1,
            "profile": "no-links/v0",
            "name": "a",
            "max_entries": 16,
            "max_depth": 3,
            "include_identity": True,
        }
        check("access-request", walk_req_id, True, "walk include_identity=true")
        bad_read_dir_id = {
            **request_base,
            "operation": "read_dir",
            "root_handle": "handle:root",
            "lifetime_generation": 1,
            "profile": "no-links/v0",
            "name": "a",
            "max_entries": 16,
            "include_identity": True,
        }
        check(
            "access-request",
            bad_read_dir_id,
            False,
            "include_identity forbidden on read_dir",
        )
        walk_res_id = {
            "outcome": "accepted",
            "operation": "walk",
            "depth_pruned": False,
            "entries": [
                {
                    "observed_path": ["a", "f"],
                    "kind": "regular_file",
                    "depth": 1,
                    "descent": "not_applicable",
                    "identity": {"kind": "unix", "device": "1", "inode": "2"},
                },
                {
                    "observed_path": ["a", "g"],
                    "kind": "regular_file",
                    "depth": 1,
                    "descent": "not_applicable",
                    "identity": {"kind": "unix", "device": "1", "inode": "3"},
                },
            ],
        }
        check(
            "access-result", walk_res_id, True, "walk result all entries have identity"
        )
        bad_walk_res_mixed = copy.deepcopy(walk_res_id)
        del bad_walk_res_mixed["entries"][1]["identity"]
        check(
            "access-result",
            bad_walk_res_mixed,
            False,
            "walk result forbids mixed identity presence",
        )
        walk_cell_id = {
            **base_cell,
            "operation": "walk",
            "observation_point": "directory_enumeration",
            "walk_entry_identity": True,
        }
        check(
            "capability-report",
            {
                "capabilities": ["contract: filesystem-access/v0"],
                "report_id": "report-walk-id-1",
                "cells": [walk_cell_id],
            },
            True,
            "walk cell allows walk_entry_identity",
        )
        bad_non_walk_cell_id = {**base_cell, "walk_entry_identity": True}
        check(
            "capability-report",
            {
                "capabilities": ["contract: filesystem-access/v0"],
                "report_id": "report-walk-id-bad",
                "cells": [bad_non_walk_cell_id],
            },
            False,
            "non-walk cell forbids walk_entry_identity",
        )

        # cases.schema.json walk include_identity <-> expected.entries consistency
        walk_id_case = next(
            c for c in corpus["cases"] if c["id"] == "walk-identity-opt-in-nested"
        )
        bad_case_mixed = copy.deepcopy(walk_id_case)
        del bad_case_mixed["expected"]["entries"][0]["identity"]
        check(
            "cases",
            {**corpus, "cases": [bad_case_mixed]},
            False,
            "cases walk include_identity=true forbids mixed identity presence",
        )
        bad_case_all_omitted = copy.deepcopy(walk_id_case)
        for entry in bad_case_all_omitted["expected"]["entries"]:
            del entry["identity"]
        check(
            "cases",
            {**corpus, "cases": [bad_case_all_omitted]},
            False,
            "cases walk include_identity=true requires identity on expected entries",
        )
        bad_case_false_with_id = copy.deepcopy(walk_id_case)
        bad_case_false_with_id["include_identity"] = False
        check(
            "cases",
            {**corpus, "cases": [bad_case_false_with_id]},
            False,
            "cases walk include_identity=false forbids identity on expected entries",
        )

        # Extended schema controls: mtime, stat, lookup, open_regular, read_dir metadata & expected_directory_identity
        check(
            "access-request",
            {
                **read_dir_req,
                "metadata": True,
                "expected_directory_identity": parent_identity,
            },
            True,
            "read_dir metadata and expected_directory_identity valid",
        )
        check(
            "access-request",
            {**walk_req, "metadata": True},
            False,
            "walk forbids read_dir metadata flag",
        )
        lookup_res = next(r for r in results if r["operation"] == "lookup")
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "lookup",
                "kind": "directory",
                "identity": identity,
                "mtime": sample_mtime,
                "parent_identity": parent_identity,
            },
            True,
            "lookup directory omits byte_length",
        )
        check(
            "access-result",
            {**lookup_res, "kind": "symlink"},
            False,
            "lookup symlink forbids byte_length",
        )
        lookup_missing_len = dict(lookup_res)
        del lookup_missing_len["byte_length"]
        check(
            "access-result",
            lookup_missing_len,
            False,
            "lookup regular_file requires byte_length",
        )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "stat",
                "kind": "directory",
                "identity": identity,
                "mtime": sample_mtime,
            },
            True,
            "stat directory omits byte_length",
        )
        check(
            "access-result",
            {"outcome": "accepted", "operation": "stat", "identity": identity},
            False,
            "legacy identity-only stat rejected",
        )
        open_regular_res = next(r for r in results if r["operation"] == "open_regular")
        for op_name, base_obj, required_fields in (
            ("stat", stat_result, ("kind", "identity", "mtime", "byte_length")),
            (
                "lookup",
                lookup_res,
                ("kind", "identity", "mtime", "parent_identity", "byte_length"),
            ),
            (
                "open_regular",
                open_regular_res,
                (
                    "handle",
                    "lifetime_generation",
                    "identity",
                    "byte_length",
                    "mtime",
                    "parent_identity",
                ),
            ),
        ):
            for omitted_field in required_fields:
                partial_res = dict(base_obj)
                del partial_res[omitted_field]
                check(
                    "access-result",
                    partial_res,
                    False,
                    f"{op_name} accepted result rejects omitted {omitted_field}",
                )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "lookup",
                "kind": "reparse_point",
                "identity": windows_identity,
                "mtime": sample_mtime,
                "parent_identity": windows_identity,
            },
            True,
            "lookup reparse_point omits byte_length",
        )
        check(
            "access-result",
            {
                "outcome": "refused",
                "operation": "lookup",
                "error": {"category": "policy_denied", "reason": "reparse_refused"},
            },
            True,
            "lookup refused reparse_refused valid",
        )
        for valid_i64_sec, label in (
            ("9223372036854775807", "mtime int64 max seconds"),
            ("-9223372036854775808", "mtime int64 min seconds"),
        ):
            check(
                "access-result",
                {**stat_result, "mtime": {"seconds": valid_i64_sec, "nanoseconds": 0}},
                True,
                label,
            )
        for bad_mtime, label in (
            ({"seconds": "-0", "nanoseconds": 0}, "mtime -0 seconds"),
            ({"seconds": "01", "nanoseconds": 0}, "mtime leading zero seconds"),
            ({"seconds": "+1", "nanoseconds": 0}, "mtime plus sign seconds"),
            (
                {"seconds": "9223372036854775808", "nanoseconds": 0},
                "mtime int64 max+1 overflow seconds",
            ),
            (
                {"seconds": "-9223372036854775809", "nanoseconds": 0},
                "mtime int64 min-1 underflow seconds",
            ),
            ({"seconds": 100, "nanoseconds": 0}, "mtime numeric seconds"),
            ({"seconds": "0", "nanoseconds": -1}, "mtime negative nanoseconds"),
            ({"seconds": "0", "nanoseconds": 1000000000}, "mtime 1e9 nanoseconds"),
        ):
            check(
                "access-result",
                {**stat_result, "mtime": bad_mtime},
                False,
                label,
            )
        read_dir_meta_ok = {
            "outcome": "accepted",
            "operation": "read_dir",
            "directory_identity": parent_identity,
            "entries": [
                {
                    "name": "f.txt",
                    "kind": "regular_file",
                    "byte_length": 4,
                    "identity": identity,
                    "mtime": sample_mtime,
                },
                {
                    "name": "sub",
                    "kind": "directory",
                    "identity": identity,
                    "mtime": sample_mtime,
                },
            ],
        }
        check(
            "access-result",
            read_dir_meta_ok,
            True,
            "read_dir metadata result valid",
        )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "read_dir",
                "entries": [{"name": "e", "kind": "regular_file"}] * 100000,
            },
            True,
            "read_dir result entries at 100000",
        )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "read_dir",
                "entries": [{"name": "e", "kind": "regular_file"}] * 131072,
            },
            True,
            "read_dir result entries at 131072 ceiling",
        )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "read_dir",
                "entries": [{"name": "e", "kind": "regular_file"}] * 131073,
            },
            False,
            "read_dir result entries above 131072 ceiling",
        )
        read_dir_meta_no_dir_id = dict(read_dir_meta_ok)
        del read_dir_meta_no_dir_id["directory_identity"]
        check(
            "access-result",
            read_dir_meta_no_dir_id,
            False,
            "read_dir non-empty metadata entries require directory_identity",
        )
        check(
            "access-result",
            {
                "outcome": "accepted",
                "operation": "read_dir",
                "entries": [
                    {"name": "f.txt", "kind": "regular_file", "byte_length": 4}
                ],
            },
            False,
            "plain read_dir forbids byte_length without identity and mtime",
        )
        bad_mixed_rd = copy.deepcopy(read_dir_meta_ok)
        bad_mixed_rd["entries"].append({"name": "plain", "kind": "directory"})
        check(
            "access-result",
            bad_mixed_rd,
            False,
            "read_dir forbids mixed metadata and plain entries",
        )
        bad_dir_len_rd = copy.deepcopy(read_dir_meta_ok)
        bad_dir_len_rd["entries"][1]["byte_length"] = 0
        check(
            "access-result",
            bad_dir_len_rd,
            False,
            "read_dir metadata directory entry forbids byte_length",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "open_regular",
                        "observation_point": "final_open",
                    }
                ],
            },
            True,
            "open_regular stable_tree final_open cell valid",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "lookup",
                        "observation_point": "final_observation",
                    }
                ],
            },
            True,
            "lookup stable_tree final_observation cell valid",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "lookup",
                        "observation_point": "final_open",
                    }
                ],
            },
            False,
            "lookup cell rejects final_open observation_point",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "operation": "read_dir",
                        "observation_point": "directory_enumeration",
                        "read_dir_entry_metadata": True,
                    }
                ],
            },
            True,
            "read_dir cell allows read_dir_entry_metadata",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [
                    {
                        **cell,
                        "backend": "linux-openat2",
                        "enforcement": "kernel_atomic",
                        "adversary_level": "stable_tree",
                        "operation": "open_regular",
                        "observation_point": "final_open",
                    }
                ],
            },
            False,
            "open_regular rejects kernel_atomic enforcement",
        )
        check(
            "capability-report",
            {
                **report,
                "cells": [{**cell, "read_dir_entry_metadata": True}],
            },
            False,
            "non-read_dir cell forbids read_dir_entry_metadata",
        )

        # cases.schema.json read_dir directory_identity and entry-shape parity controls
        rd_expected_id_case = next(
            c
            for c in corpus["cases"]
            if c["id"] == "read-dir-expected-identity-match-empty"
        )
        bad_rd_missing_dir_id = copy.deepcopy(rd_expected_id_case)
        del bad_rd_missing_dir_id["expected"]["directory_identity"]
        check(
            "cases",
            {**corpus, "cases": [bad_rd_missing_dir_id]},
            False,
            "cases read_dir expected_directory_identity requires expected.directory_identity",
        )
        plain_rd_case = next(
            c
            for c in corpus["cases"]
            if c["operation"] == "read_dir"
            and not c.get("metadata")
            and "expected_directory_identity" not in c
            and c["expected"]["outcome"] == "accepted"
        )
        bad_plain_rd_dir_id = copy.deepcopy(plain_rd_case)
        bad_plain_rd_dir_id["expected"]["directory_identity"] = parent_identity
        check(
            "cases",
            {**corpus, "cases": [bad_plain_rd_dir_id]},
            False,
            "cases plain read_dir forbids expected.directory_identity",
        )
        bad_rd_walk_entry = copy.deepcopy(plain_rd_case)
        bad_rd_walk_entry["expected"]["entries"] = [
            {
                "observed_path": ["a", "b"],
                "kind": "directory",
                "depth": 1,
                "descent": "descended",
            }
        ]
        check(
            "cases",
            {**corpus, "cases": [bad_rd_walk_entry]},
            False,
            "cases read_dir rejects walk-shaped expected entries",
        )
        rd_100k_case = copy.deepcopy(plain_rd_case)
        rd_100k_case["max_entries"] = 100000
        check(
            "cases",
            {**corpus, "cases": [rd_100k_case]},
            True,
            "cases read_dir allows max_entries at 100000",
        )
        rd_131072_case = copy.deepcopy(plain_rd_case)
        rd_131072_case["max_entries"] = 131072
        check(
            "cases",
            {**corpus, "cases": [rd_131072_case]},
            True,
            "cases read_dir allows max_entries at 131072 ceiling",
        )
        rd_131073_case = copy.deepcopy(plain_rd_case)
        rd_131073_case["max_entries"] = 131073
        check(
            "cases",
            {**corpus, "cases": [rd_131073_case]},
            False,
            "cases read_dir rejects max_entries above 131072 ceiling",
        )
        swap_case = next(
            c
            for c in corpus["cases"]
            if c["id"] == "lookup-parent-swap-hardlink-detected"
        )
        bad_swap_no_pre_open = copy.deepcopy(swap_case)
        del bad_swap_no_pre_open["runtime"]["pre_open"]
        check(
            "cases",
            {**corpus, "cases": [bad_swap_no_pre_open]},
            False,
            "cases matches_pre_open_* requires runtime.pre_open",
        )
        bad_swap_refused = copy.deepcopy(swap_case)
        bad_swap_refused["expected"] = {
            "outcome": "refused",
            "category": "not_found",
            "matches_pre_open_identity": False,
        }
        check(
            "cases",
            {**corpus, "cases": [bad_swap_refused]},
            False,
            "cases refused outcome forbids matches_pre_open_*",
        )
        bad_live_handle_parent = copy.deepcopy(
            next(c for c in corpus["cases"] if c["id"] == "stat-directory-handle")
        )
        bad_live_handle_parent["runtime"]["live_handles"][0]["parent_identity"] = (
            parent_identity
        )
        check(
            "cases",
            {**corpus, "cases": [bad_live_handle_parent]},
            False,
            "cases live_handles rejects parent_identity",
        )
        bad_mutations_without_pre_open = copy.deepcopy(
            next(
                c
                for c in corpus["cases"]
                if c["id"] == "lookup-parent-renamed-old-name-not-found"
            )
        )
        del bad_mutations_without_pre_open["runtime"]["pre_open"]
        check(
            "cases",
            {**corpus, "cases": [bad_mutations_without_pre_open]},
            False,
            "cases runtime.mutations requires runtime.pre_open",
        )
        bad_held_with_pre_open = copy.deepcopy(
            next(c for c in corpus["cases"] if c["id"] == "stat-directory-handle")
        )
        bad_held_with_pre_open["runtime"]["pre_open"] = {
            "name": "dir",
            "profile": "no-links/v0",
        }
        check(
            "cases",
            {**corpus, "cases": [bad_held_with_pre_open]},
            False,
            "cases held-handle operation forbids runtime.pre_open",
        )
    require(not failures, "schema controls failed:\n" + "\n".join(failures))
    print(f"[ok] filesystem-access schema controls: {count}")
    return count


if __name__ == "__main__":
    run_schema_controls()
