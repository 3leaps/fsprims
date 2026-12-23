#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the fsprims conformance claim against the pinned contract.

conformance/claims.json gives every vendored filesystem-access/v0 case exactly
one grade, and conformance/vectors.json adds fsprims-authored vectors. This
script checks both with the vendored reference interpreter, never with an
fsprims implementation:

- the claim pin matches contract/PIN.md field by field;
- every vendored case id is graded exactly once, and each grade is allowed for
  that case's profile and operation; a case whose operation the claim lists as
  not claimed is graded `not_claimed`, and only such a case;
- every vector validates against the vendored cases.schema.json (via goneat)
  and states a complete expectation;
- under a reference model (the contract interpreter, gated at capability
  selection: an unclaimed profile or unsupported capability is refused after
  shape and lexical validation and before resolution or mutation):
  `as_vendored` cases meet their vendored expectation, `refused` cases (a path
  operation that requests a capability the claim refuses: `no_xdev`, or a
  walk with `include_identity`) meet the claim's refusal expectation without
  mutation, and every vector meets its own expectation. The reference model
  never offers walk entry identity, whatever a case's runtime says;
- per tree: `trees` lists the profiles a tree enforces when it differs from
  `profiles`, the operations it does not offer yet, and the request features
  it does not offer yet (`read_dir_entry_metadata`: a `read_dir` with
  `metadata`; `read_dir_expected_directory_identity`: a `read_dir` with
  `expected_directory_identity`); an entry's per-tree grade (keyed by the
  tree name) replaces `grade` for that tree. Under that tree's reference
  model every case meets its per-tree grade, a per-tree `refused` is used
  only where that tree refuses the request, a per-tree `not_claimed` is the
  grade for, and only for, a case of an operation or feature that tree does
  not offer, and every vector meets its expectation unchanged. Rust and Go
  enforce the whole claim; TypeScript does not offer `open_regular`,
  `lookup`, or the two `read_dir` features yet.

Standard library only. The vendored interpreter is loaded without running its
own controls (`make contract-oracle` runs those).
"""
from __future__ import annotations

import copy
import json
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "contract" / "crucible"
CASES = VENDOR / "schemas" / "filesystem-access" / "v0" / "cases.json"
INTERPRETER = VENDOR / "scripts" / "test-filesystem-access-controls.py"
PIN = ROOT / "contract" / "PIN.md"
CLAIMS = ROOT / "conformance" / "claims.json"
VECTORS = ROOT / "conformance" / "vectors.json"

PATH_OPS = {"open_read", "open_regular", "lookup", "create_exclusive", "read_dir", "walk"}
# Operations this release does not offer; their cases are graded not_claimed.
UNCLAIMED_OPS = {"write_atomic_exclusive"}
HELD_OR_ROOT_OPS = {"open_root", "stat", "same_object"}
# Capabilities the claim refuses with unsupported_capability. No tree reports
# walk entry identity, so an include_identity walk is refused before acting.
CLAIMED_CAPABILITIES = {
    "no_xdev": "unsupported_capability",
    "walk_entry_identity": "unsupported_capability",
}
# Trees whose enforced profiles, offered operations or offered request
# features differ from the claim, with the claim they make. Every tree
# enforces both profiles and offers walk.
TREES: dict[str, dict] = {
    "typescript": {
        "operations": {"lookup": "not_claimed", "open_regular": "not_claimed"},
        "features": {
            "read_dir_entry_metadata": "not_claimed",
            "read_dir_expected_directory_identity": "not_claimed",
        },
    },
}
# Request features a tree can decline, and the cases that use them.
FEATURES = {
    "read_dir_entry_metadata": lambda case: case["operation"] == "read_dir" and case.get("metadata") is True,
    "read_dir_expected_directory_identity": lambda case: case["operation"] == "read_dir"
    and "expected_directory_identity" in case,
}
VECTOR_ID = re.compile(r"^fsprims-[a-z0-9-]{1,88}$")


def fail(msg: str) -> None:
    raise SystemExit(f"claims-check: {msg}")


def load_json(path: Path, strict):
    return strict(path.read_text(encoding="utf-8"))


PIN_COMMIT = re.compile(r"^\| Commit \| `([0-9a-f]{40})` \(tag `([^`]+)`\) \|$", re.M)
PIN_TREE = re.compile(r"^\| Family tree `schemas/filesystem-access/v0` \| `([0-9a-f]{40})` \|$", re.M)


def check_pin(claims: dict) -> None:
    pin_text = PIN.read_text(encoding="utf-8")
    commits, trees = PIN_COMMIT.findall(pin_text), PIN_TREE.findall(pin_text)
    if len(commits) != 1 or len(trees) != 1:
        fail("contract/PIN.md must have exactly one Commit row and one family tree row")
    expected = {
        "crucible_commit": commits[0][0],
        "crucible_tag": commits[0][1],
        "schema_tree": trees[0],
    }
    if claims.get("pin") != expected:
        fail(f"claims pin {claims.get('pin')} does not match contract/PIN.md {expected}")


def validate_vectors_schema() -> None:
    goneat = shutil.which("goneat")
    if goneat is None:
        fail("goneat is required to validate vectors.json against cases.schema.json")
    family = CASES.parent
    result = subprocess.run(
        [goneat, "validate", "data", "--schema-file", str(family / "cases.schema.json"),
         "--ref-dir", str(family), "--data", str(VECTORS), "--format", "json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False, timeout=60,
    )
    try:
        report, _ = json.JSONDecoder().raw_decode(
            (result.stdout if result.stdout.strip() else result.stderr).lstrip()
        )
    except ValueError:
        fail(f"goneat returned no validation report: {result.stderr[:300]}")
    if result.returncode != 0 or report.get("valid") is not True:
        fail(f"vectors.json does not validate against cases.schema.json: {json.dumps(report)[:600]}")


def refuses_capability(case: dict) -> bool:
    """Whether `case` requests a capability the claim refuses."""
    if case["operation"] not in PATH_OPS:
        return False
    if (case.get("request") or {}).get("no_xdev"):
        return True
    return case["operation"] == "walk" and case.get("include_identity") is True


def check_expectation_complete(case: dict) -> None:
    cid, exp = case["id"], case["expected"]
    if exp.get("outcome") == "refused":
        if "category" not in exp:
            fail(f"{cid}: a refusal must state its category")
        if exp["category"] == "policy_denied" and "reason" not in exp:
            fail(f"{cid}: policy_denied must state its reason")
    elif case["operation"] in PATH_OPS and "resolved_path" not in exp:
        fail(f"{cid}: an accepted path operation must state resolved_path")


def main() -> int:
    interp = runpy.run_path(str(INTERPRETER), run_name="fsprims_claims_check")
    strict = interp["strict"]
    check_case = interp["check_case"]
    resolve = interp["resolve"]
    Refusal = interp["Refusal"]

    corpus = load_json(CASES, strict)["cases"]
    claims = load_json(CLAIMS, strict)
    vectors_doc = load_json(VECTORS, strict)

    claim_keys = {"claims", "contract", "pin", "profiles", "capabilities", "operations", "refusal", "trees", "vendored"}
    if set(claims) != claim_keys:
        fail(f"claims.json keys must be exactly {sorted(claim_keys)}")
    if claims.get("contract") != "filesystem-access/v0":
        fail("claims contract must be filesystem-access/v0")
    check_pin(claims)
    validate_vectors_schema()

    profiles = claims.get("profiles", {})
    supported = {p for p, status in profiles.items() if status == "supported"}
    if profiles != {"containment/v0": "supported", "no-links/v0": "supported"}:
        fail("profiles must claim containment/v0 and no-links/v0 supported")
    if claims.get("capabilities") != CLAIMED_CAPABILITIES:
        fail(f"capabilities must be exactly {CLAIMED_CAPABILITIES}")
    if claims.get("operations") != {op: "not_claimed" for op in sorted(UNCLAIMED_OPS)}:
        fail(f"operations must declare exactly {sorted(UNCLAIMED_OPS)} not_claimed")
    if claims.get("trees") != TREES:
        fail(f"trees must be exactly {TREES}")
    refusal = claims.get("refusal")
    if refusal != {"outcome": "refused", "category": "unsupported_capability"}:
        fail("refusal expectation must be refused/unsupported_capability")

    # Gate the interpreter at the start of resolution: its shape, lexical and
    # adversary checks run first, as in F7, and nothing is resolved or mutated
    # for an unclaimed profile or an unsupported capability.
    interp_globals = resolve.__globals__
    contract_walk = interp_globals["walk"]

    def make_reference(enforced):
        def gated_walk(components, tree, profile, capabilities, max_hops):
            if profile not in enforced:
                raise Refusal("unsupported_capability")
            if capabilities.get("no_xdev"):
                raise Refusal("unsupported_capability")
            return contract_walk(components, tree, profile, capabilities, max_hops)

        def reference(case, state):
            if case.get("include_identity"):
                case = copy.deepcopy(case)
                case.setdefault("runtime", {})["walk_entry_identity_supported"] = False
            interp_globals["walk"] = gated_walk
            try:
                return resolve(case, state)
            finally:
                interp_globals["walk"] = contract_walk

        return reference

    reference = make_reference(supported)
    for name, spec in TREES.items():
        if set(spec) - {"profiles", "operations", "features"} or set(spec.get("features", {})) - set(FEATURES):
            fail(f"trees.{name} has unknown fields or features")
    tree_profiles = {
        name: {p for p, status in spec.get("profiles", profiles).items() if status == "supported"}
        for name, spec in TREES.items()
    }
    tree_refs = {name: (enforced, make_reference(enforced)) for name, enforced in tree_profiles.items()}

    def tree_declines(name: str, case: dict) -> bool:
        """Whether tree `name` does not offer the case's operation or a feature it uses."""
        spec = TREES[name]
        return case["operation"] in spec.get("operations", {}) or any(
            FEATURES[f](case) for f in spec.get("features", {})
        )

    by_id = {c["id"]: c for c in corpus}
    if len(by_id) != len(corpus):
        fail("vendored corpus has duplicate ids")

    graded: dict[str, dict] = {}
    for entry in claims.get("vendored", []):
        cid = entry.get("id")
        if cid not in by_id:
            fail(f"claim grades unknown vendored case {cid!r}")
        if cid in graded:
            fail(f"claim grades {cid} twice")
        extra = set(entry) - {"id", "grade"} - set(TREES)
        if extra:
            fail(f"{cid}: unknown claim fields {sorted(extra)}")
        graded[cid] = entry
    missing = sorted(set(by_id) - set(graded))
    if missing:
        fail(f"vendored cases without a grade: {missing}")

    counts = {"as_vendored": 0, "refused": 0, "not_claimed": 0}
    tree_counts = {name: 0 for name in TREES}
    for cid, entry in graded.items():
        case = by_id[cid]
        grade = entry.get("grade")
        op = case["operation"]
        if (grade == "not_claimed") != (op in UNCLAIMED_OPS):
            fail(f"{cid}: not_claimed is the grade for, and only for, an unclaimed operation")
        if grade == "as_vendored":
            check_case(copy.deepcopy(case), reference)
        elif grade == "refused":
            if not refuses_capability(case):
                fail(f"{cid}: refused needs a path operation that requests no_xdev, or a walk with include_identity")
            if case["expected"] == refusal:
                fail(f"{cid}: the vendored expectation is already the refusal; grade it as_vendored")
            regraded = copy.deepcopy(case)
            regraded["expected"] = dict(refusal)
            check_case(regraded, reference)
        elif grade != "not_claimed":
            fail(f"{cid}: unknown grade {grade!r}")
        counts[grade] += 1
        for name, (enforced, tree_ref) in tree_refs.items():
            tree_grade = entry.get(name)
            if (tree_grade == "not_claimed") != tree_declines(name, case):
                fail(f"{cid}: a {name} not_claimed grade is for, and only for, an operation or feature {name} does not offer")
            if tree_grade == "not_claimed":
                if grade == "not_claimed":
                    fail(f"{cid}: a {name} not_claimed grade only overrides a claimed grade")
                tree_counts[name] += 1
                continue
            if tree_grade is None:
                if grade == "as_vendored":
                    check_case(copy.deepcopy(case), tree_ref)
                elif grade == "refused":
                    regraded = copy.deepcopy(case)
                    regraded["expected"] = dict(refusal)
                    check_case(regraded, tree_ref)
                continue
            if tree_grade != "refused" or grade != "as_vendored":
                fail(f"{cid}: a {name} grade can only be refused, over an as_vendored grade")
            if op not in PATH_OPS or case.get("profile") in enforced:
                fail(f"{cid}: a {name} refused grade needs a path operation under a profile {name} does not enforce")
            if case["expected"] == refusal:
                fail(f"{cid}: the vendored expectation is already the refusal; drop the {name} grade")
            regraded = copy.deepcopy(case)
            regraded["expected"] = dict(refusal)
            check_case(regraded, tree_ref)
            tree_counts[name] += 1

    vector_cases = vectors_doc.get("cases", [])
    if vectors_doc.get("capabilities") != ["contract: filesystem-access/v0"] or not vector_cases:
        fail("vectors.json must declare contract: filesystem-access/v0 and list cases")
    seen = set()
    refusal_vectors = 0
    refusal_profiles = set()
    for case in vector_cases:
        vid = case.get("id", "")
        if not VECTOR_ID.match(vid) or vid in seen or vid in by_id:
            fail(f"vector id {vid!r} must be unique, fsprims-prefixed and not a vendored id")
        seen.add(vid)
        if case.get("profile") not in supported:
            fail(f"{vid}: unknown profile")
        if case.get("operation") in UNCLAIMED_OPS or any(tree_declines(name, case) for name in TREES):
            fail(f"{vid}: a vector cannot exercise an operation or feature a tree does not claim")
        check_expectation_complete(case)
        check_case(copy.deepcopy(case), reference)
        for _, tree_ref in tree_refs.values():
            check_case(copy.deepcopy(case), tree_ref)
        if (case.get("request") or {}).get("no_xdev") and case["expected"] == refusal:
            refusal_vectors += 1
            refusal_profiles.add(case["profile"])
    if refusal_profiles != set(supported):
        fail("vectors.json needs a capability refusal vector under every supported profile")

    per_tree = "".join(f"{n} regraded in {name}, " for name, n in tree_counts.items())
    print(
        "[ok] claims-check: "
        f"{counts['as_vendored']} as_vendored, {counts['refused']} refused (unsupported capability), "
        f"{counts['not_claimed']} not_claimed, {per_tree}"
        f"{len(vector_cases)} fsprims vectors ({refusal_vectors} refusals)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as err:
        fail(f"expectation mismatch: {err}")
