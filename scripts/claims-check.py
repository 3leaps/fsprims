#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the fsprims conformance claim against the pinned contract.

conformance/claims.json gives every vendored filesystem-access/v0 case exactly
one grade, and conformance/vectors.json adds fsprims-authored vectors. This
script checks both with the vendored reference interpreter, never with an
fsprims implementation:

- the claim pin matches contract/PIN.md;
- every vendored case id is graded exactly once, and each grade is allowed for
  that case's profile and operation;
- under a reference model (the contract interpreter, plus refusal of any
  unsupported profile after lexical validation and before acting):
  `as_vendored` cases meet their vendored expectation, `refused` cases meet the
  claim's refusal expectation without mutation, and every vector meets its own
  expectation;
- every `also_under` re-grade meets the vendored expectation under the
  contract interpreter with only the profile changed.

Standard library only. The vendored interpreter is loaded without running its
own controls (`make contract-oracle` runs those).
"""
from __future__ import annotations

import copy
import json
import re
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "contract" / "crucible"
CASES = VENDOR / "schemas" / "filesystem-access" / "v0" / "cases.json"
INTERPRETER = VENDOR / "scripts" / "test-filesystem-access-controls.py"
PIN = ROOT / "contract" / "PIN.md"
CLAIMS = ROOT / "conformance" / "claims.json"
VECTORS = ROOT / "conformance" / "vectors.json"

PATH_OPS = {"open_read", "create_exclusive", "read_dir"}
HELD_OR_ROOT_OPS = {"open_root", "stat", "same_object"}
VECTOR_ID = re.compile(r"^fsprims-[a-z0-9-]{1,88}$")


def fail(msg: str) -> None:
    raise SystemExit(f"claims-check: {msg}")


def load_json(path: Path, strict):
    return strict(path.read_text(encoding="utf-8"))


def check_pin(claims: dict) -> None:
    pin_text = PIN.read_text(encoding="utf-8")
    pin = claims.get("pin", {})
    for key in ("crucible_commit", "crucible_tag", "schema_tree"):
        value = pin.get(key)
        if not isinstance(value, str) or not value:
            fail(f"claims pin is missing {key}")
        if f"`{value}`" not in pin_text and f"tag `{value}`" not in pin_text:
            fail(f"claims pin {key}={value} does not match contract/PIN.md")


def main() -> int:
    interp = runpy.run_path(str(INTERPRETER), run_name="fsprims_claims_check")
    strict = interp["strict"]
    check_case = interp["check_case"]
    resolve = interp["resolve"]
    admitted_components = interp["admitted_components"]
    Refusal = interp["Refusal"]

    corpus = load_json(CASES, strict)["cases"]
    claims = load_json(CLAIMS, strict)
    vectors_doc = load_json(VECTORS, strict)

    if claims.get("contract") != "filesystem-access/v0":
        fail("claims contract must be filesystem-access/v0")
    check_pin(claims)

    profiles = claims.get("profiles", {})
    supported = {p for p, status in profiles.items() if status == "supported"}
    refused_profiles = {p for p, status in profiles.items() if status == "unsupported_capability"}
    if supported != {"containment/v0"} or refused_profiles != {"no-links/v0"}:
        fail("profiles must claim containment/v0 supported and no-links/v0 unsupported_capability")
    refusal = claims.get("refusal")
    if refusal != {"outcome": "refused", "category": "unsupported_capability"}:
        fail("refusal expectation must be refused/unsupported_capability")

    def reference(case, state):
        """Contract interpreter plus capability selection for the claimed profiles."""
        if case["operation"] in PATH_OPS and case["profile"] not in supported:
            admitted_components(case["name"], case["profile"])
            raise Refusal("unsupported_capability")
        return resolve(case, state)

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
        extra = set(entry) - {"id", "grade", "also_under"}
        if extra:
            fail(f"{cid}: unknown claim fields {sorted(extra)}")
        graded[cid] = entry
    missing = sorted(set(by_id) - set(graded))
    if missing:
        fail(f"vendored cases without a grade: {missing}")

    counts = {"as_vendored": 0, "refused": 0, "also_under": 0}
    for cid, entry in graded.items():
        case = by_id[cid]
        grade = entry.get("grade")
        op, profile = case["operation"], case["profile"]
        if grade == "as_vendored":
            if profile not in supported and op in PATH_OPS:
                if case["expected"].get("category") != "invalid_name":
                    fail(f"{cid}: as_vendored on an unsupported profile needs a lexical refusal")
            check_case(copy.deepcopy(case), reference)
            if "also_under" in entry:
                fail(f"{cid}: also_under applies only to refused cases")
        elif grade == "refused":
            if profile not in refused_profiles or op not in PATH_OPS:
                fail(f"{cid}: refused needs an unsupported profile and a path operation")
            regraded = copy.deepcopy(case)
            regraded["expected"] = dict(refusal)
            check_case(regraded, reference)
            under = entry.get("also_under")
            if under is not None:
                if under not in supported:
                    fail(f"{cid}: also_under must name a supported profile")
                substituted = copy.deepcopy(case)
                substituted["profile"] = under
                check_case(substituted, resolve)
                counts["also_under"] += 1
        else:
            fail(f"{cid}: unknown grade {grade!r}")
        counts[grade] += 1

    vector_cases = vectors_doc.get("cases", [])
    if vectors_doc.get("capabilities") != ["contract: filesystem-access/v0"] or not vector_cases:
        fail("vectors.json must declare contract: filesystem-access/v0 and list cases")
    seen = set()
    refusal_vectors = 0
    for case in vector_cases:
        vid = case.get("id", "")
        if not VECTOR_ID.match(vid) or vid in seen or vid in by_id:
            fail(f"vector id {vid!r} must be unique, fsprims-prefixed and not a vendored id")
        seen.add(vid)
        if case.get("profile") not in supported | refused_profiles:
            fail(f"{vid}: unknown profile")
        check_case(copy.deepcopy(case), reference)
        if case["profile"] in refused_profiles and case["expected"] == refusal:
            refusal_vectors += 1
    if refusal_vectors == 0:
        fail("vectors.json has no no-links refusal vectors")

    print(
        "[ok] claims-check: "
        f"{counts['as_vendored']} as_vendored, {counts['refused']} refused "
        f"({counts['also_under']} also under containment/v0), "
        f"{len(vector_cases)} fsprims vectors ({refusal_vectors} refusals)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as err:
        fail(f"expectation mismatch: {err}")
