#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""The committed npm configuration agrees with the release package list.

bindings/typescript/fsprims/package.json must be publishable as the root
package: no "private" flag, no committed optionalDependencies (they are
injected into a staged copy at pack time), no install lifecycle scripts,
public access on the npm registry, the release VERSION, and napi.targets
naming exactly the platform packages in config/release/npm-packages.txt, in
the same order.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE_JSON = ROOT / "bindings/typescript/fsprims/package.json"
PACKAGE_LIST = ROOT / "config/release/npm-packages.txt"
# napi-rs target triple -> npm platform package suffix.
TARGETS = {
    "x86_64-unknown-linux-gnu": "linux-x64-gnu",
    "aarch64-unknown-linux-gnu": "linux-arm64-gnu",
    "aarch64-apple-darwin": "darwin-arm64",
    "x86_64-pc-windows-msvc": "win32-x64-msvc",
    "aarch64-pc-windows-msvc": "win32-arm64-msvc",
}
INSTALL_SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepublish"}


def main() -> int:
    errors = []
    pkg = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    names = PACKAGE_LIST.read_text(encoding="utf-8").splitlines()
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

    if pkg.get("name") != "@3leaps/fsprims":
        errors.append("name must be @3leaps/fsprims")
    if pkg.get("version") != version:
        errors.append(f"version {pkg.get('version')!r} differs from VERSION {version!r}")
    if "private" in pkg:
        errors.append('the root package must not be "private"')
    if "optionalDependencies" in pkg:
        errors.append("optionalDependencies are injected at pack time, never committed")
    if INSTALL_SCRIPTS & set(pkg.get("scripts") or {}):
        errors.append(f"install lifecycle scripts are not accepted: {sorted(INSTALL_SCRIPTS & set(pkg['scripts']))}")
    if pkg.get("publishConfig") != {"access": "public", "registry": "https://registry.npmjs.org/"}:
        errors.append("publishConfig must be public access on https://registry.npmjs.org/")
    if (pkg.get("repository") or {}).get("url") != "git+https://github.com/3leaps/fsprims.git":
        errors.append("repository.url must be git+https://github.com/3leaps/fsprims.git")

    if (
        len(names) < 2
        or len(set(names)) != len(names)
        or names[-1] != "@3leaps/fsprims"
        or any(not re.fullmatch(r"@3leaps/fsprims-[a-z0-9]+(-[a-z0-9]+)*", n) for n in names[:-1])
    ):
        errors.append("config/release/npm-packages.txt must list the platform packages, then @3leaps/fsprims")
    targets = (pkg.get("napi") or {}).get("targets") or []
    unknown = [t for t in targets if t not in TARGETS]
    if unknown:
        errors.append(f"napi.targets has targets without a platform package mapping: {unknown}")
    platforms = [f"@3leaps/fsprims-{TARGETS[t]}" for t in targets if t in TARGETS]
    if platforms != names[:-1]:
        errors.append(f"napi.targets {platforms} differ from config/release/npm-packages.txt {names[:-1]}")

    if errors:
        for error in errors:
            print(f"error: {PACKAGE_JSON.relative_to(ROOT)}: {error}", file=sys.stderr)
        return 1
    print(f"[ok] npm-config-check: {len(names)} packages ({len(platforms)} platforms, then @3leaps/fsprims)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
