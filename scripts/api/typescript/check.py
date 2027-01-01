#!/usr/bin/env python3
"""Print the generated public TypeScript declaration inventory.

The repository-level API guard compares this output with the reviewed baseline.
This collector deliberately performs no baseline comparison or update itself.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
PACKAGE = ROOT / "bindings" / "typescript" / "fsprims"
TSC = PACKAGE / "node_modules" / ".bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
CONSUMER = ROOT / "scripts" / "api" / "typescript" / "consumer" / "index.ts"


def run(command: list[str], *, cwd: Path) -> None:
    subprocess.run(command, cwd=cwd, check=True)


def package_entry_point() -> str:
    package = json.loads((PACKAGE / "package.json").read_text(encoding="utf-8"))
    entry_point = {
        "files": package["files"],
        "main": package["main"],
        "name": package["name"],
        "napi_targets": package["napi"]["targets"],
        "exports": package.get("exports"),
        "type": package["type"],
        "types": package["types"],
        "typesVersions": package.get("typesVersions"),
    }
    return "package-entry " + json.dumps(entry_point, separators=(",", ":"), sort_keys=True)


def compile_consumer(temporary: Path, declarations: Path) -> None:
    consumer = temporary / "consumer"
    package_root = consumer / "node_modules" / "@3leaps" / "fsprims"
    package_root.mkdir(parents=True)
    shutil.copy2(PACKAGE / "package.json", package_root / "package.json")
    shutil.copytree(declarations, package_root / "dist")
    shutil.copy2(CONSUMER, consumer / "index.ts")
    consumer_config = {
        "compilerOptions": {
            "module": "Node16",
            "moduleResolution": "Node16",
            "skipLibCheck": False,
            "strict": True,
            "target": "ES2022",
            "typeRoots": [str(PACKAGE / "node_modules" / "@types")],
            "types": ["node"],
        },
        "files": ["index.ts"],
    }
    config = consumer / "tsconfig.json"
    config.write_text(json.dumps(consumer_config, indent=2) + "\n", encoding="utf-8")
    run([str(TSC), "--project", str(config), "--noEmit"], cwd=consumer)


def main() -> int:
    if not TSC.is_file():
        raise SystemExit(f"TypeScript compiler is missing: {TSC}")

    with tempfile.TemporaryDirectory(prefix="fsprims-api-typescript-") as directory:
        temporary = Path(directory)
        declarations = temporary / "declarations"
        run(
            [
                str(TSC),
                "--project",
                "tsconfig.json",
                "--declarationMap",
                "false",
                "--emitDeclarationOnly",
                "--outDir",
                str(declarations),
                "--removeComments",
            ],
            cwd=PACKAGE,
        )
        compile_consumer(temporary, declarations)
        inventories = []
        for declaration in sorted(declarations.rglob("*.d.ts")):
            text = declaration.read_text(encoding="utf-8").rstrip()
            inventories.append((declaration.relative_to(declarations), text))

    print(package_entry_point())
    for declaration, text in inventories:
        print(f"declaration dist/{declaration.as_posix()}")
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
