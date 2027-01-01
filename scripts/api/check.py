# SPDX-License-Identifier: MIT OR Apache-2.0
"""Compare generated API inventories without ever updating a baseline."""

import argparse
import difflib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PYTHON = [sys.executable, "-I", "-B", "-X", "utf8"]
COMMANDS = {
    "rust": [*PYTHON, "scripts/api/rust.py"],
    "go": ["go", "run", "./scripts/api/go"],
    "typescript": [*PYTHON, "scripts/api/typescript/check.py"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("language", choices=COMMANDS)
    parser.add_argument("--print", action="store_true", dest="emit",
                        help="print the current inventory instead of comparing it")
    args = parser.parse_args()
    command = COMMANDS[args.language]
    env = os.environ.copy()
    if args.language == "go":
        env.update(CGO_ENABLED="0", GOWORK="off", GOFLAGS="-mod=readonly")
    result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                            encoding="utf-8")
    if result.returncode or not result.stdout.strip():
        sys.exit(f"cannot generate {args.language} API inventory")
    if args.emit:
        sys.stdout.buffer.write(result.stdout.encode("utf-8"))
        return
    path = Path("config/api") / f"{args.language}.txt"
    expected = (ROOT / path).read_text(encoding="utf-8")
    if expected != result.stdout:
        diff = difflib.unified_diff(expected.splitlines(True), result.stdout.splitlines(True),
                                    fromfile=str(path), tofile="current API")
        sys.stderr.buffer.write("".join(diff).encode("utf-8"))
        sys.exit(f"{args.language} public API changed. See docs/public-api.md")
    print(f"[ok] {args.language} public API")


if __name__ == "__main__":
    main()
