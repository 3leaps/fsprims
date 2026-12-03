#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the reviewed digests and the read-only boundary of every workflow.

config/release/release-workflow.sha256 lists every file under
.github/workflows/ and .github/actions/ with its digest (a workflow runs local
actions, so editing one changes what the workflow does). Triggers are not
classified: any workflow can be changed into one that runs on a tag, so all of
them are pinned. A changed or unlisted workflow, a listed workflow that is
missing, or an edited pin fails; changing a workflow and its pin together is a
reviewed trust-file change.

Every workflow must also be read-only. The permission check reads the
workflow text with the standard library only, in the block style the
workflows are written in, and refuses whatever it cannot classify:

  - top level: exactly `permissions:` followed by `  contents: read`;
  - a job may restate `contents: read` and nothing wider;
  - the only exception is the two-line grant `contents: read` plus
    `id-token: write` on the environment-gated npm publication job of
    registry-publish.yml, which must trigger on workflow_dispatch only;
  - outside block scalars and comment lines, the words `permissions`,
    `id-token` and `write-all`, tabs, flow mappings that name a key, YAML
    anchors, aliases, merge keys and tags are refused wherever they appear
    in another shape;
  - every key is a plain scalar: quoted keys (whose escapes a YAML parser
    decodes, so `"\x70ermissions"` is `permissions`) and explicit `?` keys
    are refused.

Usage:
  release-workflow-pin.py check                 working tree (make check)
  release-workflow-pin.py verify-commit COMMIT  git blobs at COMMIT (ceremony)
"""

import os
import sys

# Import the standard library only: never a module from this script's
# directory or the working directory.
_here = os.path.dirname(os.path.abspath(__file__))
_untrusted = {os.path.realpath(p) for p in (_here, os.getcwd())}
sys.path[:] = [p for p in sys.path if p not in ("", ".") and os.path.realpath(p) not in _untrusted]
sys.dont_write_bytecode = True
import hashlib  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

PIN = "config/release/release-workflow.sha256"
WORKFLOWS = ".github/workflows/"
ACTIONS = ".github/actions/"
OIDC_WORKFLOW = ".github/workflows/registry-publish.yml"
OIDC_JOBS = {"publish-npm": "publish-npm"}

TOP_GRANT = ["contents: read"]
JOB_GRANTS = (["contents: read"],)
OIDC_GRANT = ["contents: read", "id-token: write"]
# A block scalar starts only on a plain `key: |` (or `- key: |`) line with
# nothing after the indicator, so a comment cannot open one.
BLOCK_SCALAR = re.compile(r"(- )?[A-Za-z0-9_][A-Za-z0-9_.-]*:[ ]+[|>][+-]?[1-9]?")
KEY = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_.-]*):(?:\s|$)")
WATCHED = re.compile(r"permissions|id-token|write-all", re.IGNORECASE)
# Anchors, aliases, merge keys and tags change what a key means away from
# where it is written; none is used in these workflows.
INDIRECTION = re.compile(
    r"(^|[\s\[{,:])&[A-Za-z0-9_-]+"  # anchor
    r"|(^|[\s\[{,:])\*[A-Za-z_][A-Za-z0-9_-]*"  # alias
    r"|(^|:\s|-\s)!{1,2}[A-Za-z<]"  # tag at the start of a value
    r"|<<\s*:"  # merge key
)


# A quoted mapping key, after any sequence-entry dashes.
QUOTED_KEY = re.compile(r"""(?:-[ ]+)*(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')[ ]*:(?:[ ]|$)""")
# An explicit mapping key, after any sequence-entry dashes.
EXPLICIT_KEY = re.compile(r"(?:-[ ]+)*\?(?:[ ]|$)")


def fail(reason):
    raise ValueError(reason)


def structural_lines(path, text):
    """(index, indent, content) for every line outside block scalars and
    comment-only lines. Block-scalar bodies are strings, never structure."""
    lines = text.split("\n")
    out = []
    block_indent = None
    for index, line in enumerate(lines):
        if "\t" in line:
            fail(f"{path}:{index + 1}: tab characters are not accepted")
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None
        if not stripped or stripped.startswith("#"):
            continue
        out.append((index, indent, stripped))
        if BLOCK_SCALAR.fullmatch(stripped):
            block_indent = indent
    return out


def mapping_body(entries, position, indent):
    """The child lines of the mapping key at entries[position]."""
    body = []
    for _, child_indent, content in entries[position + 1 :]:
        if child_indent <= indent:
            break
        body.append((child_indent, content))
    return body


def read_only(path, data):
    """Top-level contents: read, and no job grants anything wider (except the
    environment-gated OIDC publish job in registry-publish.yml)."""
    text = data.decode("utf-8")
    entries = structural_lines(path, text)
    for index, _, content in entries:
        value = content.split(" #", 1)[0]
        if INDIRECTION.search(value):
            fail(f"{path}:{index + 1}: YAML anchors, aliases, merge keys and tags are not accepted")
        if re.search(r"\{\s*[A-Za-z0-9_'\"-]+\s*:", value):
            fail(f"{path}:{index + 1}: flow mappings are not accepted")
        if QUOTED_KEY.match(content) or EXPLICIT_KEY.match(content):
            fail(f"{path}:{index + 1}: quoted and explicit keys are not accepted")
    # The lines of each permissions block (read with the block).
    grant_lines = set()
    for position, (index, indent, content) in enumerate(entries):
        if content == "permissions:":
            for offset in range(1, len(mapping_body(entries, position, indent)) + 1):
                grant_lines.add(entries[position + offset][0])
    top_permissions = 0
    in_jobs = False
    job_name = None
    job_environment = {}
    granted = {}
    trigger = None
    for position, (index, indent, content) in enumerate(entries):
        where = f"{path}:{index + 1}"
        key_match = KEY.match(content)
        key = key_match.group(1) if key_match else None
        if indent == 0:
            in_jobs = key == "jobs"
            job_name = None
            if key == "on":
                trigger = [c for i, c in mapping_body(entries, position, 0) if i == 2]
        elif in_jobs and indent == 2:
            job_name = key
            if job_name is None:
                fail(f"{where}: unreadable job key")
        elif job_name is not None and indent == 4 and key == "environment":
            job_environment[job_name] = content[len("environment:") :].strip()
        if index in grant_lines or not WATCHED.search(content):
            continue
        if content != "permissions:":
            fail(f"{where}: permission words are accepted only as a block-style permissions mapping")
        body = [c for _, c in mapping_body(entries, position, indent)]
        if indent == 0:
            top_permissions += 1
            if body != TOP_GRANT:
                fail(f"{path} must declare top-level permissions: contents: read")
        elif job_name is not None and indent == 4 and job_name not in granted:
            granted[job_name] = body
        else:
            fail(f"{where}: permissions are accepted only at the top level or directly on a job")
    if top_permissions != 1:
        fail(f"{path} must declare top-level permissions: contents: read")
    for name, body in granted.items():
        if body in JOB_GRANTS:
            continue
        if (
            path == OIDC_WORKFLOW
            and name in OIDC_JOBS
            and job_environment.get(name) == OIDC_JOBS[name]
            and body == OIDC_GRANT
        ):
            continue
        fail(f"{path}: job {name} grants more than read")
    if path == OIDC_WORKFLOW and trigger != ["workflow_dispatch:"]:
        fail(f"{path} must trigger on workflow_dispatch only")


def read_pin(text):
    pins = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (\.github/(?:workflows/[A-Za-z0-9._-]+|actions/[A-Za-z0-9._/-]+))", line)
        if not match or match.group(2) in pins:
            fail(f"malformed or duplicate pin line: {line!r}")
        pins[match.group(2)] = match.group(1)
    if not pins:
        fail("the workflow pin lists no workflow")
    return pins


def verify(files, pin_text):
    """files: {path: bytes} for every workflow file."""
    pins = read_pin(pin_text)
    if not files:
        fail("no workflows found")
    for path, data in files.items():
        if path not in pins:
            fail(f"{path} is not pinned in {PIN}")
        if hashlib.sha256(data).hexdigest() != pins[path]:
            fail(f"{path} differs from its reviewed digest in {PIN}")
        if path.startswith(WORKFLOWS):
            read_only(path, data)
    for path in pins:
        if path not in files:
            fail(f"pinned workflow {path} is missing")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def main():
    args = sys.argv[1:]
    if args == ["check"]:
        import pathlib

        files = {p.as_posix(): p.read_bytes() for p in sorted(pathlib.Path(WORKFLOWS).iterdir()) if p.is_file()}
        if pathlib.Path(ACTIONS).is_dir():
            files.update({p.as_posix(): p.read_bytes() for p in sorted(pathlib.Path(ACTIONS).rglob("*")) if p.is_file()})
        verify(files, pathlib.Path(PIN).read_text())
    elif len(args) == 2 and args[0] == "verify-commit":
        commit = args[1]
        names = git("ls-tree", "-r", "--name-only", commit, "--", WORKFLOWS, ACTIONS).decode().splitlines()
        files = {n: git("cat-file", "blob", f"{commit}:{n}") for n in names}
        verify(files, git("cat-file", "blob", f"{commit}:{PIN}").decode())
    else:
        fail("usage: release-workflow-pin.py check | verify-commit COMMIT")
    print("[ok] every workflow matches its reviewed digest and is read-only")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeDecodeError) as error:
        detail = str(error) if isinstance(error, ValueError) else "unreadable workflow or pin"
        sys.exit("error: " + detail)
