#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Every workflow matches its reviewed digest and is read-only; each listed
# mutation of a workflow or the pin is refused, including permission grants
# hidden behind comments, flow mappings, anchors or a widened trigger, and the
# ceremony reads the committed tree, not the working tree.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
(cd "$root" && python3 -B -E scripts/release-workflow-pin.py check) >/dev/null
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
repo="$scratch/repo"
mkdir -p "$repo/.github/workflows" "$repo/config/release"
cp "$root"/.github/workflows/*.yml "$repo/.github/workflows/"
cp "$root/config/release/release-workflow.sha256" "$repo/config/release/"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
git -C "$repo" config core.autocrlf false
git -C "$repo" add -A
git -C "$repo" commit -qm base
pin() { (cd "$repo" && PYTHONDONTWRITEBYTECODE=1 python3 -B -E "$root/scripts/release-workflow-pin.py" "$@") >"$scratch/out" 2>&1; }
refused() {
	if pin "${@:2}"; then
		echo "error: workflow pin accepted: $1" >&2
		exit 1
	fi
	grep -q -- "$1" "$scratch/out" || {
		echo "error: refused for another reason (want '$1')" >&2
		cat "$scratch/out" >&2
		exit 1
	}
}
restore() { git -C "$repo" checkout -q -- .github config; git -C "$repo" clean -qfd; }
# Rewrite the pin for the current workflow files (a reviewed pin change), so
# a refusal below comes from the permission check, not the digest.
repin() {
	(cd "$repo" && for f in .github/workflows/*.yml; do shasum -a 256 "$f"; done >config/release/release-workflow.sha256)
}
# Replace the first line equal to $2 in workflow $1 with the lines that follow.
edit() {
	local file="$repo/.github/workflows/$1" anchor="$2"
	shift 2
	python3 -I - "$file" "$anchor" "$@" <<'PY'
import sys
path, anchor, *lines = sys.argv[1:]
text = open(path, encoding="utf-8").read().split("\n")
if anchor not in text:
    sys.exit(f"fixture anchor not found: {anchor!r}")
i = text.index(anchor)
text[i : i + 1] = lines
open(path, "w", encoding="utf-8").write("\n".join(text))
PY
}

pin check
pin verify-commit HEAD

# Digest controls.
printf '# edited\n' >>"$repo/.github/workflows/release.yml"
refused 'release.yml differs from its reviewed digest' check
restore
printf 'name: extra\non: push\npermissions:\n  contents: read\njobs: {}\n' >"$repo/.github/workflows/extra.yml"
refused 'extra.yml is not pinned' check
restore
rm "$repo/.github/workflows/crates-verify.yml"
refused 'pinned workflow .github/workflows/crates-verify.yml is missing' check
restore
printf 'not a pin line\n' >>"$repo/config/release/release-workflow.sha256"
refused 'malformed or duplicate pin line' check
restore

# Permission controls, each with an updated pin.
edit release.yml '  contents: read' '  contents: write'
repin
refused 'must declare top-level permissions: contents: read' check
restore
edit release.yml 'permissions:' 'permissions: write-all'
sed -i.bak '/^  contents: read$/d' "$repo/.github/workflows/release.yml" && rm "$repo/.github/workflows/release.yml.bak"
repin
refused 'permission words are accepted only as a block-style permissions mapping' check
restore
edit release.yml 'permissions:' 'permissions: { contents: write }'
sed -i.bak '/^  contents: read$/d' "$repo/.github/workflows/release.yml" && rm "$repo/.github/workflows/release.yml.bak"
repin
refused 'flow mappings are not accepted' check
restore
# A job in release.yml granting write, or the OIDC grant outside the gated job.
edit release.yml '  verify:' '  verify:' '    permissions:' '      contents: write'
repin
refused 'job verify grants more than read' check
restore
edit release.yml '  verify:' '  verify:' '    permissions:' '      contents: read' '      id-token: write'
repin
refused 'job verify grants more than read' check
restore
# Keys a YAML parser decodes to a permission word: double-quoted escapes,
# single-quoted keys, and explicit keys, on a job and at the top level.
for key in '"\x70ermissions":' '"perm\u0069ssions":' "'permissions':" '"runs-on":'; do
	edit release.yml '  napi-prebuild:' '  napi-prebuild:' "    $key" '      contents: write' '      "id-\x74oken": write'
	repin
	refused 'quoted and explicit keys are not accepted' check
	restore
done
edit release.yml '  napi-prebuild:' '  napi-prebuild:' '    ? permissions' '    : {}'
repin
refused 'quoted and explicit keys are not accepted' check
restore
edit release.yml '  napi-prebuild:' '  napi-prebuild:' '    - ? |-' '        permissions'
repin
refused 'quoted and explicit keys are not accepted' check
restore
# The OIDC grant needs the publish-npm environment on publish-npm.
edit registry-publish.yml '    environment: publish-npm' '    environment: other'
repin
refused 'job publish-npm grants more than read' check
restore
edit registry-publish.yml '  verify:' '  verify:' '    environment: publish-npm' '    permissions:' '      contents: read' '      id-token: write'
repin
refused 'job verify grants more than read' check
restore
# registry-publish.yml triggers on workflow_dispatch only.
edit registry-publish.yml '  workflow_dispatch:' '  push:' '    tags: ["v*"]' '  workflow_dispatch:'
repin
refused 'must trigger on workflow_dispatch only' check
restore
# A comment cannot open a block scalar that would hide a grant.
edit release.yml '  verify:' '  verify:' '    env: # |' '      permissions: write-all'
repin
refused 'permission words are accepted only as a block-style permissions mapping' check
restore
# Grants nested below a job's top level are refused.
edit release.yml '  verify:' '  verify:' '    strategy:' '      permissions:' '        contents: read'
repin
refused 'permissions are accepted only at the top level or directly on a job' check
restore
# Anchors, aliases, merge keys, tags and tabs are refused.
edit release.yml '  verify:' '  verify:' '    env: &grant' '      A: b'
repin
refused 'YAML anchors, aliases, merge keys and tags are not accepted' check
restore
edit release.yml '  verify:' '  verify:' '    env: *grant'
repin
refused 'YAML anchors, aliases, merge keys and tags are not accepted' check
restore
edit release.yml '  verify:' '  verify:' '    <<: {}'
repin
refused 'YAML anchors, aliases, merge keys and tags are not accepted' check
restore
edit release.yml '  verify:' '  verify:' '    env: !!map {}'
repin
refused 'YAML anchors, aliases, merge keys and tags are not accepted' check
restore
edit release.yml '  verify:' $'  verify:\t'
repin
refused 'tab characters are not accepted' check
restore
# A duplicate job grant is refused.
edit release.yml '  verify:' '  verify:' '    permissions:' '      contents: read' '    permissions:' '      contents: read'
repin
refused 'permissions are accepted only at the top level or directly on a job' check
restore

# The ceremony reads the committed tree: a working-tree edit does not change
# the verdict for a commit, and a committed mutation is refused.
edit release.yml '  contents: read' '  contents: write'
repin
pin verify-commit HEAD
git -C "$repo" add -A
git -C "$repo" commit -qm widened
refused 'must declare top-level permissions: contents: read' verify-commit HEAD
pin verify-commit HEAD~1
echo '[ok] workflow pin and read-only controls'
