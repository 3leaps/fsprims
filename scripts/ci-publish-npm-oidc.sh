#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Re-verify every staged npm tarball against the stage job's verified
# SHA256SUMS and SHA512SUMS, ensure the OIDC-capable Node/npm floor
# (Node >= 22.14.0, npm >= 11.5.1), publish the tarballs via npm OIDC Trusted
# Publishing with provenance in config/release/npm-packages.txt order (the
# platform packages before @3leaps/fsprims, whose optionalDependencies name
# them), and verify that the npm registry serves the exact signed bytes.
#
# A package version already on the registry with exactly the signed bytes is
# skipped, so a run interrupted after some uploads can be re-run; one with
# other bytes is refused.
#
# Usage: scripts/ci-publish-npm-oidc.sh <version> <expected-commit> <stage-dir>
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 1
}

version="${1:?version required}"
expected_commit="${2:?expected commit required}"
stage_dir="${3:?stage directory required}"

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"

[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "invalid version $version"
[[ "$expected_commit" =~ ^[0-9a-f]{40}$ ]] || die 'invalid expected commit'
[[ "$(git rev-parse HEAD)" == "$expected_commit" ]] || die 'HEAD differs from verified stage commit'
[[ "$(tr -d ' \t\r\n' <"$root/VERSION")" == "$version" ]] || die 'VERSION differs from verified stage version'
packages="$(release_npm_packages)"

python3 -I - "$stage_dir" "$version" "$packages" <<'PY'
import hashlib
import json
import pathlib
import re
import sys
import tarfile

stage = pathlib.Path(sys.argv[1])
version = sys.argv[2]
packages = sys.argv[3].splitlines()


def read_manifest(path: pathlib.Path, width: int) -> dict[str, str]:
    if not path.is_file() or path.is_symlink():
        sys.exit(f"error: missing or unsafe {path}")
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, sep, name = line.partition("  ")
        if not sep or not re.fullmatch(f"[0-9a-f]{{{width}}}", digest) or name in entries:
            sys.exit(f"error: malformed entry in {path.name}")
        entries[name] = digest
    return entries


sha256s = read_manifest(stage / "SHA256SUMS", 64)
sha512s = read_manifest(stage / "SHA512SUMS", 128)
platforms = [p[len("@3leaps/fsprims-"):] for p in packages[:-1]]
for package in packages:
    tgz_name = f"3leaps-{package[len('@3leaps/'):]}-{version}.tgz"
    tgz = stage / tgz_name
    if not tgz.is_file() or tgz.is_symlink():
        sys.exit(f"error: missing staged tarball {tgz_name}")
    raw = tgz.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256s.get(tgz_name):
        sys.exit(f"error: sha256 mismatch for staged tarball {tgz_name}")
    if hashlib.sha512(raw).hexdigest() != sha512s.get(tgz_name):
        sys.exit(f"error: sha512 mismatch for staged tarball {tgz_name}")
    with tarfile.open(tgz, "r:gz") as tf:
        member = tf.extractfile("package/package.json")
        if member is None:
            sys.exit(f"error: {tgz_name} missing package/package.json")
        pkg = json.loads(member.read().decode("utf-8"))
    repo_url = (pkg.get("repository") or {}).get("url")
    if (
        pkg.get("name") != package
        or pkg.get("version") != version
        or repo_url != "git+https://github.com/3leaps/fsprims.git"
    ):
        sys.exit(f"error: {tgz_name} package.json mismatch: {pkg}")
    if package == "@3leaps/fsprims" and pkg.get("optionalDependencies") != {
        f"@3leaps/fsprims-{p}": version for p in platforms
    }:
        sys.exit(f"error: {tgz_name} optionalDependencies do not name exactly the released platform packages")
    print(f"[ok] verified {tgz_name} against SHA256SUMS and SHA512SUMS")
PY

# npm Trusted Publishing requires Node >= 22.14.0 and npm >= 11.5.1.
version_ge() {
	python3 -I -c 'import sys; a=tuple(map(int,sys.argv[1].lstrip("v").split("."))); b=tuple(map(int,sys.argv[2].split("."))); sys.exit(0 if a>=b else 1)' "$1" "$2"
}
node_ver="$(node --version)"
npm_ver="$(npm --version)"
version_ge "$node_ver" 22.14.0 || die "Node >= 22.14.0 required for npm OIDC Trusted Publishing (found $node_ver)"
if ! version_ge "$npm_ver" 11.5.1; then
	# Install the pinned npm from a tarball verified against its committed
	# sha512, never by version from the registry alone.
	read -r npm_spec npm_integrity < <(awk '!/^#/ && NF {print $1, $2}' "$root/config/release/npm-cli.txt")
	[[ "$npm_spec" == npm@11.5.1 ]] || die "config/release/npm-cli.txt must pin npm@11.5.1"
	npm_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fsprims-npm-cli.XXXXXX")"
	npm_tgz="$("$root/scripts/npm-pinned-tarball.sh" "$npm_spec" "$npm_integrity" "$npm_dir/pack")"
	npm install -g --ignore-scripts --no-audit --no-fund "$npm_tgz"
	rm -rf "$npm_dir"
	npm_ver="$(npm --version)"
	version_ge "$npm_ver" 11.5.1 || die "npm >= 11.5.1 required for npm OIDC Trusted Publishing (found $npm_ver)"
fi

unset NODE_AUTH_TOKEN NPM_TOKEN
npmrc="$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fsprims-npmrc.XXXXXX")"
trap 'rm -f "$npmrc" "$npmrc.err"' EXIT
printf 'registry=https://registry.npmjs.org/\nalways-auth=false\n' >"$npmrc"
export NPM_CONFIG_USERCONFIG="$npmrc"

while IFS= read -r package; do
	tgz="$stage_dir/3leaps-${package#@3leaps/}-${version}.tgz"
	want="sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)"
	if published="$(npm view "$package@$version" dist.integrity 2>"$npmrc.err")"; then
		[[ -n "$published" ]] || die "$package@$version: the registry returned no integrity"
		[[ "$published" == "$want" ]] || die "$package@$version is already on npm with other bytes"
		echo "[ok] $package@$version already published with the signed bytes; skipped"
		continue
	fi
	grep -q 'E404' "$npmrc.err" || {
		cat "$npmrc.err" >&2
		die "$package@$version: registry lookup failed"
	}
	npm publish "$tgz" --provenance --access public
done <<<"$packages"
rm -f "$npmrc.err"
python3 -I -B "$root/scripts/release-verify-registries.py" --expect-provenance "$stage_dir" "$version"
