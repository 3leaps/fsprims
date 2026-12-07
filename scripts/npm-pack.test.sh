#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# npm packing controls on a copy of the binding with synthetic addons: the
# release's exact tarballs, platform packages injected only into the staged
# root manifest, and refusals for missing or extra addons, a committed
# optionalDependencies or private flag, and a package list that disagrees with
# napi.targets. Needs node and npm; installs the binding's lock file once if
# it is not installed yet.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
export PYTHONDONTWRITEBYTECODE=1
binding="$fixture_root/bindings/typescript/fsprims"
if [[ ! -d "$binding/node_modules" ]]; then
	(cd "$binding" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
fi

repo="$fixture_dir/repo"
mkdir -p "$repo/config/release" "$repo/bindings/typescript/fsprims"
cp -R "$fixture_root/scripts" "$repo/scripts"
cp "$fixture_root/VERSION" "$repo/"
cp "$fixture_root/config/release/npm-packages.txt" "$repo/config/release/"
for item in package.json package-lock.json README.md LICENSE-MIT LICENSE-APACHE NOTICE tsconfig.json src scripts; do
	cp -R "$binding/$item" "$repo/bindings/typescript/fsprims/"
done
ln -s "$binding/node_modules" "$repo/bindings/typescript/fsprims/node_modules"
version="$(cat "$repo/VERSION")"

addons="$fixture_dir/addons"
mkdir -p "$addons"
for platform in linux-x64-gnu linux-arm64-gnu darwin-arm64 win32-x64-msvc win32-arm64-msvc; do
	printf 'synthetic %s\n' "$platform" >"$addons/fsprims.$platform.node"
done
pack() { "$repo/scripts/npm-pack.sh" "$@"; }

pack "$addons" "$fixture_dir/out" >/dev/null 2>&1 || {
	pack "$addons" "$fixture_dir/out-diag" || true
	exit 1
}
expected="$(FSPRIMS_RELEASE_TAG="v$version" bash -c 'source "$1/scripts/release-common.sh"; release_npm_assets "$2"' _ "$repo" "$version" | LC_ALL=C sort)"
[[ "$(cd "$fixture_dir/out" && ls | LC_ALL=C sort)" == "$expected" ]] || {
	echo 'error: packed tarballs differ from release_npm_assets' >&2
	exit 1
}
# The committed manifest is unchanged; only the packed one names the platforms.
cmp -s "$binding/package.json" "$repo/bindings/typescript/fsprims/package.json" || {
	echo 'error: packing edited the binding package.json' >&2
	exit 1
}
for platform in win32-x64-msvc win32-arm64-msvc; do
	tar -xzOf "$fixture_dir/out/3leaps-fsprims-$version.tgz" package/package.json |
		grep -q "\"@3leaps/fsprims-$platform\": \"$version\"" || {
		echo "error: the packed root package does not name @3leaps/fsprims-$platform" >&2
		exit 1
	}
done
tar -tzf "$fixture_dir/out/3leaps-fsprims-darwin-arm64-$version.tgz" | grep -qx 'package/fsprims.darwin-arm64.node'

expect_fail_with 'already exists' pack "$addons" "$fixture_dir/out"
mv "$addons/fsprims.win32-x64-msvc.node" "$fixture_dir/held.node"
expect_fail_with 'exactly one fsprims.<platform>.node per napi target' pack "$addons" "$fixture_dir/out-missing"
mv "$fixture_dir/held.node" "$addons/fsprims.win32-x64-msvc.node"
printf 'extra\n' >"$addons/fsprims.linux-x64-musl.node"
expect_fail_with 'exactly one fsprims.<platform>.node per napi target' pack "$addons" "$fixture_dir/out-extra"
rm "$addons/fsprims.linux-x64-musl.node"
: >"$addons/fsprims.linux-x64-gnu.node"
expect_fail_with 'not a regular non-empty file' pack "$addons" "$fixture_dir/out-empty"
printf 'synthetic\n' >"$addons/fsprims.linux-x64-gnu.node"

manifest="$repo/bindings/typescript/fsprims/package.json"
cp "$manifest" "$fixture_dir/package.json.orig"
python3 -I - "$manifest" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p["optionalDependencies"] = {"@3leaps/fsprims-linux-x64-gnu": p["version"]}
open(sys.argv[1], "w").write(json.dumps(p, indent=2) + "\n")
PY
expect_fail_with 'must not set optionalDependencies or private' pack "$addons" "$fixture_dir/out-optional"
python3 -I - "$fixture_dir/package.json.orig" "$manifest" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p["private"] = True
open(sys.argv[2], "w").write(json.dumps(p, indent=2) + "\n")
PY
expect_fail_with 'must not set optionalDependencies or private' pack "$addons" "$fixture_dir/out-private"
cp "$fixture_dir/package.json.orig" "$manifest"

list="$repo/config/release/npm-packages.txt"
cp "$list" "$fixture_dir/list.orig"
grep -v 'win32' "$fixture_dir/list.orig" >"$list"
expect_fail_with 'name different platform packages' pack "$addons" "$fixture_dir/out-list"
printf '@3leaps/fsprims\n@3leaps/fsprims-linux-x64-gnu\n' >"$list"
expect_fail_with 'must list the platform packages, then @3leaps/fsprims' pack "$addons" "$fixture_dir/out-order"
cp "$fixture_dir/list.orig" "$list"
pack "$addons" "$fixture_dir/out-again" >/dev/null 2>&1
echo '[ok] npm packing controls passed'
