#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Pack the npm packages of a release from prebuilt Node-API addons.
#
# Usage: scripts/npm-pack.sh <prebuilds-dir> <out-dir>
#
# <prebuilds-dir> holds exactly one fsprims.<platform>.node per napi target
# (napi's platform suffix, for example linux-x64-gnu). <out-dir> must not
# exist; it receives exactly the tarballs of config/release/npm-packages.txt
# (release_npm_assets): one per platform package, then @3leaps/fsprims.
#
# The binding's node_modules must already be installed from the lock file
# (`npm ci --ignore-scripts`). The TypeScript is compiled here; the packages
# are assembled in a staging directory, so the committed package.json and
# package-lock.json are never edited. The staged root package.json gains
# optionalDependencies naming exactly the platform packages, at the release
# version (bindings/typescript/fsprims/scripts/set-platform-packages.js).
# Lifecycle scripts never run (npm pack --ignore-scripts).
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
prebuilds="${1:?prebuilds directory required}"
out="${2:?output directory required}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
pkg="$root/bindings/typescript/fsprims"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
[[ -d "$prebuilds" && ! -L "$prebuilds" ]] || die 'prebuilds directory missing or unsafe'
prebuilds="$(cd "$prebuilds" && pwd -P)"
[[ ! -e "$out" && ! -L "$out" ]] || die "$out already exists"
[[ -d "$pkg/node_modules" ]] || die 'install the binding first: (cd bindings/typescript/fsprims && npm ci --ignore-scripts)'
for tool in node npm python3; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
version="$(release_version)"
packages="$(release_npm_packages)"

scratch="$(mktemp -d "${TMPDIR:-/tmp}/fsprims-npm-pack.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
stage="$scratch/main"
mkdir -p "$stage/dist" "$scratch/out"

# The committed package must not already name platform packages: npm ci on
# the committed lock file would then need packages that are not published.
python3 -I - "$pkg/package.json" "$version" <<'PY'
import json
import sys
pkg = json.load(open(sys.argv[1], encoding="utf-8"))
if "optionalDependencies" in pkg or pkg.get("private") is not None:
    sys.exit("error: the committed package.json must not set optionalDependencies or private")
if pkg.get("version") != sys.argv[2]:
    sys.exit(f"error: package.json version {pkg.get('version')} != VERSION {sys.argv[2]}")
PY

# Compile the TypeScript with the lock file's compiler, then stage exactly the
# outputs of src/*.ts (never dist/native or a stale file).
(cd "$pkg" && npm run --silent build)
sources=()
while IFS= read -r -d '' source; do sources+=("$source"); done < <(find "$pkg/src" -maxdepth 1 -name '*.ts' -print0 | LC_ALL=C sort -z)
[[ "${#sources[@]}" -gt 0 ]] || die 'no TypeScript sources'
for source in ${sources[@]+"${sources[@]}"}; do
	base="$(basename "$source" .ts)"
	for ext in js d.ts; do
		[[ -f "$pkg/dist/$base.$ext" && ! -L "$pkg/dist/$base.$ext" ]] || die "dist/$base.$ext was not built"
		cp "$pkg/dist/$base.$ext" "$stage/dist/"
	done
done
for file in package.json README.md LICENSE-MIT LICENSE-APACHE NOTICE; do
	[[ -f "$pkg/$file" && ! -L "$pkg/$file" ]] || die "$file missing from the binding"
	cp "$pkg/$file" "$stage/"
done

# Platform package manifests from napi.targets, then the addons and licenses.
(cd "$stage" && "$pkg/node_modules/.bin/napi" create-npm-dirs --cwd "$stage" --npm-dir npm >/dev/null)
mv "$stage/npm" "$scratch/npm"
expected_addons="$(cd "$scratch/npm" && for dir in *; do printf 'fsprims.%s.node\n' "$dir"; done | LC_ALL=C sort)"
actual_addons="$(cd "$prebuilds" && find . -mindepth 1 -maxdepth 1 -print | sed 's|^\./||' | LC_ALL=C sort)"
[[ "$actual_addons" == "$expected_addons" ]] || {
	diff <(printf '%s\n' "$expected_addons") <(printf '%s\n' "$actual_addons") >&2 || true
	die 'prebuilds must hold exactly one fsprims.<platform>.node per napi target'
}
for dir in "$scratch/npm"/*; do
	platform="$(basename "$dir")"
	addon="$prebuilds/fsprims.$platform.node"
	[[ -f "$addon" && ! -L "$addon" && -s "$addon" ]] || die "fsprims.$platform.node is not a regular non-empty file"
	cp "$addon" "$dir/"
	cp "$pkg/LICENSE-MIT" "$pkg/LICENSE-APACHE" "$pkg/NOTICE" "$dir/"
	python3 -I - "$dir/package.json" "$platform" <<'PY'
import json
import sys
path, platform = sys.argv[1:]
manifest = json.load(open(path, encoding="utf-8"))
manifest["files"] = [f"fsprims.{platform}.node", "LICENSE-MIT", "LICENSE-APACHE", "NOTICE"]
with open(path, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(manifest, indent=2) + "\n")
PY
done
node "$pkg/scripts/set-platform-packages.js" "$scratch/npm" "$stage/package.json"

# Every platform directory is a listed package, and every listed platform
# package has a directory.
listed="$(grep -v '^@3leaps/fsprims$' <<<"$packages" | LC_ALL=C sort)"
staged="$(cd "$scratch/npm" && for dir in *; do printf '@3leaps/fsprims-%s\n' "$dir"; done | LC_ALL=C sort)"
[[ "$listed" == "$staged" ]] || {
	diff <(printf '%s\n' "$listed") <(printf '%s\n' "$staged") >&2 || true
	die 'napi.targets and config/release/npm-packages.txt name different platform packages'
}

while IFS= read -r package; do
	if [[ "$package" == @3leaps/fsprims ]]; then
		dir="$stage"
	else
		dir="$scratch/npm/${package#@3leaps/fsprims-}"
	fi
	(cd "$dir" && npm pack --ignore-scripts --silent --pack-destination "$scratch/out" >/dev/null)
done <<<"$packages"

# Exactly the release's tarballs, each holding exactly its files and naming
# itself, the release version and this repository.
python3 -I - "$scratch/out" "$version" "$packages" <<'PY'
import json
import pathlib
import sys
import tarfile

out, version, packages = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3].splitlines()
platforms = [p[len("@3leaps/fsprims-"):] for p in packages[:-1]]
expected = {f"3leaps-{p[len('@3leaps/'):]}-{version}.tgz": p for p in packages}
if sorted(x.name for x in out.iterdir()) != sorted(expected):
    sys.exit(f"error: packed {sorted(x.name for x in out.iterdir())}, expected {sorted(expected)}")
licenses = {"package/LICENSE-MIT", "package/LICENSE-APACHE", "package/NOTICE", "package/README.md", "package/package.json"}
for name, package in expected.items():
    with tarfile.open(out / name, "r:gz") as tar:
        members = tar.getmembers()
        if any(not m.isfile() for m in members):
            sys.exit(f"error: {name} holds a non-regular entry")
        files = {m.name for m in members}
        manifest = json.loads(tar.extractfile("package/package.json").read())
    if package == "@3leaps/fsprims":
        want = licenses | {f"package/dist/{n}" for n in ("index.js", "index.d.ts", "native.js", "native.d.ts")}
        optional = manifest.get("optionalDependencies")
        if optional != {f"@3leaps/fsprims-{p}": version for p in platforms}:
            sys.exit(f"error: {name} optionalDependencies {optional!r}")
    else:
        platform = package[len("@3leaps/fsprims-"):]
        want = licenses | {f"package/fsprims.{platform}.node"}
        if manifest.get("main") != f"fsprims.{platform}.node":
            sys.exit(f"error: {name} main is {manifest.get('main')!r}")
    if files != want:
        sys.exit(f"error: {name} files {sorted(files)} != {sorted(want)}")
    if (
        manifest.get("name") != package
        or manifest.get("version") != version
        or (manifest.get("repository") or {}).get("url") != "git+https://github.com/3leaps/fsprims.git"
        or manifest.get("private") is not None
        or manifest.get("scripts", {}).keys() & {"preinstall", "install", "postinstall", "prepare"}
    ):
        sys.exit(f"error: {name} package.json mismatch")
print(f"[ok] packed {len(expected)} npm packages for {version}")
PY
mv "$scratch/out" "$out"
