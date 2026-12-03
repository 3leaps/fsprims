#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Install @3leaps/fsprims and this host's platform package from the packed
# release tarballs into a fresh project outside the checkout, with lifecycle
# scripts disabled and no registry access, then run scripts/npm-smoke.cjs.
#
# Usage: scripts/npm-smoke.sh <npm-dir> <platform-suffix>
#   <npm-dir>         the tarballs from scripts/npm-pack.sh
#   <platform-suffix> napi's platform suffix of this host (linux-x64-gnu, ...)
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
dir="${1:?npm tarball directory required}"
platform="${2:?platform suffix required}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# Shell and Node only (this runs on every claimed cell, Windows included).
[[ -d "$dir" && ! -L "$dir" ]] || die 'npm tarball directory missing or unsafe'
dir="$(cd "$dir" && pwd -P)"
version="$(tr -d ' \t\r\n' <"$root/VERSION")"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die 'VERSION must be X.Y.Z'
grep -Fxq "@3leaps/fsprims-$platform" "$root/config/release/npm-packages.txt" || die "$platform is not a released platform"
main="$dir/3leaps-fsprims-$version.tgz"
addon="$dir/3leaps-fsprims-$platform-$version.tgz"
[[ -f "$main" && ! -L "$main" && -f "$addon" && ! -L "$addon" ]] || die 'release tarballs missing'
project="$(mktemp -d "${TMPDIR:-/tmp}/fsprims-npm-smoke.XXXXXX")"
trap 'rm -rf "$project"' EXIT
printf '{"name":"fsprims-smoke","version":"0.0.0","private":true}\n' >"$project/package.json"
# --offline: the platform package for this host comes from its tarball; the
# other platforms' optional packages are skipped by their os/cpu fields, so
# nothing is fetched.
(cd "$project" && npm install --offline --ignore-scripts --no-audit --no-fund --no-save "$addon" "$main" >/dev/null)
cp "$root/scripts/npm-smoke.cjs" "$project/"
(cd "$project" && node npm-smoke.cjs "$platform")
# Grade the conformance claim against the installed package: the shipped addon.
FSPRIMS_CONFORMANCE_PACKAGE="$project/node_modules/@3leaps/fsprims" \
	node "$root/bindings/typescript/fsprims/test/conformance.test.cjs"
