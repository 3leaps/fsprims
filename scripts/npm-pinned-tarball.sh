#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fetch one registry tarball with `npm pack` into an empty directory and verify
# it against a committed sha512 integrity before anything uses it. Prints the
# verified tarball's path.
#
# Usage: scripts/npm-pinned-tarball.sh <package>@<version> <sha512-integrity> <dest-dir>
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
spec="${1:?package@version required}"
integrity="${2:?integrity required}"
dest="${3:?destination directory required}"
[[ "$spec" =~ ^(@[a-z0-9._-]+/)?[a-z0-9._-]+@(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "not an exact package@version: $spec"
[[ "$integrity" =~ ^sha512-[A-Za-z0-9+/]{86}==$ ]] || die "not a sha512 integrity: $integrity"
[[ ! -e "$dest" && ! -L "$dest" ]] || die "$dest already exists"
mkdir -p "$dest"
(cd "$dest" && npm pack --ignore-scripts --silent "$spec" >/dev/null)
shopt -s nullglob
files=("$dest"/*)
[[ ${#files[@]} -eq 1 && -f "${files[0]}" && ! -L "${files[0]}" && "${files[0]}" == *.tgz ]] || die "npm pack did not produce exactly one tarball for $spec"
actual="sha512-$(openssl dgst -sha512 -binary "${files[0]}" | openssl base64 -A)"
[[ "$actual" == "$integrity" ]] || die "$spec integrity mismatch: got $actual"
printf '%s\n' "${files[0]}"
