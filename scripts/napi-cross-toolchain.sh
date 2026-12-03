#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Install the pinned napi-rs cross toolchain for one Linux target where
# `napi build --use-napi-cross` looks for it, so napi uses this verified copy
# and never downloads its own.
#
# Usage: scripts/napi-cross-toolchain.sh <target-triple>
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
triple="${1:?target triple required}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ "$(uname -s)" == Linux ]] || die 'the napi cross toolchain runs on Linux only'
case "$(uname -m)" in
x86_64) arch=x64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported host $(uname -m)" ;;
esac
pin="$(awk -v a="$arch" -v t="$triple" '$1==a && $2==t {print $3, $4}' "$root/config/release/napi-cross-toolchain.txt")"
[[ -n "$pin" && "$pin" != *$'\n'* ]] || die "no single pinned toolchain for $arch $triple"
read -r spec integrity <<<"$pin"
version="${spec##*@}"
installed="$(node -p 'require(process.argv[1]).version' "$root/bindings/typescript/fsprims/node_modules/@napi-rs/cross-toolchain/package.json")"
[[ "$installed" == "$version" ]] || die "locked @napi-rs/cross-toolchain is $installed, pin is $version"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fsprims-xtc.XXXXXX")"
trap 'rm -rf "$work"' EXIT
tgz="$("$root/scripts/npm-pinned-tarball.sh" "$spec" "$integrity" "$work/pack")"
tar -xzf "$tgz" -C "$work" "package/$triple.tar.xz"
dest="$HOME/.napi-rs/cross-toolchain/$version/$triple"
rm -rf "$dest"
mkdir -p "$dest"
tar -xJf "$work/package/$triple.tar.xz" -C "$dest"
[[ -f "$dest/package.json" ]] || die "toolchain archive has no package.json"
echo "[ok] $spec verified and installed for $triple"
