#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Refuse a Linux addon that needs a newer glibc than the published floor: the
# highest GLIBC_ symbol version it imports must not exceed <max>.
#
# Usage: scripts/glibc-ceiling.sh <addon.node> <max-version>
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
addon="${1:?addon required}"
max="${2:?maximum glibc version required}"
[[ -f "$addon" && ! -L "$addon" ]] || die "$addon missing"
[[ "$max" =~ ^2\.[0-9]+$ ]] || die "bad glibc version $max"
versions="$(objdump -T "$addon" | grep -o 'GLIBC_2\.[0-9.]*' | sed 's/^GLIBC_//' | sort -u -t. -k1,1n -k2,2n -k3,3n)"
[[ -n "$versions" ]] || die "$addon imports no versioned glibc symbols"
highest="$(printf '%s\n' "$versions" | tail -1)"
top="$(printf '%s\n%s\n' "$highest" "$max" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)"
[[ "$top" == "$max" ]] || die "$addon needs glibc $highest, above the $max floor"
echo "[ok] $(basename "$addon") needs glibc $highest (floor $max)"
