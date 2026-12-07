#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Synthetic release-tooling controls: throwaway keys, local fixtures and mocked
# remote state only, no operator keyring and no credentials. The only network
# access is the crate publication test's Cargo, which reads the public
# crates.io index and dependency sources (unauthenticated) and uploads to a
# local test registry. Needs gpg, minisign, git, jq, cargo with the MSRV
# toolchain, python3 >= 3.11, Node and npm (the npm packing suite), and
# decernor >= 0.1.8 (FSPRIMS_DECERNOR_BIN, or decernor on PATH for tests).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# Test imports must not leave bytecode in the source tree.
export PYTHONDONTWRITEBYTECODE=1
# The suites run inside `make release-preflight`, where the ceremony
# environment is loaded. They use only their own fixtures, so every operator
# setting is dropped except the paths of the two checker tools.
for name in $(compgen -e); do
	case "$name" in
	FSPRIMS_DECERNOR_BIN | FSPRIMS_LIMENSAFE_BIN) ;;
	FSPRIMS_* | LIMENSAFE_*) unset "$name" ;;
	esac
done
cd "$root"
# Every suite's scratch lives under one prefixed directory, removed on exit.
tmp_parent="${TMPDIR:-/tmp}"
run_tmp="$(cd "$(mktemp -d "${tmp_parent%/}/fsprims-tooling.XXXXXX")" && pwd -P)"
trap 'rm -rf "$run_tmp" || true' EXIT
export TMPDIR="$run_tmp"
# Every *.test.sh in scripts/ runs, and the set must equal
# config/release/tooling-suites.txt: adding or deleting a suite is a reviewed
# change to that list.
suites=()
while IFS= read -r -d '' file; do suites+=("$file"); done < <(find "$root/scripts" -maxdepth 1 -name '*.test.sh' -print0 | LC_ALL=C sort -z)
found="$(for file in ${suites[@]+"${suites[@]}"}; do basename "$file" .test.sh; done | LC_ALL=C sort)"
[[ "$found" == "$(cat "$root/config/release/tooling-suites.txt")" ]] || {
	echo 'error: release tooling suites differ from config/release/tooling-suites.txt' >&2
	diff <(cat "$root/config/release/tooling-suites.txt") <(printf '%s\n' "$found") >&2 || true
	exit 1
}
for suite in ${suites[@]+"${suites[@]}"}; do
	echo "== $(basename "$suite" .test.sh)"
	status=0
	"$suite" || status=$?
	[[ "$status" -eq 0 ]] || {
		echo "error: release tooling suite $(basename "$suite" .test.sh) failed (exit $status)" >&2
		exit 1
	}
done
stray="$(find "$root/scripts" -name __pycache__ -o -name '*.pyc')"
[[ -z "$stray" ]] || {
	echo "error: Python bytecode written into the source tree: $stray" >&2
	exit 1
}
echo '[ok] release tooling controls passed'
