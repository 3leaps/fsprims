#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Shared synthetic fixtures for the release-tooling tests. Everything is built
# in a temporary directory for the test only.
# Source this file; it sets fixture_* variables and helpers.

fixture_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
fixture_dir="$(cd "$(mktemp -d)" && pwd -P)"
fixture_cleanup() {
	rm -rf "$fixture_dir"
}
trap fixture_cleanup EXIT

expect_fail() {
	if "$@" >"$fixture_dir/last.out" 2>&1; then
		echo "error: expected rejection: $*" >&2
		cat "$fixture_dir/last.out" >&2
		exit 1
	fi
}

expect_fail_with() {
	local pattern="$1"
	shift
	expect_fail "$@"
	grep -Eq -- "$pattern" "$fixture_dir/last.out" || {
		echo "error: rejection for '$*' did not mention: $pattern" >&2
		cat "$fixture_dir/last.out" >&2
		exit 1
	}
}

# fixture_commit <repo> [message]: stage everything and commit.
fixture_commit() {
	git -C "$1" add -A
	git -C "$1" commit -qm "${2:-fixture}"
}
