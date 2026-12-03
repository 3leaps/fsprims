#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Verify that npm serves the exact signed release bytes for every package in
# config/release/npm-packages.txt at
# FSPRIMS_RELEASE_TAG. Re-verifies that the staged public keys, fingerprint
# pins, and release notes match the verified tagged commit, re-verifies the
# staged manifests' minisign and OpenPGP signatures and every asset checksum,
# and then compares live registry responses against SHA256SUMS and SHA512SUMS.
#
# Usage: scripts/release-verify-registries.sh [--expect-provenance | --bootstrap-no-provenance] [stage-dir]
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 1
}

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
# shellcheck source=scripts/release-decernor.sh
source "$root/scripts/release-decernor.sh"

prov_flag="--expect-provenance"
saw_expect=0
saw_bootstrap=0
positional=()
for arg in "$@"; do
	case "$arg" in
	--expect-provenance)
		saw_expect=1
		prov_flag="$arg"
		;;
	--bootstrap-no-provenance)
		saw_bootstrap=1
		prov_flag="$arg"
		;;
	-*) die "unknown option $arg" ;;
	*) positional+=("$arg") ;;
	esac
done
if ((saw_expect && saw_bootstrap)); then
	die 'cannot combine --expect-provenance and --bootstrap-no-provenance'
fi
if ((saw_bootstrap)) && [[ "${GITHUB_ACTIONS:-}" == "true" || "${CI:-}" == "true" || -n "${GITHUB_ACTIONS:-}" ]]; then
	die '--bootstrap-no-provenance is not accepted in CI'
fi

tag="$(release_tag)"
version="${tag#v}"
((${#positional[@]} <= 1)) || die "usage: release-verify-registries.sh [--expect-provenance | --bootstrap-no-provenance] [stage-dir]"
stage_dir="${positional[0]:-dist/published}"

resolve_release_decernor || die 'the checker is required to verify the published release'
export RELEASE_DECERNOR_BIN

if [[ -n "${FSPRIMS_GPG_SIGNING_FINGERPRINT:-}" ]]; then
	if [[ -n "${FSPRIMS_RELEASE_ANCHOR_FILE:-}" ]]; then
		load_ceremony_anchor
	fi
	FSPRIMS_RELEASE_TAG="$tag" "$root/scripts/release-verify-published-tag.sh"
fi
FSPRIMS_RELEASE_TAG="$tag" "$root/scripts/verify-pinned-tag.sh" --published

commit="$(git rev-parse "refs/tags/${tag}^{commit}")"
FSPRIMS_RELEASE_TAG="$tag" assert_exact_directory_inventory "$stage_dir" release_signed_assets

scratch="$(mktemp -d "${TMPDIR:-/tmp}/fsprims-verify-reg.XXXXXX")"
trap 'rc=$?; rm -rf "$scratch"; exit "$rc"' EXIT

compare_blob() {
	local path="$1" file="$2" mode
	mode="$(git ls-tree "$commit" -- "$path" | awk '{print $1}')"
	[[ "$mode" == 100644 || "$mode" == 100755 ]] || die "committed public file missing: $path"
	git cat-file blob "$commit:$path" >"$scratch/blob"
	if [[ ! -s "$scratch/blob" || ! -f "$file" || -L "$file" ]] || ! cmp -s "$scratch/blob" "$file"; then
		die "published release public material differs from verified commit ($path)"
	fi
}
for ext in txt ndjson; do
	compare_blob "keys/expected-fingerprints.$ext" "$stage_dir/expected-fingerprints.$ext"
done
compare_blob docs/security/release-signing-keys.asc "$stage_dir/fsprims-release-signing-key.asc"
compare_blob docs/security/fsprims-minisign.pub "$stage_dir/fsprims-minisign.pub"
compare_blob "docs/releases/$tag.md" "$stage_dir/release-notes-$tag.md"
"$root/scripts/verify-public-keys.sh" "$stage_dir"
"$root/scripts/verify-signatures.sh" "$stage_dir"
FSPRIMS_RELEASE_TAG="$tag" "$root/scripts/verify-checksums.sh" "$stage_dir"
python3 -I -B "$root/scripts/release-verify-registries.py" "$prov_flag" "$stage_dir" "$version"
