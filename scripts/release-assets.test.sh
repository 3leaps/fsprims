#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Exact inventories and manifests; synthetic bytes only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export FSPRIMS_RELEASE_TAG=v1.2.3
source "$root/scripts/release-common.sh"
# Signable assets: licenses, the SBOM, the source archive, then one npm
# tarball per package in config/release/npm-packages.txt order (platform
# packages first, @3leaps/fsprims last).
expected="$(
    printf '%s\n' LICENSE-APACHE LICENSE-MIT sbom-1.2.3.cdx.json fsprims-1.2.3-src.tar.gz
    while IFS= read -r package; do printf '3leaps-%s-1.2.3.tgz\n' "${package#@3leaps/}"; done <"$root/config/release/npm-packages.txt"
)"
[[ "$(release_base_assets)" == "$expected" ]] || { echo 'error: base asset inventory differs' >&2; release_base_assets >&2; exit 1; }
[[ "$(release_npm_assets 1.2.3 | tail -1)" == 3leaps-fsprims-1.2.3.tgz ]] || { echo 'error: the root npm tarball is not last' >&2; exit 1; }
# A malformed package list is refused rather than shrinking the inventory.
list_fixture="$scratch/list-fixture"
mkdir -p "$list_fixture/scripts" "$list_fixture/config/release"
cp "$root/scripts/release-common.sh" "$root/scripts/release-gh.sh" "$list_fixture/scripts/"
printf '1.2.3\n' >"$list_fixture/VERSION"
# The fixture accepts the committed list, so each refusal below is the list's.
cp "$root/config/release/npm-packages.txt" "$list_fixture/config/release/"
[[ "$(bash -c 'source "$1/scripts/release-common.sh"; release_npm_packages' _ "$list_fixture")" == "$(cat "$root/config/release/npm-packages.txt")" ]] || {
    echo 'error: the package-list fixture refuses the committed list' >&2
    exit 1
}
for bad in '@3leaps/fsprims' $'@3leaps/fsprims\n@3leaps/fsprims-darwin-arm64' $'@3leaps/fsprims-darwin-arm64\n@3leaps/fsprims-darwin-arm64\n@3leaps/fsprims' $'@3leaps/other-darwin-arm64\n@3leaps/fsprims' $'@3leaps/fsprims-darwin-arm64\n@3leaps/fsprims-linux-x64-gnu' $'@3leaps/fsprims-darwin-arm64\n@3leaps/fsprims\n@3leaps/fsprims-linux-x64-gnu'; do
    printf '%s\n' "$bad" >"$list_fixture/config/release/npm-packages.txt"
    if bash -c 'source "$1/scripts/release-common.sh"; release_npm_packages' _ "$list_fixture" >/dev/null 2>&1; then
        echo "error: accepted malformed package list: $bad" >&2
        exit 1
    fi
done
rm "$list_fixture/config/release/npm-packages.txt"
if bash -c 'source "$1/scripts/release-common.sh"; release_npm_packages' _ "$list_fixture" >/dev/null 2>&1; then
    echo 'error: accepted a missing package list' >&2
    exit 1
fi
directory="$scratch/assets"
mkdir "$directory"
while IFS= read -r name; do printf 'synthetic %s\n' "$name" >"$directory/$name"; done < <(release_signable_assets)
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
    cd "$directory"
    shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
    shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
"$root/scripts/validate-release-assets.sh" "$directory" checksummed
"$root/scripts/verify-checksums.sh" "$directory"
fail() { if "$@" >"$scratch/output" 2>&1; then
    echo 'error: expected asset rejection' >&2
    exit 1
fi; }
cp "$directory/SHA256SUMS" "$scratch/good256"
cp "$directory/SHA512SUMS" "$scratch/good512"
printf extra >"$directory/.hidden"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
rm "$directory/.hidden"
mv "$directory/3leaps-fsprims-darwin-arm64-1.2.3.tgz" "$scratch/asset"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
fail "$root/scripts/verify-checksums.sh" "$directory"
mv "$scratch/asset" "$directory/3leaps-fsprims-darwin-arm64-1.2.3.tgz"
cp "$directory/3leaps-fsprims-darwin-arm64-1.2.3.tgz" "$directory/3leaps-fsprims-darwin-arm64-1.2.4.tgz"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
rm "$directory/3leaps-fsprims-darwin-arm64-1.2.4.tgz"
printf changed >>"$directory/expected-fingerprints.ndjson"
fail "$root/scripts/verify-checksums.sh" "$directory"
printf 'synthetic expected-fingerprints.ndjson\n' >"$directory/expected-fingerprints.ndjson"
cat "$scratch/good256" >>"$directory/SHA256SUMS"
fail "$root/scripts/verify-checksums.sh" "$directory"
cp "$scratch/good256" "$directory/SHA256SUMS"
rm "$directory/SHA512SUMS"
fail "$root/scripts/verify-checksums.sh" "$directory"
cp "$scratch/good512" "$directory/SHA512SUMS"
mv "$directory/LICENSE-MIT" "$scratch/license"
ln -s "$scratch/license" "$directory/LICENSE-MIT"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
fail "$root/scripts/verify-checksums.sh" "$directory"
rm "$directory/LICENSE-MIT"
mv "$scratch/license" "$directory/LICENSE-MIT"
# Absent manifests cannot produce a vacuous signature pass.
mkdir "$scratch/empty"
fail "$root/scripts/verify-signatures.sh" "$scratch/empty"
echo '[ok] exact release inventory and checksum negative controls'
