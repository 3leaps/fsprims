#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Push the verified local release tag set in one atomic push, then verify the
# remote tags.
set -euo pipefail
# shellcheck source=scripts/release-tag-common.sh
source "$(dirname "$0")/release-tag-common.sh"
cd "$tag_root"
tag_version
tag_origin
tag_approved_primary
"$tag_root/scripts/release-verify-tag.sh"
tag_load_set
tags=(${tag_names[@]+"${tag_names[@]}"})
refs=()
for tag in ${tags[@]+"${tags[@]}"}; do
	[[ -z "$(git ls-remote --tags origin "refs/tags/$tag")" ]] || tag_die "remote tag $tag already exists"
	refs+=("refs/tags/$tag")
done
git push --atomic origin ${refs[@]+"${refs[@]}"}
"$tag_root/scripts/release-verify-remote-tag.sh"
# The pushed identity, for the operator to compare and record.
object="$(git rev-parse --verify --quiet "refs/tags/$FSPRIMS_RELEASE_TAG")" || tag_die "local tag $FSPRIMS_RELEASE_TAG is absent"
commit="$(git rev-parse --verify --quiet "refs/tags/$FSPRIMS_RELEASE_TAG^{commit}")" || tag_die "local tag $FSPRIMS_RELEASE_TAG has no commit"
echo "[ok] pushed $FSPRIMS_RELEASE_TAG"
echo "FSPRIMS_EXPECTED_TAG_OBJECT=$object"
echo "FSPRIMS_EXPECTED_COMMIT=$commit"
echo "next: make release-verify-remote-tag, then record these with make release-record-anchor"
