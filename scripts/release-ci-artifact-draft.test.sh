#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mock remote/API state; cryptographic controls are tested separately.
# shellcheck disable=SC2016 # Positional parameters expand in the child bash.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fixture="$scratch/repo"
git init -q "$fixture"
mkdir -p "$fixture/scripts" "$fixture/config/release" "$scratch/bin"
cp "$root/config/release/npm-packages.txt" "$fixture/config/release/"
cp "$root/scripts/"{release-common.sh,release-fetch-ci-artifacts.sh,release-create-draft.sh,release-publish.sh,validate-release-assets.sh,verify-checksums.sh,release-gh.sh} "$fixture/scripts/"
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${MOVED:-0}" == 0 ]] || exit 1
object=1111111111111111111111111111111111111111
commit="$FIXTURE_COMMIT"
[[ -z "${FSPRIMS_EXPECTED_TAG_OBJECT:-}" || "$FSPRIMS_EXPECTED_TAG_OBJECT" == "$object" ]] || exit 1
[[ -z "${FSPRIMS_EXPECTED_COMMIT:-}" || "$FSPRIMS_EXPECTED_COMMIT" == "$commit" ]] || exit 1
if [[ -n "${FSPRIMS_ANCHOR_OUT:-}" ]]; then
 printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$commit" > "$FSPRIMS_ANCHOR_OUT"
fi
SH
for helper in verify-public-keys verify-staged-public verify-signatures; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/scripts/$helper.sh"
done
chmod +x "$fixture/scripts/"*.sh
cat >"$scratch/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FIXTURE_CALLS"
case "$1 $2" in
 'run list')
  case "${RUNS:-one}" in
   one) echo '[{"id":7,"attempt":2,"createdAt":"2026-01-02T03:04:05Z"}]' ;;
   none) echo '[]' ;;
   several) echo '[{"id":8,"attempt":1,"createdAt":"2026-01-02T04:00:00Z"},{"id":7,"attempt":2,"createdAt":"2026-01-02T03:04:05Z"}]' ;;
  esac ;;
 'api repos/3leaps/fsprims/actions/runs/7')
  if [[ "$*" == *'--jq'* ]]; then
   [[ "${ATTEMPT_MOVED:-0}" == 0 ]] && echo 2 || echo 3
  else
   printf '{"run_attempt":2,"status":"completed","conclusion":"success","event":"push","head_sha":"%s","head_branch":"v1.2.3","path":".github/workflows/release.yml"}\n' "$FIXTURE_COMMIT"
  fi ;;
 'run download')
  name= dir=
  while [[ $# -gt 0 ]]; do
   case "$1" in --name) name="$2"; shift;; --dir) dir="$2"; shift;; esac
   shift
  done
  mkdir -p "$dir"
  case "$name" in
   npm)
    while IFS= read -r package; do
     short="${package#@3leaps/}"
     [[ "$short" != "${MISSING_PACKAGE:-}" ]] && printf fixture > "$dir/3leaps-$short-1.2.3.tgz" || true
    done < "$FIXTURE_REPO/config/release/npm-packages.txt"
    [[ "${EXTRA_PACKAGE:-0}" == 0 ]] || printf fixture > "$dir/3leaps-fsprims-linux-x64-musl-1.2.3.tgz" ;;
   sbom) printf fixture > "$dir/sbom-1.2.3.cdx.json" ;;
   source)
    git -C "$FIXTURE_REPO" archive --format=tar.gz --prefix=fsprims-1.2.3/ -o "$dir/fsprims-1.2.3-src.tar.gz" "$FIXTURE_COMMIT"
    case "${BAD_SOURCE:-0}" in
     1) printf tampered >> "$dir/fsprims-1.2.3-src.tar.gz" ;;
     # Same content, different gzip encoding (another git or zlib build): accepted.
     regzip) gzip -dc "$dir/fsprims-1.2.3-src.tar.gz" | gzip -1 -n > "$dir/re.gz" && mv "$dir/re.gz" "$dir/fsprims-1.2.3-src.tar.gz" ;;
     # Different content under a valid gzip: refused.
     content) gzip -dc "$dir/fsprims-1.2.3-src.tar.gz" | { cat; printf extra; } | gzip -n > "$dir/re.gz" && mv "$dir/re.gz" "$dir/fsprims-1.2.3-src.tar.gz" ;;
    esac ;;
   release-identity)
    object=1111111111111111111111111111111111111111
    [[ "${BAD_OBJECT:-0}" == 0 ]] || object=3333333333333333333333333333333333333333
    if [[ "${EXTRA_IDENTITY_FIELD:-0}" == 0 ]]; then
     printf '{"tag":"v1.2.3","object":"%s","commit":"%s"}\n' "$object" "$FIXTURE_COMMIT" > "$dir/release-identity.json"
    else
     printf '{"tag":"v1.2.3","object":"%s","module_object":"%s","commit":"%s"}\n' "$object" "$object" "$FIXTURE_COMMIT" > "$dir/release-identity.json"
    fi
    printf fixture > "$dir/LICENSE-MIT"; printf fixture > "$dir/LICENSE-APACHE"
    [[ "${EXTRA:-0}" == 0 ]] || printf extra > "$dir/.extra" ;;
   *) exit 1 ;;
  esac ;;
 'api repos/3leaps/fsprims/releases/tags/v1.2.3')
  [[ "${RELEASE_EXISTS:-0}" == 0 ]] || { echo '{}'; exit 0; }
  [[ "${API_UNKNOWN:-0}" == 0 ]] && echo 'gh: Not Found (HTTP 404)' >&2 || echo 'gh: Forbidden (HTTP 403)' >&2
  exit 1 ;;
 'release create') echo created ;;
 *) exit 1 ;;
esac
SH
chmod +x "$scratch/bin/gh"
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
FIXTURE_COMMIT="$(git -C "$fixture" rev-parse HEAD)"
export PATH="$scratch/bin:$PATH" FIXTURE_CALLS="$scratch/calls" FIXTURE_COMMIT FIXTURE_REPO="$fixture"
# The recorded ceremony anchor, outside the checkout.
printf 'tag=v1.2.3\nobject=1111111111111111111111111111111111111111\ncommit=%s\n' \
    "$FIXTURE_COMMIT" >"$scratch/ceremony.anchor"
export FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor"
export FSPRIMS_RELEASE_TAG=v1.2.3
cd "$fixture"
fail() { if "$@" >"$scratch/output" 2>&1; then
    echo 'error: expected handoff rejection' >&2
    exit 1
fi; }
fetch() {
    rm -rf "$scratch/assets" "$scratch/assets.anchor"
    ./scripts/release-fetch-ci-artifacts.sh v1.2.3 "$scratch/assets"
}
fetch >"$scratch/fetch.out"
grep -qx '\[..\] downloading run 7 attempt 2 (v1.2.3 at '"$FIXTURE_COMMIT"')' "$scratch/fetch.out"
fail env BAD_OBJECT=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
fail env ATTEMPT_MOVED=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
# A missing platform or root npm package, or an unlisted extra one, is refused.
for missing in fsprims-win32-x64-msvc fsprims-win32-arm64-msvc fsprims; do
	fail env MISSING_PACKAGE="$missing" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
done
fail env EXTRA_PACKAGE=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
fail env EXTRA=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
# Several successful runs need an explicit selection; the refusal lists each
# candidate as a ready-to-set line, and nothing is downloaded.
: >"$FIXTURE_CALLS"
fail env RUNS=several bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -qx '  FSPRIMS_RELEASE_RUN_ID=8  # attempt 1, created 2026-01-02T04:00:00Z' "$scratch/output"
grep -qx '  FSPRIMS_RELEASE_RUN_ID=7  # attempt 2, created 2026-01-02T03:04:05Z' "$scratch/output"
if [[ -n "$(grep -v '^run list' "$FIXTURE_CALLS" || true)" ]]; then
    echo 'error: went past run selection without a selected run' >&2
    exit 1
fi
env RUNS=several FSPRIMS_RELEASE_RUN_ID=7 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/selected" "$fixture/scripts/release-fetch-ci-artifacts.sh" >/dev/null
fail env RUNS=several FSPRIMS_RELEASE_RUN_ID=9 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'selected run is not successful' "$scratch/output"
fail env RUNS=none bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'no successful tag-push release.yml run for v1.2.3' "$scratch/output"
fail env -u FSPRIMS_RELEASE_ANCHOR_FILE bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'ceremony anchor' "$scratch/output"
sed 's/^object=.*/object=5555555555555555555555555555555555555555/' "$scratch/ceremony.anchor" >"$scratch/other.anchor"
fail env FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
# A ceremony anchor from the two-tag layout (an extra module_object field) is malformed.
printf 'module_object=%s\n' 3333333333333333333333333333333333333333 | cat "$scratch/ceremony.anchor" - >"$scratch/other.anchor"
fail env FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'malformed ceremony anchor' "$scratch/output"
# An artifact identity with any field beyond tag, object and commit is refused.
fail env EXTRA_IDENTITY_FIELD=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'artifact tag object or commit mismatch' "$scratch/output"
fail env BAD_SOURCE=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'source archive is not gzip' "$scratch/output"
fail env BAD_SOURCE=content bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'source archive content differs' "$scratch/output"
env BAD_SOURCE=regzip bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/regzip" "$fixture/scripts/release-fetch-ci-artifacts.sh" >/dev/null
fail env FSPRIMS_RELEASE_RUN_ATTEMPT=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
source ./scripts/release-common.sh
while IFS= read -r name; do [[ -f "$scratch/assets/$name" ]] || printf fixture >"$scratch/assets/$name"; done < <(release_signable_assets)
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
    cd "$scratch/assets"
    shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
    shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
./scripts/release-create-draft.sh v1.2.3 "$scratch/assets" >/dev/null
# The draft names the anchored commit as its target, so GitHub stores that SHA
# as targetCommitish; upload and publish later require exactly that value.
grep -E "^release create v1\\.2\\.3 .*--verify-tag --draft --target $FIXTURE_COMMIT " "$scratch/calls" >/dev/null || {
    echo 'error: draft not created against the anchored commit' >&2
    exit 1
}
fail env MOVED=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
fail env RELEASE_EXISTS=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
fail env API_UNKNOWN=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
sed 's/object=1111111111111111111111111111111111111111/object=3333333333333333333333333333333333333333/' "$scratch/assets.anchor" >"$scratch/changed"
cp "$scratch/changed" "$scratch/assets.anchor"
fail ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
echo '[ok] CI artifact object/commit/attempt and local draft controls'
