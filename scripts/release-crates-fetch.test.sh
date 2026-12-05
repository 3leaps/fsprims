#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mock remote/API state for the crate verification handoff: the exact run of
# the right workflow at the anchored commit, its current attempt, the record's
# identity and the archive digest each bind the fetch. Tag verification is
# tested on its own.
# shellcheck disable=SC2016 # Positional parameters expand in the child bash.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fixture="$scratch/repo"
git init -q "$fixture"
mkdir -p "$fixture/scripts" "$fixture/config/release" "$scratch/bin"
cp "$root/scripts/"{release-common.sh,release-gh.sh,release-crates-fetch.sh,release-crate-record.py} "$fixture/scripts/"
printf 'fsprims-core\nfsprims-root\n' >"$fixture/config/release/publishable-crates.txt"
printf '1.2.3\n' >"$fixture/VERSION"
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# The remote tag, as the real verifier would find it.
object=1111111111111111111111111111111111111111
[[ "${MOVED:-0}" == 0 ]] || object=6666666666666666666666666666666666666666
[[ "$FSPRIMS_EXPECTED_TAG_OBJECT" == "$object" && "$FSPRIMS_EXPECTED_COMMIT" == "$FIXTURE_COMMIT" ]] ||
	{ echo 'error: published tags differ from the anchor' >&2; exit 1; }
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$FIXTURE_COMMIT" >"$FSPRIMS_ANCHOR_OUT"
SH
chmod +x "$fixture/scripts/"*.sh
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
commit="$(git -C "$fixture" rev-parse HEAD)"
object=1111111111111111111111111111111111111111
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$commit" >"$scratch/ceremony.anchor"
cat >"$scratch/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FIXTURE_CALLS"
case "$1 $2" in
'run list')
	# The fixture answers only for the workflow and event the caller asks for.
	[[ "$*" == *"--workflow ${RUN_WORKFLOW:-release.yml} "* && "$*" == *"\"${RUN_EVENT:-push}\""* ]] || { echo '[]'; exit 0; }
	[[ "${MULTIPLE:-0}" == 0 ]] && echo '[{"id":7,"attempt":2,"createdAt":"2026-01-02T03:04:05Z"}]' ||
		echo '[{"id":8,"attempt":1,"createdAt":"2026-01-02T04:00:00Z"},{"id":7,"attempt":2,"createdAt":"2026-01-02T03:04:05Z"}]' ;;
'api repos/3leaps/fsprims/actions/runs/7')
	if [[ "$*" == *'--jq'* ]]; then
		[[ "${ATTEMPT_MOVED:-0}" == 0 ]] && echo 2 || echo 3
	else
		printf '{"run_attempt":2,"status":"completed","conclusion":"success","event":"%s","head_sha":"%s","head_branch":"%s","path":".github/workflows/%s"}\n' \
			"${RUN_EVENT:-push}" "${RUN_SHA:-$FIXTURE_COMMIT}" "${RUN_BRANCH:-v1.2.3}" "${RUN_PATH:-${RUN_WORKFLOW:-release.yml}}"
	fi ;;
'run download')
	name= dir=
	while [[ $# -gt 0 ]]; do
		case "$1" in --name) name="$2"; shift ;; --dir) dir="$2"; shift ;; esac
		shift
	done
	crate="${name#crate-}"
	mkdir -p "$dir"
	printf 'package bytes of %s' "$crate" >"$dir/$crate-1.2.3.crate"
	digest="$(shasum -a 256 "$dir/$crate-1.2.3.crate" | cut -c1-64)"
	[[ "${TAMPER:-0}" == 0 ]] || printf x >>"$dir/$crate-1.2.3.crate"
	python3 - "$dir/$crate.identity.json" "$crate" "$digest" <<'PY'
import json, os, sys
r = {"format": "fsprims-crate-verification/v0", "repository": "3leaps/fsprims", "tag": "v1.2.3",
     "object": "1" * 40, "commit": os.environ["FIXTURE_COMMIT"],
     "crate": sys.argv[2], "version": "1.2.3", "cargo": "cargo 1.88.0", "registry": "crates-io",
     "sha256": sys.argv[3], "run_id": os.environ.get("RECORD_RUN", "7"), "run_attempt": os.environ.get("RECORD_ATTEMPT", "2")}
if os.environ.get("RECORD_OBJECT"):
    r["object"] = os.environ["RECORD_OBJECT"]
if os.environ.get("RECORD_MODULE"):
    r["module_object"] = os.environ["RECORD_MODULE"]
if os.environ.get("RECORD_REGISTRY"):
    r["registry"] = os.environ["RECORD_REGISTRY"]
json.dump(r, open(sys.argv[1], "w"))
PY
	[[ "${EXTRA:-0}" == 0 ]] || printf extra >"$dir/.extra"
	[[ "${LINK:-0}" == 0 ]] || { rm "$dir/$crate-1.2.3.crate"; ln -s "$FIXTURE_REPO/VERSION" "$dir/$crate-1.2.3.crate"; } ;;
*) exit 1 ;;
esac
SH
chmod +x "$scratch/bin/gh"
export PATH="$scratch/bin:$PATH" FIXTURE_CALLS="$scratch/calls" FIXTURE_COMMIT="$commit" FIXTURE_REPO="$fixture"
export FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor" FSPRIMS_RELEASE_TAG=v1.2.3
cd "$fixture"
fetch() {
	rm -rf "$scratch/records"
	./scripts/release-crates-fetch.sh v1.2.3 "$@" "$scratch/records"
}
refused() {
	local reason="$1"
	shift
	if env "$@" bash -c 'rm -rf "$1/records"; ./scripts/release-crates-fetch.sh v1.2.3 "${CRATE:-fsprims-core}" "$1/records"' _ "$scratch" >"$scratch/output" 2>&1; then
		echo "error: fetch accepted: $*" >&2
		exit 1
	fi
	grep -q -- "$reason" "$scratch/output" || {
		echo "error: refused for another reason than '$reason': $*" >&2
		cat "$scratch/output" >&2
		exit 1
	}
}

# core comes from the tag push run of release.yml; json from a crates-verify.yml dispatch.
fetch fsprims-core >"$scratch/fetch.out"
grep -qx "\[..\] downloading fsprims-core from release.yml run 7 attempt 2 (v1.2.3 at $commit)" "$scratch/fetch.out"
[[ -f "$scratch/records/fsprims-core-1.2.3.crate" && -f "$scratch/records/fsprims-core.identity.json" ]]
RUN_WORKFLOW=crates-verify.yml RUN_EVENT=workflow_dispatch fetch fsprims-root >/dev/null
[[ -f "$scratch/records/fsprims-root-1.2.3.crate" ]]
refused 'no successful crates-verify.yml run for v1.2.3' CRATE=fsprims-root
refused 'no successful release.yml run for v1.2.3' RUN_WORKFLOW=crates-verify.yml RUN_EVENT=workflow_dispatch
refused 'is not a published crate' CRATE=fsprims-ts-napi
: >"$FIXTURE_CALLS"
refused 'several successful release.yml runs' MULTIPLE=1
grep -qx '  FSPRIMS_CRATE_RUN_ID=8  # attempt 1, created 2026-01-02T04:00:00Z' "$scratch/output"
grep -qx '  FSPRIMS_CRATE_RUN_ID=7  # attempt 2, created 2026-01-02T03:04:05Z' "$scratch/output"
if [[ -n "$(grep -v '^run list' "$FIXTURE_CALLS" || true)" ]]; then
	echo 'error: went past run selection without a selected run' >&2
	exit 1
fi
refused 'is not a successful release.yml run' MULTIPLE=1 FSPRIMS_CRATE_RUN_ID=9
refused 'workflow identity mismatch' RUN_SHA=0000000000000000000000000000000000000000
refused 'workflow identity mismatch' RUN_BRANCH=main
refused 'workflow identity mismatch' RUN_PATH=ci.yml
refused 'run attempt changed during download' ATTEMPT_MOVED=1
refused 'record names another run or attempt' RECORD_RUN=8
refused 'record names another run or attempt' RECORD_ATTEMPT=1
refused 'object differs' RECORD_OBJECT=4444444444444444444444444444444444444444
refused 'malformed crate verification record' RECORD_MODULE=4444444444444444444444444444444444444444
refused 'registry differs' RECORD_REGISTRY=testreg
refused 'does not have the recorded digest' TAMPER=1
refused 'other entries than the package' EXTRA=1
refused 'unsafe artifact entry' LINK=1
refused 'ceremony anchor' -u FSPRIMS_RELEASE_ANCHOR_FILE
sed 's/^object=.*/object=5555555555555555555555555555555555555555/' "$scratch/ceremony.anchor" >"$scratch/other.anchor"
refused 'published tags differ from the anchor' FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor"
printf 'module_object=%s\n' 3333333333333333333333333333333333333333 | cat "$scratch/ceremony.anchor" - >"$scratch/other.anchor"
refused 'malformed ceremony anchor' FSPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor"
refused 'published tags differ from the anchor' MOVED=1
# An existing record is never overwritten.
fetch fsprims-core >/dev/null
if ./scripts/release-crates-fetch.sh v1.2.3 fsprims-core "$scratch/records" >"$scratch/output" 2>&1; then
	echo 'error: fetch overwrote an existing record' >&2
	exit 1
fi
grep -q 'clean explicitly first' "$scratch/output"
echo '[ok] crate verification handoff binds run, attempt, record identity and digest'
