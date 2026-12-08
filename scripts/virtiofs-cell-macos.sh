#!/usr/bin/env bash
# Native virtiofs cell, macOS host. Makes the fixture on a case-insensitive
# local APFS or HFS+ directory, bind-mounts it into a Linux container (the
# Docker VM shares host directories with the guest over virtiofs), and runs
# the virtiofs_cell test there with ASCII-case-differing spellings. Usage:
#
#   scripts/virtiofs-cell-macos.sh --test-bin <Linux virtiofs_cell binary> \
#     --fixture-parent <host directory shared with the Docker VM> \
#     [--image <glibc Linux image matching the binary>]
#
# The test binary must be built for the Docker VM's architecture against a
# glibc no newer than the image's (for example, built in the matching
# rust:<version>-slim-bookworm image). It is copied into the container, so
# it does not need to sit in a shared directory. The test checks inside the
# container that the fixture is on a FUSE transport whose mount type is
# virtiofs, so another sharing mechanism fails instead of passing.
set -euo pipefail

test_bin=""
parent=""
image="debian:bookworm-slim"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-bin) test_bin="$2"; shift 2 ;;
    --fixture-parent) parent="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    *) echo "virtiofs-cell-macos: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "$(uname -s)" == Darwin ]] || { echo "virtiofs-cell-macos: macOS host only" >&2; exit 2; }
[[ -n "$test_bin" && -f "$test_bin" ]] || { echo "virtiofs-cell-macos: --test-bin is required" >&2; exit 2; }
[[ -n "$parent" && -d "$parent" ]] || { echo "virtiofs-cell-macos: --fixture-parent is required" >&2; exit 2; }
command -v docker >/dev/null || { echo "virtiofs-cell-macos: docker not found" >&2; exit 2; }

# The bind mount takes the path inside a comma-separated --mount value.
case "$parent" in
  *,*|*\"*) echo "virtiofs-cell-macos: --fixture-parent must not contain a comma or double quote" >&2; exit 2 ;;
esac
base="$(mktemp -d "$parent/fsprims-virtiofs.XXXXXX")"
cid=""
cleanup() {
  [[ -n "$cid" ]] && docker rm -f "$cid" >/dev/null 2>&1 || true
  rm -rf "$base"
}
trap cleanup EXIT

# The export must be a local APFS or HFS+ volume that is case-insensitive.
dev="$(df "$base" | awk 'NR==2 {print $1}')"
opts="$(mount | awk -v d="$dev" '$1==d {sub(/^[^(]*\(/, ""); sub(/\)$/, ""); print; exit}')"
host_fs="${opts%%,*}"
case "$host_fs" in
  apfs|hfs) ;;
  *) echo "virtiofs-cell-macos: fixture host filesystem ${host_fs:-unknown} is not APFS or HFS+" >&2; exit 2 ;;
esac
[[ ",$opts," == *", local,"* ]] || { echo "virtiofs-cell-macos: fixture volume is not local" >&2; exit 2; }
: > "$base/case_probe"
[[ -e "$base/CASE_PROBE" ]] || { echo "virtiofs-cell-macos: fixture volume is case-sensitive" >&2; exit 2; }
rm -f "$base/case_probe"

mkdir -p "$base/root/a/sub" "$base/outside_dir"
printf 'file' > "$base/root/a/file.txt"
printf 'inner' > "$base/root/a/sub/inner.txt"
printf 'outside' > "$base/outside.txt"
printf 'secret' > "$base/outside_dir/secret.txt"
ln -s file.txt "$base/root/a/file_link"
ln -s sub "$base/root/a/dir_link"
ln -s ../../outside.txt "$base/root/a/escape_link"
ln -s ../../outside_dir "$base/root/a/escape_dir"

echo "virtiofs-cell-macos: host=$(sw_vers -productVersion) fixture host fs=$host_fs docker=$(docker version --format '{{.Server.Version}}' 2>/dev/null) vm=$(docker info --format '{{.OperatingSystem}} {{.KernelVersion}}' 2>/dev/null)"
# The container prints the test's exit status after the diagnostics and exits
# with it; the host requires both, and the container's recorded exit code.
cid="$(docker create --mount "type=bind,source=$base,target=/fx,readonly" \
  -e FSPRIMS_VIRTIOFS_ROOT=/fx/root -e FSPRIMS_VIRTIOFS_CASE_VARIANTS=1 \
  "$image" sh -c '/cell --exact virtiofs_read_cell --test-threads=1 --nocapture; rc=$?; awk '\''$5=="/fx" {sub(/.* - /, "fixture mount: "); print}'\'' /proc/self/mountinfo; echo "virtiofs-cell-guest: test exit $rc"; exit $rc')"
docker cp -q "$test_bin" "$cid:/cell"
start_rc=0
out="$(docker start -a "$cid" 2>&1)" || start_rc=$?
exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$cid")"
shown="${out//"$base"/<fixture>}"
printf '%s\n' "$shown" | grep -A3 -E 'virtiofs cell:|panicked|fixture mount:|virtiofs-cell-guest:' || true

if grep -q 'virtiofs cell: read passed (case variants: yes)' <<<"$out" &&
  grep -qx 'virtiofs-cell-guest: test exit 0' <<<"$out" &&
  [[ $start_rc -eq 0 && "$exit_code" == 0 ]]; then
  echo "virtiofs-cell-macos: PASS read (macos host, case-insensitive $host_fs)"
else
  echo "virtiofs-cell-macos: FAIL read (macos host, $host_fs, container exit ${exit_code:-unknown})"
  exit 1
fi
