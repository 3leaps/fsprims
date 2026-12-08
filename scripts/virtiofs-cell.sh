#!/usr/bin/env bash
# Native virtiofs cell, Linux host. Boots the running kernel in a KVM guest
# with virtme-ng, which exports the host filesystem to the guest over
# virtiofs through its own virtiofsd, and runs the virtiofs_cell test inside
# the guest against a fixture made here on a host-local directory. Usage:
#
#   scripts/virtiofs-cell.sh --test-bin <virtiofs_cell test binary>
#
# Needs: vng (virtme-ng), virtiofsd, qemu-system-<arch>, and access to
# /dev/kvm. The test checks that the fixture is on virtiofs inside the guest,
# so a guest that fell back to 9p fails instead of passing.
set -euo pipefail

test_bin=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-bin) test_bin="$(realpath "$2")"; shift 2 ;;
    *) echo "virtiofs-cell: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$test_bin" && -x "$test_bin" ]] || { echo "virtiofs-cell: --test-bin is required" >&2; exit 2; }
[[ "$(uname -s)" == Linux ]] || { echo "virtiofs-cell: Linux host only" >&2; exit 2; }
command -v vng >/dev/null || { echo "virtiofs-cell: vng (virtme-ng) not found" >&2; exit 2; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "virtiofs-cell: no access to /dev/kvm" >&2; exit 2; }

# The export must be a host-local directory: refuse network and FUSE hosts.
base="$(mktemp -d /var/tmp/fsprims-virtiofs.XXXXXX)"
trap 'rm -rf "$base"' EXIT
host_fs="$(stat -f -c %T "$base")"
case "$host_fs" in
  ext2/ext3|ext4|xfs|btrfs|tmpfs|zfs) ;;
  *) echo "virtiofs-cell: fixture host filesystem $host_fs is not host-local" >&2; exit 2 ;;
esac

mkdir -p "$base/root/a/sub" "$base/outside_dir"
printf 'file' > "$base/root/a/file.txt"
printf 'inner' > "$base/root/a/sub/inner.txt"
printf 'outside' > "$base/outside.txt"
printf 'secret' > "$base/outside_dir/secret.txt"
ln -s file.txt "$base/root/a/file_link"
ln -s sub "$base/root/a/dir_link"
ln -s ../../outside.txt "$base/root/a/escape_link"
ln -s ../../outside_dir "$base/root/a/escape_dir"

echo "virtiofs-cell: host kernel=$(uname -r) fixture host fs=$host_fs vng=$(vng --version 2>/dev/null | head -1)"
out="$(vng --run --exec "FSPRIMS_VIRTIOFS_ROOT=$base/root $test_bin --exact virtiofs_read_cell --test-threads=1 --nocapture; grep -E ' / ' /proc/self/mountinfo | sed 's/.* - /guest root: /'" 2>&1)" || true
printf '%s\n' "$out" | grep -A3 -E 'virtiofs cell:|panicked|guest root:' | sed "s#$base#<fixture>#g" || true

if grep -q 'virtiofs cell: read passed' <<<"$out"; then
  echo "virtiofs-cell: PASS read (linux host, fixture on $host_fs)"
else
  echo "virtiofs-cell: FAIL read (linux host, fixture on $host_fs)"
  exit 1
fi
