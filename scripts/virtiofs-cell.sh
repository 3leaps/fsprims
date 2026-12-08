#!/usr/bin/env bash
# Native virtiofs cell, Linux host. Boots the running kernel in a KVM guest
# with virtme-ng, which exports the host filesystem to the guest over
# virtiofs through its own virtiofsd, and runs the virtiofs_cell test inside
# the guest against a fixture made here on a host-local directory. Usage:
#
#   scripts/virtiofs-cell.sh --test-bin <virtiofs_cell test binary> \
#     --fixture-parent <host-local directory>
#
# The fixture parent must be a directory the guest sees through the virtiofs
# root itself. vng mounts tmpfs or an overlay over several top-level
# directories in the guest (/tmp, /var, /home, /etc, /usr, /opt, /srv and
# others), so a fixture under one of those is hidden or not on virtiofs.
# A separate top-level directory such as /scratch works.
#
# Needs: vng (virtme-ng), virtiofsd, qemu-system-<arch>, and access to
# /dev/kvm. The test checks inside the guest that the fixture is on a FUSE
# transport whose mount type is virtiofs, so a 9p fallback or a fixture under
# a guest-side overlay or tmpfs fails instead of passing.
set -euo pipefail

test_bin=""
parent=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-bin) test_bin="$(realpath "$2")"; shift 2 ;;
    --fixture-parent) parent="$(realpath "$2")"; shift 2 ;;
    *) echo "virtiofs-cell: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$test_bin" && -x "$test_bin" ]] || { echo "virtiofs-cell: --test-bin is required" >&2; exit 2; }
[[ -n "$parent" && -d "$parent" ]] || { echo "virtiofs-cell: --fixture-parent is required" >&2; exit 2; }
case "$parent" in
  /tmp|/tmp/*|/var|/var/*|/home|/home/*|/root|/root/*|/etc|/etc/*|/usr|/usr/*|/opt|/opt/*|/srv|/srv/*|/run|/run/*)
    echo "virtiofs-cell: $parent is replaced or overlaid inside the vng guest" >&2; exit 2 ;;
esac
[[ "$(uname -s)" == Linux ]] || { echo "virtiofs-cell: Linux host only" >&2; exit 2; }
command -v vng >/dev/null || { echo "virtiofs-cell: vng (virtme-ng) not found" >&2; exit 2; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "virtiofs-cell: no access to /dev/kvm" >&2; exit 2; }

# The export must be a host-local directory: refuse network and FUSE hosts.
base="$(mktemp -d "$parent/fsprims-virtiofs.XXXXXX")"
trap 'rm -rf "$base"' EXIT
host_fs="$(findmnt -n -o FSTYPE -T "$base")"
case "$host_fs" in
  ext2|ext3|ext4|xfs|btrfs|tmpfs|zfs) ;;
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

# Quote a value as one word for the guest's POSIX shell.
sq() { local q="'\\''"; printf "'%s'" "${1//\'/$q}"; }

# The guest prints the test's exit status after the diagnostics, so the
# status survives the trailing commands; the host requires it to be zero.
guest_cmd="FSPRIMS_VIRTIOFS_ROOT=$(sq "$base/root") $(sq "$test_bin") --exact virtiofs_read_cell --test-threads=1 --nocapture; rc=\$?; awk '\$5==\"/\" {sub(/.* - /, \"guest root: \"); print}' /proc/self/mountinfo; echo \"virtiofs-cell-guest: test exit \$rc\"; exit \$rc"
vng_rc=0
out="$(vng --run --exec "$guest_cmd" 2>&1)" || vng_rc=$?
shown="${out//"$base"/<fixture>}"
printf '%s\n' "$shown" | grep -A3 -E 'virtiofs cell:|panicked|guest root:|virtiofs-cell-guest:' || true

if grep -q 'virtiofs cell: read passed' <<<"$out" &&
  grep -qx 'virtiofs-cell-guest: test exit 0' <<<"${out//$'\r'/}" &&
  [[ $vng_rc -eq 0 ]]; then
  echo "virtiofs-cell: PASS read (linux host, fixture on $host_fs)"
else
  echo "virtiofs-cell: FAIL read (linux host, fixture on $host_fs, vng exit $vng_rc)"
  exit 1
fi
