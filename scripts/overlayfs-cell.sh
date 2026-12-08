#!/usr/bin/env bash
# Native overlayfs cell: mount a prepared overlay and run the overlayfs tests
# against it. Linux only; needs root (mount). Usage:
#
#   scripts/overlayfs-cell.sh --test-bin <overlayfs_cell test binary> \
#       [--layout same-fs|split-fs] [--xino auto|on|off] [--extra-opts OPTS] \
#       [--require-identity]
#
# --extra-opts appends overlay mount options (e.g. index=on,metacopy=on,
# redirect_dir=on). A pass covers only the options it ran with.
#
# same-fs:  both lower layers, upper and work on one tmpfs.
# split-fs: each lower layer and the upper/work pair on its own tmpfs.
#
# The create_exclusive cell must pass. The identity cell's result is reported
# and fails the run only with --require-identity.
set -euo pipefail

test_bin=""
layout="same-fs"
xino="auto"
extra_opts=""
require_identity=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-bin) test_bin="$2"; shift 2 ;;
    --layout) layout="$2"; shift 2 ;;
    --xino) xino="$2"; shift 2 ;;
    --extra-opts) extra_opts="$2"; shift 2 ;;
    --require-identity) require_identity=1; shift ;;
    *) echo "overlayfs-cell: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$test_bin" && -x "$test_bin" ]] || { echo "overlayfs-cell: --test-bin is required" >&2; exit 2; }
case "$layout" in same-fs|split-fs) ;; *) echo "overlayfs-cell: bad --layout" >&2; exit 2 ;; esac
case "$xino" in auto|on|off) ;; *) echo "overlayfs-cell: bad --xino" >&2; exit 2 ;; esac
[[ "$extra_opts" =~ ^[a-z_]+(=[a-z0-9]+)?(,[a-z_]+(=[a-z0-9]+)?)*$ || -z "$extra_opts" ]] \
  || { echo "overlayfs-cell: bad --extra-opts" >&2; exit 2; }
[[ "$(uname -s)" == Linux ]] || { echo "overlayfs-cell: Linux only" >&2; exit 2; }
[[ "$(id -u)" == 0 ]] || { echo "overlayfs-cell: needs root to mount" >&2; exit 2; }

work_root="$(mktemp -d /tmp/fsprims-overlay.XXXXXX)"
mounts=()
cleanup() {
  local i
  for ((i = ${#mounts[@]} - 1; i >= 0; i--)); do umount "${mounts[$i]}" 2>/dev/null || true; done
  rm -rf "$work_root"
}
trap cleanup EXIT

mount_tmpfs() {
  mkdir -p "$1"
  mount -t tmpfs -o size=64m tmpfs "$1"
  mounts+=("$1")
}

if [[ "$layout" == same-fs ]]; then
  mount_tmpfs "$work_root/fs"
  top="$work_root/fs/lower-top"
  deep="$work_root/fs/lower-deep"
  upper="$work_root/fs/upper"
  work="$work_root/fs/work"
else
  mount_tmpfs "$work_root/fs-top"
  mount_tmpfs "$work_root/fs-deep"
  mount_tmpfs "$work_root/fs-upper"
  top="$work_root/fs-top/lower"
  deep="$work_root/fs-deep/lower"
  upper="$work_root/fs-upper/upper"
  work="$work_root/fs-upper/work"
fi
merged="$work_root/merged"
mkdir -p "$top/a" "$deep/a" "$upper/a" "$work" "$merged"
printf 'upper-bytes' > "$upper/a/upper_file"

# Deep lower layer.
printf 'lower-deep' > "$deep/a/deep_lower"
for i in $(seq 0 63); do printf 'deep-%s' "$i" > "$deep/a/ident_deep_$i"; done

# Top lower layer.
printf 'lower-existing' > "$top/a/existing"
printf 'lower-copyup' > "$top/a/copyup"
printf 'lower-copyup' > "$top/a/ident_copyup"
printf 'lower-gone' > "$top/a/gone"
mkdir -p "$top/a/gone_dir" "$top/a/opaque" "$top/a/dir"
printf 'lower-inner' > "$top/a/gone_dir/inner"
printf 'lower-old' > "$top/a/opaque/old"
printf 'inner' > "$top/a/dir/inner"
ln -s existing "$top/a/link"
ln -s missing_target "$top/a/dangling"
ln -s ../../escape_target "$top/a/escape_link"
for i in $(seq 0 31); do printf 'lower-race-%s' "$i" > "$top/a/race_lower_$i"; done
for i in $(seq 0 63); do printf 'lower-%s' "$i" > "$top/a/ident_lower_$i"; done

mount -t overlay overlay \
  -o "lowerdir=$top:$deep,upperdir=$upper,workdir=$work,xino=$xino${extra_opts:+,$extra_opts}" "$merged"
mounts+=("$merged")

# Whiteouts and an opaque directory, made through the overlay.
rm "$merged/a/gone"
rm -r "$merged/a/gone_dir"
rm -r "$merged/a/opaque"
mkdir "$merged/a/opaque"
for i in $(seq 0 31); do rm "$merged/a/race_lower_$i"; done

echo "overlayfs-cell: layout=$layout xino=$xino extra=${extra_opts:-none} kernel=$(uname -r)"
grep " $merged " /proc/self/mountinfo | sed "s#$work_root#<scratch>#g" | sed 's/.* - /mount: /'

run_test() {
  local name="$1" out rc=0
  out="$(FSPRIMS_OVERLAY_MERGED="$merged" FSPRIMS_OVERLAY_UPPER="$upper" \
    FSPRIMS_OVERLAY_LOWERS="$top:$deep" \
    "$test_bin" --exact "$name" --test-threads=1 --nocapture 2>&1)" || rc=$?
  printf '%s\n' "$out" | grep -A2 -E 'overlayfs (cell|identity):|panicked|collision' \
    | sed "s#$work_root#<scratch>#g" || true
  return "$rc"
}

create_rc=0
identity_rc=0
run_test overlay_create_exclusive_cell > "$work_root/create.log" || create_rc=$?
cat "$work_root/create.log"
run_test overlay_identity_cell > "$work_root/identity.log" || identity_rc=$?
cat "$work_root/identity.log"

if [[ "$create_rc" != 0 ]] || ! grep -q 'overlayfs cell: create_exclusive passed$' "$work_root/create.log"; then
  echo "overlayfs-cell: FAIL create_exclusive ($layout, xino=$xino, extra=${extra_opts:-none})"
  exit 1
fi
echo "overlayfs-cell: PASS create_exclusive ($layout, xino=$xino, extra=${extra_opts:-none})"
if [[ "$identity_rc" == 0 ]] && grep -q 'overlayfs cell: identity passed$' "$work_root/identity.log"; then
  echo "overlayfs-cell: PASS identity ($layout, xino=$xino, extra=${extra_opts:-none})"
else
  echo "overlayfs-cell: FAIL identity ($layout, xino=$xino, extra=${extra_opts:-none})"
  [[ "$require_identity" == 1 ]] && exit 1
fi
exit 0
