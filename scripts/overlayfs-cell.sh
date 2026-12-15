#!/usr/bin/env bash
# Native overlayfs cell: mount a prepared overlay and run the overlayfs tests
# against it. Linux only; needs root (mount). Usage:
#
#   scripts/overlayfs-cell.sh --test-bin <overlayfs_cell test binary> \
#       [--layout same-fs|split-fs] [--xino auto|on|off] [--extra-opts OPTS] \
#       [--require-identity]
#
# --extra-opts appends overlay mount options (e.g. index=on,metacopy=on,
# redirect_dir=on). The result line reports the requested options and the
# effective xino, index, redirect_dir and metacopy read back from the mount
# (or the module default when the mount does not show one). A requested
# xino=on|off or feature=on that is not in effect is listed as unqualified:
# the run is not evidence for it. xino=auto is evidence for whatever it
# resolved to.
#
# same-fs:  both lower layers, upper and work on one tmpfs.
# split-fs: each lower layer and the upper/work pair on its own tmpfs.
#
# The walk and create_exclusive cells must pass. The identity cell is an
# observation: uniqueness (no two live objects across layers or after copy-up
# share an identity) and copy-up stability (a copied-up file keeps its
# identity) are reported separately. --require-identity fails the run unless the identity
# cell ran, uniqueness passed and copy-up kept identity.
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
mkdir -p "$top/a/opaque" "$top/a/dir"
printf 'inner' > "$top/a/dir/inner"
# One whiteout file, whiteout directory and opaque-hidden name per profile.
for tag in c n; do
  printf 'lower-gone-%s' "$tag" > "$top/a/gone_$tag"
  mkdir -p "$top/a/gone_dir_$tag"
  printf 'lower-inner-%s' "$tag" > "$top/a/gone_dir_$tag/inner"
  printf 'lower-old-%s' "$tag" > "$top/a/opaque/old_$tag"
done
ln -s existing "$top/a/link"
ln -s missing_target "$top/a/dangling"
ln -s ../../escape_target "$top/a/escape_link"
for i in $(seq 0 31); do printf 'lower-race-%s' "$i" > "$top/a/race_lower_$i"; done
# A directory merged from the top lower layer and the upper layer (walk).
mkdir -p "$top/a/walk_merged/sub"
printf 'lower-entry' > "$top/a/walk_merged/lower_entry"
printf 'lower-gone' > "$top/a/walk_merged/gone"
printf 'lower-deep' > "$top/a/walk_merged/sub/deep"
for i in $(seq 0 63); do printf 'lower-%s' "$i" > "$top/a/ident_lower_$i"; done

mount -t overlay overlay \
  -o "lowerdir=$top:$deep,upperdir=$upper,workdir=$work,xino=$xino${extra_opts:+,$extra_opts}" "$merged"
mounts+=("$merged")

# Whiteouts and an opaque directory, made through the overlay.
for tag in c n; do
  rm "$merged/a/gone_$tag"
  rm -r "$merged/a/gone_dir_$tag"
done
rm -r "$merged/a/opaque"
mkdir "$merged/a/opaque"
for i in $(seq 0 31); do rm "$merged/a/race_lower_$i"; done
printf 'upper-entry' > "$merged/a/walk_merged/upper_entry"
rm "$merged/a/walk_merged/gone"

# Effective features of this mount (our own mount, in our namespace).
super_opts="$(grep " $merged " /proc/self/mountinfo | sed 's/.* - overlay [^ ]* //')"
effective() {
  local key="$1" param="$2" v
  v="$(tr ',' '\n' <<<"$super_opts" | sed -n "s/^$key=//p" | head -1)"
  if [[ -n "$v" ]]; then
    echo "$v"
  elif [[ -r "/sys/module/overlay/parameters/$param" ]]; then
    echo "default:$(cat "/sys/module/overlay/parameters/$param")"
  else
    echo "default:unknown"
  fi
}
eff_xino="$(effective xino xino_auto)"
eff_index="$(effective index index)"
eff_redirect="$(effective redirect_dir redirect_dir)"
eff_metacopy="$(effective metacopy metacopy)"
unqualified=()
[[ "$xino" == auto || "$eff_xino" == "$xino" ]] || unqualified+=("xino=$xino")
for kv in ${extra_opts//,/ }; do
  case "$kv" in
    index=on) [[ "$eff_index" == on ]] || unqualified+=("$kv") ;;
    redirect_dir=on) [[ "$eff_redirect" == on ]] || unqualified+=("$kv") ;;
    metacopy=on) [[ "$eff_metacopy" == on ]] || unqualified+=("$kv") ;;
  esac
done
label="$layout; requested xino=$xino extra=${extra_opts:-none}; effective xino=$eff_xino index=$eff_index redirect_dir=$eff_redirect metacopy=$eff_metacopy"
if [[ ${#unqualified[@]} -gt 0 ]]; then
  label="$label; UNQUALIFIED ${unqualified[*]}"
fi

echo "overlayfs-cell: kernel=$(uname -r)"
echo "overlayfs-cell: mount options: $(sed "s#$work_root#<scratch>#g" <<<"$super_opts")"

run_test() {
  local name="$1" out rc=0
  out="$(FSPRIMS_OVERLAY_MERGED="$merged" FSPRIMS_OVERLAY_UPPER="$upper" \
    FSPRIMS_OVERLAY_LOWERS="$top:$deep" \
    "$test_bin" --exact "$name" --test-threads=1 --nocapture 2>&1)" || rc=$?
  printf '%s\n' "$out" | grep -A2 -E 'overlayfs (cell|identity):|panicked' \
    | sed "s#$work_root#<scratch>#g" || true
  return "$rc"
}

walk_rc=0
create_rc=0
identity_rc=0
# walk first: the create cell reuses the whited-out names.
run_test overlay_walk_cell > "$work_root/walk.log" || walk_rc=$?
cat "$work_root/walk.log"
run_test overlay_create_exclusive_cell > "$work_root/create.log" || create_rc=$?
cat "$work_root/create.log"
run_test overlay_identity_cell > "$work_root/identity.log" || identity_rc=$?
cat "$work_root/identity.log"

if [[ "$walk_rc" != 0 ]] || ! grep -q 'overlayfs cell: walk passed$' "$work_root/walk.log"; then
  echo "overlayfs-cell: FAIL walk ($label)"
  exit 1
fi
echo "overlayfs-cell: PASS walk ($label)"

if [[ "$create_rc" != 0 ]] || ! grep -q 'overlayfs cell: create_exclusive passed$' "$work_root/create.log"; then
  echo "overlayfs-cell: FAIL create_exclusive ($label)"
  exit 1
fi
echo "overlayfs-cell: PASS create_exclusive ($label)"

if [[ "$identity_rc" != 0 ]] || ! grep -q 'overlayfs cell: identity observed$' "$work_root/identity.log"; then
  echo "overlayfs-cell: identity NOT RUN ($label)"
  [[ "$require_identity" == 1 ]] && exit 1
  exit 0
fi
uniqueness=FAIL
grep -q 'overlayfs identity: uniqueness passed$' "$work_root/identity.log" && uniqueness=PASS
stability=CHANGED
grep -q 'overlayfs identity: stability kept$' "$work_root/identity.log" && stability=KEPT
echo "overlayfs-cell: identity uniqueness $uniqueness, copy-up stability $stability ($label)"
if [[ "$require_identity" == 1 && ( "$uniqueness" != PASS || "$stability" != KEPT ) ]]; then
  exit 1
fi
exit 0
