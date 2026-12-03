#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Pinned build-input controls with stub npm and objdump (no network): a
# registry tarball is used only when its sha512 matches the committed
# integrity, and a Linux addon is refused when it imports a glibc symbol
# version above the published floor.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
root="$fixture_root"
stub="$fixture_dir/bin"
mkdir -p "$stub"
# npm pack <spec>: writes $STUB_TGZ_NAME with $STUB_TGZ_BODY into the cwd.
cat >"$stub/npm" <<'SH'
#!/usr/bin/env bash
[[ "$1" == pack ]] || exit 9
printf '%s' "$STUB_TGZ_BODY" >"$STUB_TGZ_NAME"
[[ -z "${STUB_EXTRA:-}" ]] || printf x >"$STUB_EXTRA"
SH
# objdump -T <file>: prints the lines in $STUB_SYMS.
cat >"$stub/objdump" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$STUB_SYMS"
SH
chmod +x "$stub/npm" "$stub/objdump"
export PATH="$stub:$PATH"
integrity() { printf 'sha512-%s' "$(printf '%s' "$1" | openssl dgst -sha512 -binary | openssl base64 -A)"; }

export STUB_TGZ_NAME=pkg-1.0.0.tgz STUB_TGZ_BODY=payload
good="$(integrity payload)"
out="$("$root/scripts/npm-pinned-tarball.sh" pkg@1.0.0 "$good" "$fixture_dir/ok")"
[[ "$out" == "$fixture_dir/ok/pkg-1.0.0.tgz" && "$(cat "$out")" == payload ]]
# A tarball whose digest differs from the pin is refused.
expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@1.0.0 "$(integrity other)" "$fixture_dir/bad"
grep -q 'integrity mismatch' "$fixture_dir/last.out"
# A range, tag or malformed integrity is refused before any fetch.
expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@latest "$good" "$fixture_dir/tag"
expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@^1.0.0 "$good" "$fixture_dir/range"
expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@1.0.0 sha256-abc "$fixture_dir/algo"
# An existing destination or a second file is refused.
expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@1.0.0 "$good" "$fixture_dir/ok"
STUB_EXTRA=extra.tgz expect_fail "$root/scripts/npm-pinned-tarball.sh" pkg@1.0.0 "$good" "$fixture_dir/two"
grep -q 'exactly one tarball' "$fixture_dir/last.out"
# The committed pins are exact package@version with sha512 integrity.
while read -r spec value; do
	[[ "$spec" =~ ^(@[a-z0-9._-]+/)?[a-z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+$ && "$value" =~ ^sha512-[A-Za-z0-9+/]{86}==$ ]] || {
		echo "error: malformed pin: $spec $value" >&2
		exit 1
	}
done < <(awk '!/^#/ && NF==2 {print $1, $2} !/^#/ && NF==4 {print $3, $4}' "$root/config/release/npm-cli.txt" "$root/config/release/napi-cross-toolchain.txt")

# glibc ceiling.
addon="$fixture_dir/fsprims.linux-x64-gnu.node"
printf 'elf' >"$addon"
sym() { printf '0000 DF *UND* 0000 GLIBC_%s memcpy\n' "$@"; }
STUB_SYMS="$(sym 2.2.5 2.14 2.17 2.3.4)" "$root/scripts/glibc-ceiling.sh" "$addon" 2.17 >/dev/null
STUB_SYMS="$(sym 2.2.5 2.17 2.28)" expect_fail "$root/scripts/glibc-ceiling.sh" "$addon" 2.17
grep -q 'needs glibc 2.28' "$fixture_dir/last.out"
# 2.9 is older than 2.17: the comparison is numeric, not lexical.
STUB_SYMS="$(sym 2.9 2.17)" "$root/scripts/glibc-ceiling.sh" "$addon" 2.17 >/dev/null
STUB_SYMS="$(sym 2.2.5 2.9)" "$root/scripts/glibc-ceiling.sh" "$addon" 2.17 >/dev/null
STUB_SYMS="$(sym 2.17 2.9 2.18)" expect_fail "$root/scripts/glibc-ceiling.sh" "$addon" 2.17
STUB_SYMS="$(sym 2.17.1)" expect_fail "$root/scripts/glibc-ceiling.sh" "$addon" 2.17
STUB_SYMS='no versions here' expect_fail "$root/scripts/glibc-ceiling.sh" "$addon" 2.17
echo '[ok] pinned build-input controls'
