#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# The tagged release source is refused when it carries anything Cargo or rustup
# would act on: toolchain selectors, .cargo configuration, build scripts in
# release crates, symlinks, submodules or manifest paths that leave the crate.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
export PYTHONDONTWRITEBYTECODE=1

# 1. Real repository HEAD passes.
"$fixture_root/scripts/release-source-check.py" HEAD --repo "$fixture_root" >/dev/null

# 2. Synthetic workspace controls.
repo="$fixture_dir/source"
mkdir -p "$repo/crates/fsprims-core/src" "$repo/crates/fsprims-root/src" \
	"$repo/bindings/typescript/fsprims/native/src" "$repo/config/release"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
printf '[workspace]\nmembers = ["crates/fsprims-core", "crates/fsprims-root", "bindings/typescript/fsprims/native"]\n\n[workspace.package]\npublish = false\n' >"$repo/Cargo.toml"
for crate in fsprims-core fsprims-root; do
	printf '[package]\nname = "%s"\npublish = true\nreadme = "README.md"\ninclude = ["src/**"]\n\n[lib]\npath = "src/lib.rs"\n' "$crate" \
		>"$repo/crates/$crate/Cargo.toml"
	printf '// synthetic\n' >"$repo/crates/$crate/src/lib.rs"
	printf 'synthetic\n' >"$repo/crates/$crate/README.md"
done
printf '[package]\nname = "fsprims-ts-napi"\npublish.workspace = true\n\n[lib]\npath = "src/lib.rs"\n' >"$repo/bindings/typescript/fsprims/native/Cargo.toml"
printf '// synthetic\n' >"$repo/bindings/typescript/fsprims/native/src/lib.rs"
printf 'fn main() {}\n' >"$repo/bindings/typescript/fsprims/native/build.rs"
printf 'fsprims-core\nfsprims-root\n' >"$repo/config/release/publishable-crates.txt"
fixture_commit "$repo" base
base="$(git -C "$repo" rev-parse HEAD)"
check() { "$fixture_root/scripts/release-source-check.py" "$(git -C "$repo" rev-parse HEAD)" --repo "$repo"; }
check >/dev/null

# refuse <expected message> : the current HEAD must be refused with that message;
# then the tree is reset to the clean base.
refuse() {
	expect_fail_with "$1" check
	git -C "$repo" reset -q --hard "$base"
}

# Allowlisted unpublished FFI/N-API crates must remain unpublished.
printf '[package]\nname = "fsprims-ts-napi"\npublish = true\n\n[lib]\npath = "src/lib.rs"\n' >"$repo/bindings/typescript/fsprims/native/Cargo.toml"
fixture_commit "$repo" napi-publish-true
refuse 'allowlisted FFI/binding crate must set publish = false'
printf '[package]\nname = "fsprims-ts-napi"\npublish.workspace = true\nbuild = "tools/gen.rs"\n' >"$repo/bindings/typescript/fsprims/native/Cargo.toml"
fixture_commit "$repo" napi-custom-build
refuse 'build script'

# An in-tree path dependency outside crates/ is an implicit workspace member
# and must be refused like an explicit one.
mkdir -p "$repo/libs/extra/src"
printf '[package]\nname = "extra"\npublish = false\n\n[lib]\npath = "src/lib.rs"\n' >"$repo/libs/extra/Cargo.toml"
printf '// synthetic\n' >"$repo/libs/extra/src/lib.rs"
printf '[package]\nname = "fsprims-core"\npublish = true\nreadme = "README.md"\ninclude = ["src/**"]\n\n[lib]\npath = "src/lib.rs"\n\n[dependencies]\nextra = { path = "../../libs/extra" }\n' \
	>"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" implicit-member
refuse 'path must name a crate under crates/'

# The snake_case alias license_file is checked like license-file.
printf '[package]\nname = "fsprims-core"\npublish = true\nreadme = "README.md"\nlicense_file = "../../outside.txt"\ninclude = ["src/**"]\n\n[lib]\npath = "src/lib.rs"\n' \
	>"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" license-file-alias
refuse 'license_file must stay inside the crate'

printf '[toolchain]\nchannel = "nightly"\n' >"$repo/rust-toolchain.toml"
fixture_commit "$repo" toolchain
refuse 'toolchain selector'
printf 'nightly\n' >"$repo/crates/fsprims-core/rust-toolchain"
fixture_commit "$repo" nested-toolchain
refuse 'toolchain selector'
mkdir -p "$repo/crates/fsprims-root/.cargo"
printf '[net]\nretry = 1\n' >"$repo/crates/fsprims-root/.cargo/config.toml"
fixture_commit "$repo" cargo-config
refuse 'Cargo configuration'
printf 'fn main() {}\n' >"$repo/crates/fsprims-core/build.rs"
fixture_commit "$repo" build-rs
refuse 'build script'
mkdir -p "$repo/libs/fsprims-x"
printf 'fn main() {}\n' >"$repo/libs/fsprims-x/build.rs"
fixture_commit "$repo" build-rs-elsewhere
refuse 'build script'
printf '[package]\nname = "fsprims-core"\nbuild = "tools/gen.rs"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" package-build
refuse 'build script'
ln -s "$HOME/.cargo/credentials.toml" "$repo/crates/fsprims-core/notes"
fixture_commit "$repo" symlink
refuse 'symlinks'
printf '[package]\nname = "fsprims-core"\nreadme = "../../../outside.md"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" readme-escape
refuse 'package.readme must stay inside'
printf '[package]\nname = "fsprims-core"\nlicense-file = "/etc/hosts"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" license-absolute
refuse 'package.license-file must stay inside'
printf '[package]\nname = "fsprims-core"\ninclude = ["../../secret"]\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" include-escape
refuse 'package.include entries'
printf '[package]\nname = "fsprims-core"\n\n[lib]\npath = "../../elsewhere/lib.rs"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" lib-escape
refuse '\[lib\] path must stay inside'
printf '[package]\nname = "fsprims-core"\n\n[[bin]]\nname = "x"\npath = "/tmp/x.rs"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" bin-absolute
refuse '\[bin\] path must stay inside'
printf '[workspace]\nmembers = ["crates/fsprims-core", "libs/fsprims-root"]\n' >"$repo/Cargo.toml"
fixture_commit "$repo" member-outside
refuse 'workspace members must be under crates/'
git -C "$repo" mv crates/fsprims-root libs-fsprims-root
fixture_commit "$repo" relocated-crate
refuse 'published crate fsprims-root must be at crates/fsprims-root/Cargo.toml'
printf '[workspace]\nmembers = ["crates/fsprims-core", "crates/fsprims-root"]\n\n[workspace.package]\nreadme = "/home/someone/.cargo/credentials.toml"\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-readme-escape
refuse 'workspace.package.readme must stay inside'
printf '[package]\nname = "fsprims-core"\nreadme.workspace = true\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" inherited-readme
refuse 'package.readme may not be inherited'
printf '[package]\nname = "fsprims-core"\nlicense-file = { workspace = true }\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" inherited-license
refuse 'package.license-file may not be inherited'
printf '[workspace]\nmembers = ["crates/fsprims-core", "crates/fsprims-root"]\n\n[workspace.package]\ninclude = ["../../outside"]\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-include-escape
refuse 'workspace.package.include entries'
printf '[package]\nname = "fsprims-core"\n\n[lib]\nproc-macro = true\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" proc-macro
refuse 'procedural macro'
printf '[package]\nname = "fsprims-core"\n\n[lib]\nproc_macro = true\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" proc-macro-underscore
refuse 'procedural macro'
printf '[package]\nname = "fsprims-core"\n\n[lib]\ncrate-type = ["proc-macro"]\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" crate-type-proc-macro
refuse 'procedural macro'
printf '[package]\nname = "fsprims-core"\n\n[lib]\ncrate_type = ["rlib", "proc-macro"]\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" crate-type-underscore
refuse 'procedural macro'
mkdir -p "$repo/crates/fsprims-root/.CARGO"
printf '[http]\nproxy = "http://127.0.0.1:9"\n' >"$repo/crates/fsprims-root/.CARGO/config.toml"
fixture_commit "$repo" uppercase-cargo-dir
refuse 'Cargo configuration'
printf 'nightly\n' >"$repo/Rust-Toolchain.TOML"
fixture_commit "$repo" mixed-case-toolchain
refuse 'toolchain selector'
printf 'fn main() {}\n' >"$repo/crates/fsprims-core/BUILD.RS"
fixture_commit "$repo" uppercase-build
refuse 'build script'
# A second tracked path differing only in case (built in the index, since a
# case-insensitive host cannot hold both in one working tree).
blob="$(printf '[package]\nname = "x"\n' | git -C "$repo" hash-object -w --stdin)"
git -C "$repo" update-index --add --cacheinfo "100644,$blob,crates/fsprims-core/cargo.toml"
git -C "$repo" commit -qm lowercase-manifest
refuse 'collides with'
# Dependencies: crates.io or a crate in this tree only.
core='[package]\nname = "fsprims-core"\n'
dep() {
	printf "$core"'\n[%s]\n%s\n' "$1" "$2" >"$repo/crates/fsprims-core/Cargo.toml"
	fixture_commit "$repo" "dep-$1"
	refuse "$3"
}
dep dependencies 'evil = { git = "https://example.invalid/evil.git" }' 'dependencies.evil uses git'
dep dependencies 'evil = { path = "/tmp/evil" }' 'dependencies.evil path must stay inside'
dep dependencies 'evil = { path = "../../../outside" }' 'path must stay inside the tree'
dep dependencies 'evil = { path = "../not-a-crate" }' 'path must name a crate in the tree'
dep dependencies 'evil = { version = "1", registry = "other" }' 'dependencies.evil uses registry'
dep dev-dependencies 'evil = { git = "https://example.invalid/evil.git", rev = "abc" }' 'dev-dependencies.evil uses git'
dep build-dependencies 'evil = { path = "C:/evil" }' 'build-dependencies.evil path must stay inside'
dep 'target.x86_64-unknown-linux-gnu.dependencies' 'evil = { git = "https://example.invalid/evil.git" }' 'target.x86_64-unknown-linux-gnu.dependencies.evil uses git'
dep 'patch.crates-io' 'serde = { path = "../serde" }' '\[patch\] is not allowed'
dep replace '"serde:1.0.0" = { path = "../serde" }' '\[replace\] is not allowed'
printf '[workspace]\nmembers = ["crates/fsprims-core", "crates/fsprims-root"]\n\n[workspace.dependencies]\nevil = { git = "https://example.invalid/evil.git" }\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-git
refuse 'workspace.dependencies.evil uses git'
printf '[package]\nname = "fsprims-core"\nworkspace = "../../elsewhere"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" package-workspace
refuse 'package.workspace is not allowed'
# A path dependency on a sibling crate in the tree is fine.
printf "$core"'\n[dependencies]\nfsprims-root = { path = "../fsprims-root", version = "1" }\nserde = "1"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" sibling-path
check >/dev/null
git -C "$repo" reset -q --hard "$base"
# crate-type as a string is a procedural macro too.
printf '[package]\nname = "fsprims-core"\n\n[lib]\ncrate-type = "proc-macro"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" crate-type-string
refuse 'procedural macro'
# The legacy [project] alias is refused, whatever it carries.
printf '[project]\nname = "fsprims-core"\nbuild = "payload.rs"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" legacy-project
refuse 'legacy \[project\] table'
printf '[project]\nname = "fsprims-core"\nworkspace = "/elsewhere"\nreadme = "/etc/hosts"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" legacy-project-paths
refuse 'legacy \[project\] table'
git -C "$repo" update-index --add --cacheinfo "160000,$base,vendor/sub"
git -C "$repo" commit -qm submodule
refuse 'submodules'
check >/dev/null

# A checkout whose bytes differ from the tagged blobs (an ident attribute and a
# smudge filter) is refused; a faithful checkout passes. Windows drive paths in
# manifests are not "inside the crate".
tree="$fixture_dir/checkout"
git -C "$repo" worktree add -q --detach "$tree" "$base"
"$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree" >/dev/null
printf '$Id$\n' >>"$tree/crates/fsprims-core/README.md"
expect_fail_with 'checked-out bytes differ from the tagged blobs: crates/fsprims-core/README.md' \
	"$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree"
git -C "$repo" worktree remove --force "$tree"
printf '*.md filter=synthetic\n' >"$repo/.gitattributes"
fixture_commit "$repo" attributes
attributed="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" config filter.synthetic.smudge "sed s/synthetic/rewritten/"
git -C "$repo" worktree add -q --detach "$tree" "$attributed"
grep -q rewritten "$tree/crates/fsprims-core/README.md"
expect_fail_with 'checked-out bytes differ from the tagged blobs' \
	"$fixture_root/scripts/release-source-check.py" "$attributed" --repo "$repo" --worktree "$tree"
git -C "$repo" worktree remove --force "$tree"
git -C "$repo" config --unset filter.synthetic.smudge
git -C "$repo" reset -q --hard "$base"
printf '[package]\nname = "fsprims-core"\nreadme = "C:/elsewhere/secret.md"\n' >"$repo/crates/fsprims-core/Cargo.toml"
fixture_commit "$repo" drive-path
refuse 'package.readme must stay inside'

echo '[ok] release source check controls passed'
