# Release Checklist

How a maintainer cuts a fsprims release. A release is one signed annotated
tag, `vX.Y.Z`, at a commit of `main`. It releases the Rust crates
(`fsprims-core`, then `fsprims-root`), the root Go module (by tag only), and
the npm packages (five platform packages, then `@3leaps/fsprims`) together.
The signing material and the trust rules are in
[docs/security/README.md](docs/security/README.md).

Signing, tagging, publishing and registry uploads are maintainer steps on the
maintainer's machine. CI holds no signing, release or registry authority; the
npm publication runs in a dispatched workflow with OIDC Trusted Publishing
behind a required-reviewer environment.

## Prerequisites

- `gpg`, `minisign`, `gh`, `jq`, `python3` (3.11 or newer), Node 22 with `npm`,
  `cargo` with the workspace MSRV toolchain, and Go.
- decernor 0.1.8 or newer as a regular file at an absolute path.
- limensafe and the maintainer's catalog, which the pre-tag gate requires for
  the public-surface scan (it never runs in CI).
- The ceremony environment (outside this repository):

  ```bash
  export FSPRIMS_RELEASE_TAG="vX.Y.Z"                  # explicit; never derived
  export FSPRIMS_TAG_MESSAGE_DIR="/path/outside/the/repository/$FSPRIMS_RELEASE_TAG"
  export FSPRIMS_DECERNOR_BIN=/absolute/path/to/decernor
  export FSPRIMS_TAGGER_NAME='3 Leaps Infosec Team'    # config/release/tagger-identity.txt
  export FSPRIMS_TAGGER_EMAIL=infosec@3leaps.net
  export FSPRIMS_PGP_KEY_ID='<signing subkey>!'        # config/release/signing-subkey.txt
  export FSPRIMS_GPG_HOMEDIR=/path/outside/the/repository
  export FSPRIMS_GPG_SIGNING_FINGERPRINT='<primary>'   # approved primary, from a trusted channel
  export FSPRIMS_MINISIGN_KEY=/path/to/minisign/secret/key
  export FSPRIMS_RELEASE_ANCHOR_FILE=/path/outside/the/repository/anchor
  export FSPRIMS_CARGO_TOKEN_FILE=/path/outside/the/repository/token
  export LIMENSAFE_CATALOG_PATH=/path/outside/the/repository/catalog
  ```

  A bare `RELEASE_TAG` is refused by `make`.

## 0. First adoption only

### Public pins

The pins are committed (`docs/security/release-signing-keys.asc`,
`docs/security/fsprims-minisign.pub`, `config/release/signing-subkey.txt`,
`keys/expected-fingerprints.{txt,ndjson}`), copied from the 3 Leaps org
release keys.

- [ ] `make release-validate-pin`. The anchors must match the org's published
  release fingerprints; a mismatch is a stop.
- [ ] To re-derive them for a key change instead: with `FSPRIMS_GPG_HOMEDIR`,
  `FSPRIMS_PGP_KEY_ID` and `FSPRIMS_MINISIGN_PUB_EXPORT` loaded,
  `make release-export-pin` (refuses to overwrite), commit, then
  `make release-insert-anchors` and commit the anchors.

### GitHub and registries

- [ ] GitHub Environment `publish-npm`: required reviewer is the maintainer
  only, administrators cannot bypass, deployments allowed only for tags
  matching `v*`.
- [ ] Repository ruleset `Tag Publish Protection`, active on `refs/tags/v*`,
  restricting creation, update, deletion and non-fast-forward, with only the
  organization-admin bypass.
- [ ] Immutable releases enabled on the repository.
- [ ] The repository may use the organization's arm64 runners
  (`ubuntu-latest-arm64-s`, `windows-latest-arm64-s`).
- [ ] crates.io: `fsprims-core` and `fsprims-root` are owned by the 3 Leaps
  maintainers (a first publication creates them; add the org team as owner
  afterwards).
- [ ] npm: the six packages are created by the first publication below, then
  each gets an OIDC Trusted Publisher (`registry-publish.yml`, environment
  `publish-npm`).

`make release-github-preflight` checks the first three items read-only.

## Changing a workflow

Every file under `.github/workflows/` is pinned by digest in
`config/release/release-workflow.sha256`. Every workflow must declare
top-level `permissions: contents: read`, and no job may grant more except the
environment-gated `publish-npm` job in `.github/workflows/registry-publish.yml`,
which adds `id-token: write` inside the `publish-npm` environment. (Any
workflow can be edited into one that runs on a tag, so all of them are
pinned.) Editing one fails `make check` and `make release-preflight` until the
pin is updated, and tag verification checks the pin in the tagged commit.

- [ ] Edit the workflow and update its line in the pin file in the same
  change (`shasum -a 256 <file>`).
- [ ] Have the change reviewed as a trust-file change: the pin moving is the
  signal that CI or release behavior changed.

## 1. Release pack

- [ ] All in-scope PRs merged; on `main`, clean, in sync with `origin/main`.
- [ ] `VERSION`, the `Cargo.toml` workspace version and dependency versions,
  and `bindings/typescript/fsprims/package.json` set to `X.Y.Z`
  (`make version-check`; `make npm-config-check`).
- [ ] `CHANGELOG.md`: move `[Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, and
  advance the links by hand: `[Unreleased]: .../compare/vX.Y.Z...HEAD` and
  `[X.Y.Z]: .../compare/vPREV...vX.Y.Z` (the first release links to its tag).
  Every `## [x.y.z]` heading needs its footer definition.
- [ ] `docs/releases/vX.Y.Z.md`: the cut notes, starting with `# vX.Y.Z`. They
  record the contract pin from `contract/PIN.md` (the crucible tag and the
  `schemas/filesystem-access/v0` tree), the profile status, the supported
  capability profiles, and the graded cells. `RELEASE_NOTES.md` carries the
  same entry.
- [ ] Merge the release pack with an exact squash message whose body ends with
  the standard attribution footer, then check it: `git log -1 --format=%B`.
- [ ] `make release-preflight` on the merged `main`: clean tree, on `main`,
  equal to `origin/main`, no Cargo registry credential readable,
  `make release-github-preflight`, the release source inert for Cargo
  (checked before anything compiles), `make check`, `make release-tooling-test`,
  `make release-check`, the required public-surface scan, and notes and
  changelog present with the contract pin recorded.
- [ ] Main CI is green on this exact commit. Preflight alone is not enough.

## 2. Tag

- [ ] `make release-prepare-tag-message`. It creates the message file in
  `FSPRIMS_TAG_MESSAGE_DIR` and never overwrites. Complete it: subject
  `Release X.Y.Z`, the release text, and the attribution footer.
- [ ] `make release-validate-pin`.
- [ ] `make release-tag`: the tag, signed by the committed subkey, local only,
  at `HEAD`, which must equal `origin/main`.
- [ ] `make release-verify-tag`: message bytes, tagger, target, and the
  signature against the pin committed in the tagged commit.
- [ ] `make release-push-tag`: one push, then the remote object is
  re-verified; prints the tag object and the commit as
  `FSPRIMS_EXPECTED_TAG_OBJECT=` and `FSPRIMS_EXPECTED_COMMIT=` lines.
- [ ] `make release-verify-remote-tag`: the tag verifies against the committed
  pin and the approved primary, and GitHub reports it verified.
- [ ] Record the ceremony identity once, outside the repository, and keep
  `FSPRIMS_RELEASE_ANCHOR_FILE` set for every later step (download refuses
  to run without it):
  `FSPRIMS_EXPECTED_TAG_OBJECT=<vX.Y.Z object> FSPRIMS_EXPECTED_COMMIT=<commit> make release-record-anchor`.

## 3. Release workflow

- [ ] The tag-triggered `Release` workflow is green: the tag verified against
  the committed pin, the committed anchors checked by the pinned decernor, the
  source inert, the Node-API addon built on the five claimed cells
  (`linux-x64-gnu`, `linux-arm64-gnu`, `darwin-arm64`, `win32-x64-msvc`,
  `win32-arm64-msvc`), the six npm packages packed, and on each cell the root
  package and that cell's platform package installed from their tarballs,
  smoke-tested and graded against the conformance claim,
  the Go module built and tested with cgo disabled, the `fsprims-core` package
  verified, and the source archive, the SBOM, the npm packages and the release
  identity uploaded as workflow artifacts. `make release-download` rebuilds
  the source archive from the verified commit and refuses one that differs.
- [ ] Record in `docs/releases/vX.Y.Z.md` (in a follow-up commit after the
  release) the runner group and the runner image version from the job logs of
  the two arm64 cells, which have no versioned runner label. The image version
  is the `Version` line after `Image:`, not the Runner Image Provisioner
  version.

## 4. GitHub release (draft, then publish)

Run from the trusted operator checkout on `main`; release steps read the tagged
commit as inert git objects and never run its scripts.

- [ ] `make release`: clean, download the exact successful workflow run,
  stage notes and public material from the tagged commit, checksum, create the
  draft, sign both manifests, verify and upload. The release stays a draft.
  The download uses the one successful tag-push run at the anchored commit;
  when there are several, it lists them and `FSPRIMS_RELEASE_RUN_ID` selects
  one.
  (In a two-step ceremony, run `make release-stage` first, inspect
  `dist/release/SHA256SUMS`, and then run `make release-sign`,
  `make release-upload` and `make release-publish` without re-running
  `make release-clean`.)
  - Expected assets: `3leaps-fsprims-{linux-x64-gnu,linux-arm64-gnu,darwin-arm64,win32-x64-msvc,win32-arm64-msvc}-X.Y.Z.tgz`,
    `3leaps-fsprims-X.Y.Z.tgz`, `fsprims-X.Y.Z-src.tar.gz`,
    `sbom-X.Y.Z.cdx.json`, `LICENSE-MIT`, `LICENSE-APACHE`,
    `release-notes-vX.Y.Z.md`, `expected-fingerprints.{txt,ndjson}`,
    `fsprims-minisign.pub`, `fsprims-release-signing-key.asc`, `SHA256SUMS`,
    `SHA512SUMS` and their `.minisig` and `.asc` signatures. Both signatures on
    both manifests are required; the OpenPGP signatures must be made by the
    committed signing subkey.
- [ ] `make release-publish`: re-verifies the local set, compares the draft's
  bytes with it, and promotes the draft.

## 5. crates.io

The publication steps never compile release code. Credential-free CI
compiles and verifies each crate's package and records its SHA-256; the
maintainer packages without compiling, must reproduce that archive byte for
byte, and uploads through `scripts/release-cargo-provider.py`, a Cargo
credential provider that releases the token only for that crate, version and
checksum. Crates go one at a time, in `make release-crates-list` order
(`fsprims-core`, then `fsprims-root`), each verified against the registry with
its predecessor already published.

- [ ] The token is in a file outside the repository
  (`FSPRIMS_CARGO_TOKEN_FILE`), scoped to publishing these crates. A first
  publication uses a short-lived token for new crates, revoked afterwards.
  `CARGO_REGISTRY_TOKEN` must not be set.
- [ ] `make release-crates-clean` so no `dist/crates/*.identity.json` from an
  earlier release remains.

For each crate in order (`CRATE=fsprims-core`, then `CRATE=fsprims-root`):

- [ ] Its CI verification is green: for `fsprims-core`, the `crate-check`
  job of the tag workflow; for `fsprims-root`, the `Crate verification`
  workflow, dispatched on the release tag only after `fsprims-core` is on
  crates.io (`gh workflow run crates-verify.yml --ref vX.Y.Z -f
  crate=fsprims-root`).
- [ ] `make release-crates-fetch CRATE=$CRATE`: downloads the package and its
  record from the exact successful run at the anchored commit and checks the
  record names the tag object, the commit, that run and attempt, and the
  archive digest. When there is more than one successful run, it lists them
  and `FSPRIMS_CRATE_RUN_ID` selects one.
- [ ] `make release-crate-dry-run CRATE=$CRATE`: the local package (no
  compile) equals the CI-verified archive; nothing is uploaded.
- [ ] `make release-crate-publish CRATE=$CRATE`: after a typed confirmation,
  uploads through the release provider, waits for the index entry, and checks
  both the index checksum and the downloaded published archive against the
  verified digest. A crate already on the index is refused.

## 6. npm

npm receives the exact signed tarballs from the published GitHub release;
nothing is rebuilt. Packages go in `config/release/npm-packages.txt` order:
the five platform packages, then `@3leaps/fsprims`, whose
`optionalDependencies` name them at the same version.

### Standard release (OIDC Trusted Publishing via `registry-publish.yml`)

- [ ] Stage and verify in dry-run mode on the release tag:
  `gh workflow run registry-publish.yml --ref vX.Y.Z -f tag=vX.Y.Z -f dry_run=true`.
  The `verify` job restores and verifies `vX.Y.Z` against the committed pin,
  downloads the published (non-draft) GitHub release, verifies both minisign
  and OpenPGP subkey signatures on `SHA256SUMS` and `SHA512SUMS`, and checks
  every asset digest and each tarball's npm metadata.
- [ ] Dispatch the real publication and approve the `publish-npm` environment
  deployment:
  `gh workflow run registry-publish.yml --ref vX.Y.Z -f tag=vX.Y.Z -f dry_run=false`.
  `publish-npm` re-verifies every tarball against the verified manifests,
  publishes each with provenance (a package version already on npm with the
  signed bytes is skipped; one with other bytes is refused), and runs
  `scripts/release-verify-registries.py --expect-provenance`, which checks
  `dist.integrity`, `dist.shasum` and the Sigstore provenance of every package.
- [ ] Verify locally from the maintainer checkout:
  `FSPRIMS_RELEASE_TAG=vX.Y.Z make release-stage-published release-verify-registries`.

### First publication only (before the packages exist on npm)

npm Trusted Publishing can only be configured on an existing package, so the
first release is published by hand from the verified release:

- [ ] `make release-stage-published`: downloads the published GitHub release
  into `dist/published` and verifies that the release is non-draft at the
  tagged commit, its public keys and anchors match the tagged commit, both
  manifests verify under minisign and the committed OpenPGP subkey, every
  asset checksum matches, and every tarball carries its package name, version
  `X.Y.Z` and this repository.
- [ ] Publish each tarball in order, authenticating with web-authn when
  prompted (no long-lived npm token). Pass the tarball, not a directory, so npm
  does not repack it:

  ```bash
  for p in linux-x64-gnu linux-arm64-gnu darwin-arm64 win32-x64-msvc win32-arm64-msvc; do
    npm publish "dist/published/3leaps-fsprims-$p-X.Y.Z.tgz" --access public
  done
  npm publish dist/published/3leaps-fsprims-X.Y.Z.tgz --access public
  ```

- [ ] Register OIDC Trusted Publishing for each of the six packages
  (`npm trust` needs `npm >= 11.15.0`):
  `npm trust github <package> --file registry-publish.yml --repo 3leaps/fsprims --env publish-npm --allow-publish -y`
- [ ] `scripts/release-verify-registries.sh --bootstrap-no-provenance`:
  re-verifies the signatures and checksums in `dist/published`, polls npm
  (with bounded retry for scan propagation), and checks that every package
  serves the exact `dist.integrity` and `dist.shasum` of its verified tarball.
  `--bootstrap-no-provenance` is used only for this manual first upload;
  later releases publish through `registry-publish.yml` and require
  provenance, the default.

## 7. After the release

- [ ] `go list -m github.com/3leaps/fsprims@vX.Y.Z` resolves.
- [ ] `npm install @3leaps/fsprims@X.Y.Z` in a fresh project on a claimed cell
  resolves its platform package and performs a contained read.
- [ ] Someone other than the publisher verifies the published release: the
  tag, the anchors, the manifests and every digest (`FSPRIMS_RELEASE_TAG=vX.Y.Z
  make release-stage-published release-verify-registries`).

## Porting notes

- The npm package list (`config/release/npm-packages.txt`) is the single
  source for staging, the release inventory, publication order and registry
  verification; `napi.targets` in `package.json` must name the same platforms
  in the same order (`make npm-config-check`). Adding a platform is a change to
  both, the `napi-prebuild` and `npm-smoke` matrices in `release.yml`, and the
  workflow pin.
- `package.json` never commits `optionalDependencies`: `scripts/npm-pack.sh`
  injects them into a staged copy, so a development install never resolves
  unpublished platform packages.
- `build.rs` is refused across the tree except for the unpublished N-API
  binding crate (`scripts/release-source-check.py`).
