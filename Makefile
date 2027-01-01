# fsprims: typed filesystem operations relative to a held root
# (Rust operating tree; pure-Go twin planned)
#
# `make check` is everything CI runs on one Linux host.

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
PYTHON ?= python3
REF ?= HEAD
GO_FILES = $$(find . -name '*.go' -not -path './target/*' -not -path '*/node_modules/*')
VERSION := $(shell tr -d ' \t\r\n' < VERSION)

.DEFAULT_GOAL := help
.PHONY: all help check precommit prepush pr-final surface-scan fmt fmt-check lint test test-rust test-go go-check \
        build clean deny deps-check contract-check contract-oracle claims-check release-source-check version version-check \
        workflow-pin npm-config-check
.PHONY: release-tooling-test release-check release-github-preflight release-preflight release-prepare-tag-message
.PHONY: release-tag release-push-tag release-verify-tag release-verify-remote-tag release-record-anchor
.PHONY: release-export-pin release-validate-pin release-insert-anchors release-crates-list release-tag-source-check
.PHONY: release-crates-fetch release-crate-dry-run release-crate-publish release-crates-clean release-clean
.PHONY: release-download release-notes release-checksums release-create-draft release-stage release-sign
.PHONY: release-verify release-upload release-publish release release-stage-published release-verify-registries

all: check

help: ## Show available targets
	@awk 'BEGIN{FS=":.*## "} /^[a-z][a-z0-9-]*:.*## /{printf "  %-28s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check: fmt-check lint test api-rust api-go contract-check contract-oracle claims-check deps-check deny go-check version-check workflow-pin npm-config-check surface-scan ## Everything CI runs on one host
	@echo "[ok] check"

.PHONY: api-check api-rust api-go api-typescript
api-check: api-rust api-go api-typescript ## Compare all public APIs (requires binding npm ci)

api-rust: ## Compare both Rust crates with their API baseline
	@$(PYTHON) -I -B scripts/api/check.py rust

api-go: ## Compare the Go root package with its API baseline
	@$(PYTHON) -I -B scripts/api/check.py go

api-typescript: ## Compare package declarations and compile the TypeScript consumer
	@$(PYTHON) -I -B scripts/api/check.py typescript

precommit: fmt-check lint ## Fast pre-commit gate

prepush: check ## Pre-push gate (the surface scan is skipped without a catalog)
	@echo "[ok] prepush"

# Before opening or updating a PR: everything CI runs, plus the maintainer's
# public-surface scan, which is required here, including the PR title and body
# in the file named by FSPRIMS_SURFACE_PR_TEXT.
pr-final: check ## Before opening or updating a PR: check plus the required surface scan
	@FSPRIMS_SURFACE_SCAN_REQUIRED=1 PYTHON=$(PYTHON) scripts/surface-scan.sh
	@echo "[ok] pr-final"

# The public-surface scan uses limensafe with a maintainer catalog named by
# LIMENSAFE_CATALOG_PATH, outside this repository. Without it the scan reports
# a skip, so `make check` passes in CI and on hosts without a catalog.
surface-scan: ## Public-surface scan (tree, commit messages, PR text, branch) when LIMENSAFE_CATALOG_PATH is set
	@PYTHON=$(PYTHON) scripts/surface-scan.sh

fmt: ## Format Rust and Go sources
	cargo fmt --all
	gofmt -w $(GO_FILES)

fmt-check: ## Fail if Rust or Go sources are not formatted
	cargo fmt --all --check
	@out="$$(gofmt -l $(GO_FILES))"; \
	  if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

lint: ## Clippy with warnings denied
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: test-rust test-go ## Run all tests

test-rust: ## Rust tests (the operating tree)
	cargo test --workspace --locked

test-go: ## Go tests (pure-Go twin)
	CGO_ENABLED=0 GOWORK=off go test ./...

go-check: ## Go tree builds and vets with cgo disabled
	CGO_ENABLED=0 GOWORK=off go build ./...
	CGO_ENABLED=0 GOWORK=off go vet ./...

build: ## Build both trees
	cargo build --workspace --locked
	CGO_ENABLED=0 GOWORK=off go build ./...

clean: ## Remove build output
	cargo clean

deny: ## cargo-deny: licences, sources, bans, advisories
	cargo deny check

deps-check: ## Leaf guard: no other prim or rsfulmen; Go uses stdlib and x/sys only
	@scripts/deps-check.sh
	@echo "[ok] deps-check"

contract-check: ## Vendored contract matches contract/PIN.md
	@$(PYTHON) -I -B scripts/contract-check.py

contract-oracle: ## Vendored filesystem-access/v0 interpreter passes its own vectors
	@cd contract/crucible && $(PYTHON) -I -B scripts/test-filesystem-access-controls.py > /dev/null
	@echo "[ok] contract-oracle"

claims-check: ## conformance/ claim grades and fsprims vectors hold under the vendored interpreter
	@$(PYTHON) -I -B scripts/claims-check.py

# The workflow checker reads the workflows with the Python standard library
# only (scripts/release-workflow-pin.py); config/release/release-workflow.sha256
# pins every workflow's digest, so a workflow change updates the pin with it.
workflow-pin: ## Every workflow matches its reviewed digest and is read-only
	@$(PYTHON) -B -E scripts/release-workflow-pin.py check

npm-config-check: ## package.json is publishable and its napi targets match config/release/npm-packages.txt
	@$(PYTHON) -I -B scripts/npm-config-check.py

# Reads a commit with git plumbing only (default REF=HEAD), so it needs at
# least one commit. Its controls build synthetic repositories in a temp dir.
release-source-check: ## Refuse toolchain selectors, .cargo, build scripts and escaping paths in REF
	@$(PYTHON) -I -B scripts/release-source-check.py $(REF)
	@scripts/release-source-check.test.sh

version: ## Print the version
	@cat VERSION

version-check: ## Every version site matches VERSION
	@$(PYTHON) -I -B -c 'import json, sys, tomllib; \
	v = open("VERSION").read().strip(); \
	ws = tomllib.load(open("Cargo.toml", "rb"))["workspace"]; \
	sites = {"Cargo.toml [workspace.package]": ws["package"]["version"], \
	  "Cargo.toml fsprims-core dependency": ws["dependencies"]["fsprims-core"]["version"], \
	  "Cargo.toml fsprims-root dependency": ws["dependencies"]["fsprims-root"]["version"], \
	  "bindings/typescript/fsprims/package.json": json.load(open("bindings/typescript/fsprims/package.json"))["version"], \
	  "bindings/typescript/fsprims/package-lock.json": json.load(open("bindings/typescript/fsprims/package-lock.json"))["version"], \
	  "bindings/typescript/fsprims/package-lock.json packages[\"\"]": json.load(open("bindings/typescript/fsprims/package-lock.json"))["packages"][""]["version"]}; \
	bad = [f"{k}: {s} != {v}" for k, s in sites.items() if s != v]; \
	print("\n".join(bad)) if bad else print(f"[ok] version {v}"); \
	sys.exit(1 if bad else 0)'

# -----------------------------------------------------------------------------
# Release
# -----------------------------------------------------------------------------
#
# A release is one signed annotated tag, vX.Y.Z, at a commit of main. It
# releases the Rust crates (fsprims-core, then fsprims-root), the root Go
# module (by tag only), and the npm packages (the platform packages, then
# @3leaps/fsprims). The tag is an explicit input (FSPRIMS_RELEASE_TAG); it is
# never derived from VERSION, git describe or the branch, and a bare
# RELEASE_TAG from any origin is refused so it cannot stand in for it.
#
# Maintainer inputs (local environment; never in this tree):
#   FSPRIMS_RELEASE_TAG             vX.Y.Z
#   FSPRIMS_TAG_MESSAGE_DIR         per-release message directory ending in the tag
#   FSPRIMS_DECERNOR_BIN            absolute path to decernor >= 0.1.8 (no fallback)
#   FSPRIMS_TAGGER_NAME/EMAIL       the committed tagger identity
#   FSPRIMS_PGP_KEY_ID              the committed signing subkey followed by !
#   FSPRIMS_GPG_HOMEDIR             external GPG home
#   FSPRIMS_GPG_SIGNING_FINGERPRINT the approved primary fingerprint
#   FSPRIMS_MINISIGN_KEY            minisign secret key locator (signing only)
#   FSPRIMS_RELEASE_ANCHOR_FILE     external ceremony anchor record
#
# The public pins are committed (docs/security, keys/, config/release) and
# every verify and staging step reads them from the tagged commit.
# CI holds no signing, release or registry authority.

# Release stages must not overlap under `make -j`.
.NOTPARALLEL:

ifneq ($(origin RELEASE_TAG),undefined)
$(error RELEASE_TAG is not accepted; set FSPRIMS_RELEASE_TAG=vX.Y.Z)
endif
REQUIRE_RELEASE_TAG = @if [ -z "$(FSPRIMS_RELEASE_TAG)" ]; then \
	echo "error: FSPRIMS_RELEASE_TAG=vX.Y.Z is required"; exit 1; fi

DIST_RELEASE := dist/release
DIST_PUBLISHED := dist/published
DIST_CRATES := dist/crates
# Per-cut notes file for the version in the tree (preflight only; not a tag).
NOTES_NAME := v$(strip $(VERSION))

release-tooling-test: ## Synthetic release-tooling controls (no operator keys or credentials)
	scripts/release-tooling-test.sh

release-check: version-check npm-config-check ## Package the published crates locally (does not publish)
	scripts/check-packages.sh

release-github-preflight: ## Verify the GitHub OIDC environment, Tag Publish Protection ruleset and immutable releases
	scripts/release-github-preflight.sh

release-preflight: ## Pre-tag gate on a clean main synced with origin
	@source scripts/release-decernor.sh && resolve_release_decernor && echo "[ok] checker $$RELEASE_DECERNOR_BIN"
	@test -z "$$(git status --porcelain)" || { echo "error: working tree not clean"; git status --short; exit 1; }
	@# The gate builds and tests the tree; no registry credential may be readable by that code.
	@for f in "$${CARGO_HOME:-$$HOME/.cargo}/credentials.toml" "$${CARGO_HOME:-$$HOME/.cargo}/credentials"; do \
		test ! -e "$$f" || { echo "error: $$f exists; the release token lives only in FSPRIMS_CARGO_TOKEN_FILE"; exit 1; }; \
	done
	@test -z "$${CARGO_REGISTRY_TOKEN+x}$${CARGO_REGISTRIES_CRATES_IO_TOKEN+x}" || { echo "error: unset CARGO_REGISTRY_TOKEN"; exit 1; }
	@test "$$(git symbolic-ref --quiet --short HEAD)" = main || { echo "error: release from main"; exit 1; }
	git fetch --quiet origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "error: HEAD differs from origin/main"; exit 1; }
	scripts/release-github-preflight.sh
	@# The source to be tagged must be inert for Cargo before anything builds it.
	$(PYTHON) -I scripts/release-source-check.py HEAD
	$(MAKE) check release-tooling-test release-check
	FSPRIMS_SURFACE_SCAN_REQUIRED=1 FSPRIMS_SURFACE_SCOPE=release PYTHON=$(PYTHON) scripts/surface-scan.sh
	@test -f "docs/releases/$(NOTES_NAME).md" || { echo "error: docs/releases/$(NOTES_NAME).md is required"; exit 1; }
	@# The cut notes record the contract pin from contract/PIN.md: the crucible tag and the family tree.
	@tag="$$(sed -n 's/^| Commit | `[0-9a-f]\{40\}` (tag `\(v[0-9.]*\)`) |$$/\1/p' contract/PIN.md)"; \
	tree="$$(sed -n 's/^| Family tree `schemas\/filesystem-access\/v0` | `\([0-9a-f]\{40\}\)` |$$/\1/p' contract/PIN.md)"; \
	test -n "$$tag" && test -n "$$tree" || { echo "error: contract/PIN.md has no crucible tag or family tree row"; exit 1; }; \
	grep -qF "$$tag" "docs/releases/$(NOTES_NAME).md" || { echo "error: release notes must record the contract pin crucible $$tag"; exit 1; }; \
	grep -qF "$$tree" "docs/releases/$(NOTES_NAME).md" || { echo "error: release notes must record the schema tree $$tree"; exit 1; }
	@grep -Eq '^## \[$(VERSION)\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$$' CHANGELOG.md || { echo "error: CHANGELOG.md needs a dated heading: ## [$(VERSION)] - YYYY-MM-DD"; exit 1; }
	@! grep -n 'TODO' "docs/releases/$(NOTES_NAME).md" RELEASE_NOTES.md CHANGELOG.md || { echo "error: release notes and changelog must not contain TODO"; exit 1; }
	@grep -q '^\[$(VERSION)\]: ' CHANGELOG.md || { echo "error: CHANGELOG.md has no [$(VERSION)] link"; exit 1; }
	@echo "[ok] release preflight; next: make release-prepare-tag-message"

release-prepare-tag-message: ## Prepare the tag annotation message (outside the repo)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh prepare-message

release-tag: ## Create the release tag, signed and local only
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh local-tag

release-push-tag: ## Push the verified release tag, then verify it
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh remote-push

release-verify-tag: ## Verify the local release tag against the committed pin
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-tag.sh

release-verify-remote-tag: ## Verify the pushed release tag against the committed pin and GitHub
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-published-tag.sh

release-record-anchor: ## Record the approved tag object and commit (no overwrite)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-record-anchor.sh

release-export-pin: ## One time: write the public pins for review (refuses overwrite)
	scripts/release-export-pin.sh

release-validate-pin: ## Validate the committed public pins and anchors
	scripts/release-validate-pin.sh

release-insert-anchors: ## Derive the fingerprint anchors with decernor (refuses overwrite)
	scripts/release-insert-anchors.sh

release-crates-list: ## List the published crates in registry order
	@$(PYTHON) scripts/release-crates.py list

release-tag-source-check: ## The tagged release source is inert for Cargo (git plumbing only)
	$(REQUIRE_RELEASE_TAG)
	@commit="$$(git rev-parse --verify --quiet "refs/tags/$(FSPRIMS_RELEASE_TAG)^{commit}")" || { echo "error: $(FSPRIMS_RELEASE_TAG) is absent"; exit 1; }; \
	$(PYTHON) -I scripts/release-source-check.py "$$commit"

release-crates-fetch: ## Fetch one crate's CI package verification (CRATE=name)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	scripts/release-crates-fetch.sh "$(FSPRIMS_RELEASE_TAG)" "$(CRATE)" "$(DIST_CRATES)"

release-crate-dry-run: ## Match the local package to the CI-verified archive (CRATE=name; no upload)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	FSPRIMS_CRATE_RECORDS="$(abspath $(DIST_CRATES))" scripts/release-crate-publish.sh "$(CRATE)"

release-crate-publish: ## Publish one crate through the release credential provider (CRATE=name; maintainer)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	FSPRIMS_CRATE_RECORDS="$(abspath $(DIST_CRATES))" scripts/release-crate-publish.sh --publish "$(CRATE)"

release-crates-clean: ## Remove dist/crates
	rm -rf "$(DIST_CRATES)"

release-clean: release-crates-clean ## Remove dist/release, dist/published, their anchors, and dist/crates
	rm -rf "$(DIST_RELEASE)" "$(DIST_RELEASE).anchor" "$(DIST_PUBLISHED)" "$(DIST_PUBLISHED).anchor"

release-download: ## Fetch the exact successful tag-workflow artifacts
	$(REQUIRE_RELEASE_TAG)
	scripts/release-fetch-ci-artifacts.sh "$(FSPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-notes: ## Stage cut notes and public material from the tagged commit
	$(REQUIRE_RELEASE_TAG)
	scripts/release-stage-public.sh "$(DIST_RELEASE)"

release-checksums: ## Generate SHA256SUMS and SHA512SUMS
	$(REQUIRE_RELEASE_TAG)
	scripts/generate-checksums.sh "$(DIST_RELEASE)" "$(FSPRIMS_RELEASE_TAG)"

release-create-draft: ## Create the draft release from the checksummed set
	$(REQUIRE_RELEASE_TAG)
	scripts/release-create-draft.sh "$(FSPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-stage: ## Clean -> download -> stage -> checksums -> draft (unsigned; inspect before signing)
	$(REQUIRE_RELEASE_TAG)
	$(MAKE) release-clean
	$(MAKE) release-download
	$(MAKE) release-notes
	$(MAKE) release-checksums
	$(MAKE) release-create-draft
	@echo "[ok] unsigned draft staged in $(DIST_RELEASE); inspect SHA256SUMS, then run: make release-sign release-upload release-publish"

release-sign: ## Sign both checksum manifests with minisign and OpenPGP
	$(REQUIRE_RELEASE_TAG)
	scripts/sign-release-assets.sh "$(FSPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-verify: ## Verify checksums, staged public material and signatures
	$(REQUIRE_RELEASE_TAG)
	scripts/verify-checksums.sh "$(DIST_RELEASE)"
	scripts/verify-staged-public.sh "$(DIST_RELEASE)"
	scripts/verify-signatures.sh "$(DIST_RELEASE)"

release-upload: release-verify ## Upload the signed set to the draft
	scripts/upload-release-assets.sh "$(FSPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-publish: ## Promote the verified draft (maintainer)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-publish.sh "$(DIST_RELEASE)"

release: ## Clean -> download -> stage -> checksums -> draft -> sign -> upload
	$(REQUIRE_RELEASE_TAG)
	$(MAKE) release-stage
	$(MAKE) release-sign
	$(MAKE) release-upload
	@echo "[ok] signed draft staged; make release-publish promotes it"

release-stage-published: ## Download and verify the published GitHub release into dist/published
	$(REQUIRE_RELEASE_TAG)
	rm -rf "$(DIST_PUBLISHED)" "$(DIST_PUBLISHED).anchor"
	scripts/release-stage-published.sh "$(FSPRIMS_RELEASE_TAG)" "$(DIST_PUBLISHED)"

release-verify-registries: ## Verify npm serves the exact signed bytes of every package in dist/published
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-registries.sh "$(DIST_PUBLISHED)"
