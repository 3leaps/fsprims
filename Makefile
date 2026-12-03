# fsprims: typed filesystem operations relative to a held root
# (Rust operating tree; pure-Go twin planned)
#
# `make check` is everything CI runs on one Linux host.

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
PYTHON ?= python3
REF ?= HEAD
GO_FILES = $$(find . -name '*.go' -not -path './target/*' -not -path '*/node_modules/*')

.DEFAULT_GOAL := help
.PHONY: all help check precommit fmt fmt-check lint test test-rust test-go go-check \
        build clean deny deps-check contract-check contract-oracle claims-check release-source-check version version-check

all: check

help: ## Show available targets
	@awk 'BEGIN{FS=":.*## "} /^[a-z][a-z0-9-]*:.*## /{printf "  %-22s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check: fmt-check lint test contract-check contract-oracle claims-check deps-check deny go-check version-check ## Everything CI runs on one host
	@echo "[ok] check"

precommit: fmt-check lint ## Fast pre-commit gate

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

test-go: ## Go tests (planned tree; builds the scaffold)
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
	  "bindings/typescript/fsprims/package.json": json.load(open("bindings/typescript/fsprims/package.json"))["version"]}; \
	bad = [f"{k}: {s} != {v}" for k, s in sites.items() if s != v]; \
	print("\n".join(bad)) if bad else print(f"[ok] version {v}"); \
	sys.exit(1 if bad else 0)'
