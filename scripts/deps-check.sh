#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# fsprims is a leaf: it imports no other prim and no rsfulmen, and when a
# root Go module is present, it uses the standard library and golang.org/x/sys
# only, without cgo.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "${root}"
fail=0

# No dependency of any kind (normal, dev, build, target-specific) on another
# *prims crate or on rsfulmen, by package name, in any workspace manifest.
# Every Cargo.toml in the tree, at any depth, so a manifest cannot dodge the
# check by sitting outside an expected layout.
manifests=()
while IFS= read -r -d '' manifest; do
  manifests+=("${manifest#./}")
done < <(find . \( -path ./target -o -path ./.git -o -name node_modules \) -prune -o -name Cargo.toml -type f -print0 | sort -z)
if ! python3 -I - ${manifests[@]+"${manifests[@]}"} <<'PY'
import re, sys, tomllib
forbidden = re.compile(r"^(?:[a-z0-9_-]*prims|rsfulmen)(?:[-_][a-z0-9_-]*)?$")
KEYS = ("dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies")
bad = []
def tables(doc):
    for key in KEYS:
        yield key, doc.get(key, {})
    for target, spec in doc.get("target", {}).items():
        for key in KEYS:
            yield f"target.{target}.{key}", spec.get(key, {})
for path in sys.argv[1:]:
    doc = tomllib.load(open(path, "rb"))
    sources = list(tables(doc)) + [(f"workspace.{k}", v) for k, v in tables(doc.get("workspace", {}))]
    for table, deps in sources:
        for alias, spec in deps.items():
            name = spec.get("package", alias) if isinstance(spec, dict) else alias
            name = name.lower()
            if forbidden.match(name) and not name.startswith("fsprims-") and name != "fsprims":
                bad.append(f"{path}: [{table}] {alias}")
for line in bad:
    print(line)
sys.exit(1 if bad else 0)
PY
then
  echo "deps-check: an fsprims crate depends on another prim or on rsfulmen" >&2
  fail=1
fi
# The resolved graph (every edge kind). Failing to read it fails the check.
shopt -s nullglob
meta_manifests=(Cargo.toml)
shopt -u nullglob
for manifest in ${meta_manifests[@]+"${meta_manifests[@]}"}; do
  if ! metadata="$(cargo metadata --manifest-path "${manifest}" --locked --format-version 1 2>/dev/null)"; then
    echo "deps-check: cargo metadata failed; the dependency graph was not checked" >&2
    fail=1
  elif ! printf '%s' "$metadata" | python3 -I -c '
import json, re, sys
forbidden = re.compile(r"^(?:[a-z0-9_-]*prims|rsfulmen)(?:[-_][a-z0-9_-]*)?$")
names = {p["name"].lower() for p in json.load(sys.stdin)["packages"]}
bad = sorted(n for n in names if forbidden.match(n) and not n.startswith("fsprims-") and n != "fsprims")
print("\n".join(bad))
sys.exit(1 if bad else 0)'; then
    echo "deps-check: a prim or rsfulmen appears in the resolved dependency graph, or the graph could not be read" >&2
    fail=1
  fi
done

if [[ -f go.mod ]]; then
  # The only permitted requirement is golang.org/x/sys; no replace directives.
  if grep -nE '^[[:space:]]*replace\b' go.mod; then
    echo "deps-check: go.mod must have no replace directives" >&2
    fail=1
  fi
  if ! required="$(env GOWORK=off GOFLAGS=-mod=readonly go list -m -f '{{if not .Main}}{{.Path}}{{end}}' all 2>&1)"; then
    echo "deps-check: go list -m failed; the Go module requirements could not be read" >&2
    printf '%s\n' "$required" | head -5 >&2
    fail=1
  elif [ -n "$(printf '%s\n' "$required" | grep -vx 'golang.org/x/sys' | grep -v '^$' || true)" ]; then
    echo "deps-check: go.mod requires a module other than golang.org/x/sys" >&2
    printf '%s\n' "$required" | grep -vx 'golang.org/x/sys' | grep -v '^$' | head -5 >&2
    fail=1
  fi
  for forbidden_path in go.work vendor; do
    if [[ -e "${forbidden_path}" ]]; then
      echo "deps-check: ${forbidden_path} must not exist in the Go module" >&2
      fail=1
    fi
  done
  own='github.com/3leaps/fsprims(/[A-Za-z0-9_./-]*)?'
  xsys='golang.org/x/sys(/[A-Za-z0-9_./-]*)?'
  own_line="^(${own}(\.test)?( \[${own}\.test\])?|${xsys})$"
  for platform in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64 windows/arm64; do
    for cgo in 0 1; do
      cell="GOOS=${platform%/*} GOARCH=${platform#*/} CGO_ENABLED=${cgo}"
      if ! go_deps="$(env GOWORK=off GOFLAGS=-mod=readonly GOOS="${platform%/*}" GOARCH="${platform#*/}" CGO_ENABLED="${cgo}" \
        go list -deps -test -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... 2>&1)"; then
        echo "deps-check: go list failed under ${cell}; the Go dependency graph could not be read" >&2
        printf '%s\n' "$go_deps" | head -5 >&2
        fail=1
      elif [ -n "$(printf '%s\n' "$go_deps" | grep -Ev "${own_line}" | grep -v '^$' || true)" ]; then
        echo "deps-check: the Go module imports a package outside the standard library and golang.org/x/sys under ${cell}" >&2
        printf '%s\n' "$go_deps" | grep -Ev "${own_line}" | grep -v '^$' | head -5 >&2
        fail=1
      fi
      if ! cgo_files="$(env GOWORK=off GOFLAGS=-mod=readonly GOOS="${platform%/*}" GOARCH="${platform#*/}" CGO_ENABLED="${cgo}" \
        go list -test -f '{{if .CgoFiles}}{{.ImportPath}}: {{join .CgoFiles " "}}{{end}}' ./... 2>&1)"; then
        echo "deps-check: go list failed under ${cell}; cgo use could not be checked" >&2
        printf '%s\n' "$cgo_files" | head -5 >&2
        fail=1
      elif [ -n "$(printf '%s' "$cgo_files" | tr -d '[:space:]')" ]; then
        echo "deps-check: the Go module uses cgo (import \"C\") under ${cell}" >&2
        printf '%s\n' "$cgo_files" | grep -v '^$' | head -5 >&2
        fail=1
      fi
    done
  done
  # The per-cell scan above sees only files selected by default build tags. A
  # file behind a custom tag (e.g. `//go:build custom && cgo`) would escape it,
  # so scan every Go source file independently of build constraints: refuse
  # `import "C"` and any build constraint that requires cgo.
  while IFS= read -r -d '' gofile; do
    if awk '
      { sub(/\/\/.*$/, "") }
      /^[[:space:]]*import[[:space:]]*\(/ { inblock = 1; next }
      inblock && /^[[:space:]]*\)/ { inblock = 0; next }
      inblock && /^[[:space:]]*([A-Za-z_.][A-Za-z0-9_]*[[:space:]]+)?"C"[[:space:]]*$/ { found = 1 }
      /^[[:space:]]*import[[:space:]]+([A-Za-z_.][A-Za-z0-9_]*[[:space:]]+)?"C"/ { found = 1 }
      END { exit found ? 0 : 1 }
    ' "${gofile}"; then
      echo "deps-check: ${gofile#./} imports \"C\" (cgo is refused under every build tag)" >&2
      fail=1
    fi
    if awk '
      /^\/\/(go:build|[[:space:]]*\+build)/ {
        line = $0
        gsub(/![[:space:]]*cgo/, "", line)
        if (line ~ /(^|[^A-Za-z0-9_])cgo([^A-Za-z0-9_]|$)/) found = 1
      }
      END { exit found ? 0 : 1 }
    ' "${gofile}"; then
      echo "deps-check: ${gofile#./} has a build constraint that requires cgo" >&2
      fail=1
    fi
  done < <(find . -name '*.go' -not -path './target/*' -not -path './.git/*' -not -path '*/node_modules/*' -print0)
fi
exit "${fail}"
