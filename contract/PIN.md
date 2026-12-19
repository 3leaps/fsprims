# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `25e7ac4f2573db170821634521d848e0eaa3286d` (tag `unreleased`) |
| Family tree `schemas/filesystem-access/v0` | `ea47d6f20f4dbb078c68ca367bc5e371a2eded45` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `ea47d6f20f4dbb078c68ca367bc5e371a2eded45` |
| `docs/standards/filesystem-access.md` | `6b051299c4739ca6ae52e4c31f070b1316dfe537` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2591dbc6d8df815dd75ca420f5fec8172a734f1a` |
| `scripts/test-filesystem-access-controls.py` | `ae380d025b8ef7a5e631956e1d8d713d2ff93f3e` |
| `scripts/filesystem-access-schema-controls.py` | `dcab1bd752c5986fa11770006cbcb2f9a4ac89b2` |
| `scripts/filesystem-access-native-probes.py` | `681445c78e31cea4dba66aa5279de8c24d576032` |

Archive identity, produced by
`git archive 25e7ac4f2573db170821634521d848e0eaa3286d <the paths above, in table order> | shasum -a 256`:

```text
58fa1bf45e5fa4a8610dae6c4de08e0b6ed1fb9cc4982429559b5d1877e813f5
```

`INVENTORY.sha256` lists the SHA-256 of every vendored file.

## Checks

`make contract-check` recomputes the Git object id of every vendored file and
tree from the bytes on disk, compares them with this table, and checks the
inventory. Any drift fails. `make contract-oracle` runs the vendored v0
interpreter (`scripts/test-filesystem-access-controls.py`) against its own
vectors.

## Changing the pin

Move the pin deliberately, in its own change: re-vendor with `git archive`
from the new commit, regenerate the inventory, update this file, and review
the contract diff before any implementation change that depends on it.
