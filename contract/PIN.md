# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `b7211b82ff1fe22b89321eb1926424948a0ec310` (tag `unreleased`) |
| Family tree `schemas/filesystem-access/v0` | `ea47d6f20f4dbb078c68ca367bc5e371a2eded45` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `ea47d6f20f4dbb078c68ca367bc5e371a2eded45` |
| `docs/standards/filesystem-access.md` | `ee84bbd5d8d6c5b532f29c168f61a3790d8d34c5` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2591dbc6d8df815dd75ca420f5fec8172a734f1a` |
| `scripts/test-filesystem-access-controls.py` | `ae380d025b8ef7a5e631956e1d8d713d2ff93f3e` |
| `scripts/filesystem-access-schema-controls.py` | `ed5f6d89ad719bbac5a603346b268227c408ca8e` |
| `scripts/filesystem-access-native-probes.py` | `681445c78e31cea4dba66aa5279de8c24d576032` |

Archive identity, produced by
`git archive b7211b82ff1fe22b89321eb1926424948a0ec310 <the paths above, in table order> | shasum -a 256`:

```text
52f17511bc9fc2d6aa0f4aa9e14bd475e37bd40cf267ce8bd3df0b55865d15b1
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
