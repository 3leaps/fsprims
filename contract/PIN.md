# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `704f335a38a844921659cf24badfa02cd656a36d` (tag `unreleased`) |
| Family tree `schemas/filesystem-access/v0` | `eeebc4e9af719daa029a940f51a66dfb143b0d9b` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `eeebc4e9af719daa029a940f51a66dfb143b0d9b` |
| `docs/standards/filesystem-access.md` | `2a4461db02100056409d6c1ee44833e1e15e8cd8` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2591dbc6d8df815dd75ca420f5fec8172a734f1a` |
| `scripts/test-filesystem-access-controls.py` | `ac999e1139753a2e0095eccba8fa569c010e0fb2` |
| `scripts/filesystem-access-schema-controls.py` | `62cbf8ebc4dfb3a5900008be42a3d3ebecd8ba4b` |
| `scripts/filesystem-access-native-probes.py` | `681445c78e31cea4dba66aa5279de8c24d576032` |

Archive identity, produced by
`git archive 704f335a38a844921659cf24badfa02cd656a36d <the paths above, in table order> | shasum -a 256`:

```text
7d798fee0af4a5f56eaac1c47d80dbc7dcadc060c06fa4128f26efc950168778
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
