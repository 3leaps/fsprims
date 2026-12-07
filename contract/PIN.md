# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `74a23d73ff5502be9cac7dc446bf32cffd14d59a` (tag `v0.2.19`) |
| Family tree `schemas/filesystem-access/v0` | `ef2a94939c47ef29a021a8735c4872ce4574b1ae` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `ef2a94939c47ef29a021a8735c4872ce4574b1ae` |
| `docs/standards/filesystem-access.md` | `3bdad9b925463dd6c2cf820693a1b18225e7fdf1` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2fe02a22932cc4b6fdecfc609e48a49a91132aa3` |
| `scripts/test-filesystem-access-controls.py` | `f28d39e7676e1a4d72b7b07ce3d2b4b53bda75ad` |
| `scripts/filesystem-access-schema-controls.py` | `fbbe26de954e30b0e177efad6469365db47bb207` |
| `scripts/filesystem-access-native-probes.py` | `43a1c88a953e520e71b185ae649d8b7e7f70b8f7` |

Archive identity, produced by
`git archive 74a23d73ff5502be9cac7dc446bf32cffd14d59a <the paths above, in table order> | shasum -a 256`:

```text
a37740f0c4b1f68c41e0946383d370b80b2c216dcfa48310346af03231efe067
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
