# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `99455888b69f6cb2f645029f4d8e4a7cd9b353e5` (tag `v0.2.11`) |
| Family tree `schemas/filesystem-access/v0` | `afb63003f5016e0aa9d57c7c1085d26494c8f005` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `afb63003f5016e0aa9d57c7c1085d26494c8f005` |
| `docs/standards/filesystem-access.md` | `2f57f5b377dd70ed883a350a67d7b97d86de4d8d` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2fe02a22932cc4b6fdecfc609e48a49a91132aa3` |
| `scripts/test-filesystem-access-controls.py` | `bdd7a98a13b5662858f93796ae2dfef5b115bffa` |
| `scripts/filesystem-access-schema-controls.py` | `19bc2e203abeed8a071b741f0e39bbb96932f6ee` |
| `scripts/filesystem-access-native-probes.py` | `179d4b16c81dc5412da9886539874e93f46e4c4c` |

Archive identity, produced by
`git archive 99455888b69f6cb2f645029f4d8e4a7cd9b353e5 <the paths above, in table order> | shasum -a 256`:

```text
98c45adbac7016867099949618b631134850453a02a2607f96c3a148162840d1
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
