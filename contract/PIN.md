# Contract pin: filesystem-access/v0

fsprims implements `contract: filesystem-access/v0`. The contract is pinned by
immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `3b4afd76c0720f8fadcdf1d71fa57f89fb14900d` (tag `v0.2.23`) |
| Family tree `schemas/filesystem-access/v0` | `1ec0d9ab1a6da4f3b893a41a29f92b9d014f598e` |
| Status | proposed / experimental (crucible ADR-0020) |

## Vendored set

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/filesystem-access/v0/` | tree `1ec0d9ab1a6da4f3b893a41a29f92b9d014f598e` |
| `docs/standards/filesystem-access.md` | `2d1a3483fa368c18bb0ca4c9c98f664c2e72f494` |
| `docs/decisions/ADR-0020-filesystem-access-contract.md` | `2fe02a22932cc4b6fdecfc609e48a49a91132aa3` |
| `scripts/test-filesystem-access-controls.py` | `3dd65b93e7adec19fd64031a4a3fd16f11c54586` |
| `scripts/filesystem-access-schema-controls.py` | `1ea5d8bbcce7478086936d3161122e3d6a8a9ed5` |
| `scripts/filesystem-access-native-probes.py` | `43a1c88a953e520e71b185ae649d8b7e7f70b8f7` |

Archive identity, produced by
`git archive 3b4afd76c0720f8fadcdf1d71fa57f89fb14900d <the paths above, in table order> | shasum -a 256`:

```text
58dac4032637cc22d8185d385e0ace145b2acb9b5ce55c30c382a19000a557af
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
