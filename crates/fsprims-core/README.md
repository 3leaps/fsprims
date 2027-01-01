# fsprims-core

Shared vocabulary for [fsprims](https://github.com/3leaps/fsprims): the policy
profile identifiers (`containment/v0`, `no-links/v0`), operations, closed error
categories and policy reasons, portable relative name and link-target admission
(`F1`/`F3`), observed directory entries and their optional metadata, walk
entries, held-handle metadata (`Stat`, including modification time), lookup
results, object identities (`F6`), and capability reporting (`F7`) defined by
the `filesystem-access/v0` contract.

This crate contains no filesystem code and forbids `unsafe`. The rooted
filesystem operations live in
[`fsprims-root`](https://crates.io/crates/fsprims-root).

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
