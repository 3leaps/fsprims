# fsprims-core

Shared vocabulary for [fsprims](https://github.com/3leaps/fsprims): the policy
profile identifiers (`containment/v0`, `no-links/v0`), the error kinds every
operation reports, and the capability report a held root describes itself
with.

This crate contains no filesystem code and no `unsafe`. The operations live in
[`fsprims-root`](https://crates.io/crates/fsprims-root).

**Status:** pre-release (0.0.x). The API will change before 0.1.0.

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
