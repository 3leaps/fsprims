# fsprims-root

Typed local filesystem operations relative to a held root, with explicit link
and containment policy enforced at the operation, part of
[fsprims](https://github.com/3leaps/fsprims).

Implements the `filesystem-access/v0` operations under the `containment/v0`
and `no-links/v0` profiles across Unix (`rustix` handle-relative `openat` / `fstat` / `statx`) and
Windows (`windows-sys` `NtCreateFile` with `FILE_OPEN_REPARSE_POINT` and
`FSCTL_GET_REPARSE_POINT`). `SUPPORTED_PROFILES` lists the enforced profiles;
the `no_xdev` request capability is refused with `unsupported_capability`.
Operations:

- `Root::open` / `Root::open_with`: trusted root acquisition (`open_root`);
- `Root::open_read` / `Root::open_read_with`: bounded regular-file read (`open_read`);
- `Root::open_regular` / `Root::open_regular_with`: a held regular-file handle
  returned before any byte is read (`open_regular`); the caller owns the byte
  bound (`HeldFile::bounded_reader`);
- `Root::lookup` / `Root::lookup_with`: no-follow observation of a final
  component, with the parent identity actually used (`lookup`);
- `Root::create_exclusive` / `Root::create_exclusive_with`: exclusive regular-file creation (`create_exclusive`);
- `Root::read_dir` / `Root::read_dir_with` / `Root::read_dir_listing`: bounded
  non-recursive directory listing, with optional per-entry metadata and an
  expected-directory identity check (`read_dir`);
- `Root::walk` / `Root::walk_with`: bounded tree enumeration that descends from held directory handles and never through a link (`walk`);
- `Root::stat`, `HeldFile::stat`, and `same_object`: held-handle metadata and raw object-identity comparison (`stat`, `same_object`). `stat` reports kind, identity, modification time and, for a regular file, byte length.

Every graded cell meets the `stable_tree` adversary only. See the repository
[README](https://github.com/3leaps/fsprims) and
[getting started](https://github.com/3leaps/fsprims/blob/main/docs/getting-started-rust.md).

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
