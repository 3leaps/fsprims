# Getting started: Rust

Requires Rust 1.88.0 or later. Add the crate:

```sh
cargo add fsprims-root
```

`fsprims-root` re-exports the shared types (`Profile`, `Error`, `ObjectId`,
`Stat`, `Lookup`) from `fsprims-core`.

## Open a root and read a file

Create a directory with a regular file `sample.bin`, then:

```rust
use fsprims_root::{Profile, Root};

fn main() -> fsprims_root::Result<()> {
    let root = Root::open("/path/to/corpus")?;
    let bytes = root.open_read(Profile::NoLinks, "sample.bin", 1_048_576)?;
    println!("{} bytes", bytes.len());

    let entries = root.read_dir(Profile::NoLinks, "subdir", 1024)?;
    for entry in entries {
        println!("{} ({})", entry.name, entry.kind);
    }
    Ok(())
}
```

`Root::open` refuses a root-leaf symlink, reparse point or special file.
`open_read` resolves `sample.bin` from the held root under `no-links/v0`,
reads at most `1_048_576` bytes, and fails with `bound_exceeded` if the file
is longer. Names are relative to the root and use `/`. Under `no-links/v0`,
`.` and `..` in a name are refused; pass a real child name, or use
`containment/v0` when a `.` start is required.

`read_dir` lists immediate entries without following entry links. The
`max_entries` bound is `0..=131072`.

## Stream a file and re-observe it

`open_regular` returns a held regular-file handle before any byte is read.
The caller owns the byte bound. `lookup` later observes the same name
without following the final component, and reports the parent directory
actually used.

```rust
use fsprims_root::{Profile, Root};
use std::io::Read;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = Root::open("/path/to/corpus")?;
    let opened = root.open_regular(Profile::NoLinks, "sample.bin")?;

    let mut reader = opened.file.bounded_reader(1_048_576);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;

    let later = root.lookup(Profile::NoLinks, "sample.bin")?;
    if later.identity != opened.stat.identity
        || later.parent_identity != opened.parent_identity
    {
        return Err("file or parent directory changed".into());
    }
    Ok(())
}
```

What this comparison does and does not show:

- `opened.stat.identity` and `opened.parent_identity` were recorded at open.
  The parent handle is not retained, so the recorded parent identity does
  not track a later rename or replacement of the parent.
- `later` is an observation at the time of `lookup`. Equal identities are
  `stable_tree` evidence only: they do not show that nothing changed in
  between, and they do not resist a rename racing the lookup itself.
- A matching `mtime` is never evidence that file content is unchanged.
- `bounded_reader` refuses on overflow (`std::io::ErrorKind::FileTooLarge`,
  carrying an fsprims error of kind `bound_exceeded`) rather than
  truncating. Bytes already returned are a prefix. Buffer until the read
  ends without error if the caller needs all-or-nothing.
- On Windows, a directory cannot be renamed while a file under it is open.
  Close the held file before renaming an ancestor.

`read_dir` metadata mode is `Root::read_dir_listing` with
`ReadDirOptions::metadata` set. Each entry then carries no-follow identity,
modification time and, for a regular file, byte length. The listing also
carries the identity of the directory enumerated. An
`expected_directory_identity` is checked against the held directory before
enumeration; a mismatch is `policy_denied` / `identity_mismatch`.

`open_regular`, `lookup` and `read_dir` metadata mode report identities, so
a filesystem type that refuses identity refuses them whole with
`unsupported_capability`.

## Errors

Operations return `fsprims_root::Result<T>`. Branch on `Error::kind()` and,
for `policy_denied`, `Error::reason()`. The detail text is for humans. The
`Display` form never contains a host path or a caller-supplied name.

## Next

- [Guarantees and limits](guarantees-and-limits.md)
- [Upgrading to 0.3](upgrading-to-0.3.md)
- Crate docs: [docs.rs/fsprims-root](https://docs.rs/fsprims-root)
