# Getting started: Go

Requires Go 1.26 or later. The module is pure Go (`CGO_ENABLED=0`).

```sh
go get github.com/3leaps/fsprims@v0.3.0
```

Import `github.com/3leaps/fsprims/root`. Both profiles are graded in Go only
on the cells listed in the [README](../README.md). On any other OS the
portable `os.Root` engine refuses `walk`, `open_regular`, `lookup` and
identity-bearing `read_dir` with `unsupported_capability`, and does not
apply the filesystem-type policy.

## Open a root and read a file

```go
package main

import (
	"fmt"
	"log"

	"github.com/3leaps/fsprims/root"
)

func main() {
	r, err := root.OpenRoot("/path/to/corpus")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	data, err := r.OpenRead(root.ProfileNoLinks, "sample.bin", 1<<20)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d bytes\n", len(data))

	entries, err := r.ReadDir(root.ProfileNoLinks, "subdir", 1024)
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range entries {
		fmt.Printf("%s (%s)\n", entry.Name, entry.Kind)
	}
}
```

`OpenRoot` refuses a root-leaf symlink, reparse point or special file.
`OpenRead` resolves `sample.bin` from the held root under `no-links/v0`,
reads at most `1<<20` bytes, and fails with `bound_exceeded` if the file is
longer. Close the `Root` when finished. Names are relative to the root and
use `/`. Under `no-links/v0`, `.` and `..` in a name are refused.

`ReadDir` lists immediate entries without following entry links. The
`maxEntries` bound is `0..=131072`.

The `*Error` second result is an `error`. Branch on `Kind` and, for
`policy_denied`, `Reason`. A filesystem-type refusal also names the type in
`Error.Filesystem()`. Root methods return `*Error`; `io.ReadAll` returns
`error`, so the streaming example below keeps a separate `readErr`.

## Stream a file and re-observe it

```go
package main

import (
	"fmt"
	"io"
	"log"

	"github.com/3leaps/fsprims/root"
)

func main() {
	r, err := root.OpenRoot("/path/to/corpus")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	held, st, err := r.OpenRegular(root.ProfileNoLinks, "sample.bin")
	if err != nil {
		log.Fatal(err)
	}
	defer held.Close()

	body, readErr := io.ReadAll(held.BoundedReader(1 << 20))
	if readErr != nil {
		log.Fatal(readErr)
	}
	fmt.Printf("%d bytes\n", len(body))

	later, err := r.Lookup(root.ProfileNoLinks, "sample.bin")
	if err != nil {
		log.Fatal(err)
	}
	parent, ok := held.ParentIdentity()
	if !ok || later.Identity != st.Identity || later.ParentIdentity != parent {
		log.Fatal("file or parent directory changed")
	}
}
```

What this comparison does and does not show:

- `st.Identity` and `ParentIdentity` were recorded at open. The parent
  handle is not retained, so the recorded parent identity does not track a
  later rename or replacement of the parent. Recheck with `Lookup`.
- `later` is an observation at the time of `Lookup`. Equal identities are
  `stable_tree` evidence only: they do not show that nothing changed in
  between, and they do not resist a rename racing the lookup itself.
- A matching `Mtime` is never evidence that file content is unchanged.
- `BoundedReader` refuses on overflow with `ErrBoundExceeded` rather than
  truncating, and never reports `io.EOF` for a stream longer than the
  bound. Bytes already returned are a prefix. Buffer until the read ends
  without error if the caller needs all-or-nothing.
- `ObjectId` is a comparable struct: `==` is the identity comparison.
- On Windows, a directory cannot be renamed while a file under it is open.
  Close the held file before renaming an ancestor.

`read_dir` metadata mode is `ReadDirListing` with `ReadDirOptions.Metadata`
set. Each entry then carries no-follow identity, modification time and, for
a regular file, byte length. The listing also carries the identity of the
directory enumerated. `ExpectedDirectoryIdentity` is checked against the
held directory before enumeration; a mismatch is `policy_denied` /
`identity_mismatch`.

`OpenRegular`, `Lookup` and `ReadDirListing` with metadata or an expected
directory identity report identities, so a filesystem type that refuses
identity refuses them whole with `unsupported_capability`.

The Go module promises no breaking change to its API within 0.3.x.

## Next

- [Guarantees and limits](guarantees-and-limits.md)
- [Upgrading to 0.3](upgrading-to-0.3.md)
- Package docs: `go doc github.com/3leaps/fsprims/root`
