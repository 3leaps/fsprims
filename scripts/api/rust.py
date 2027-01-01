# SPDX-License-Identifier: MIT OR Apache-2.0
"""Read the public declarations rendered by stable rustdoc for both crates."""

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import subprocess
import tempfile


class Declarations(HTMLParser):
    def __init__(self):
        super().__init__()
        self.item = None
        self.entries = []
        self.capture = None
        self.section = ""
        self.impl = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = attrs.get("class", "").split()
        if tag == "h2" and "section-header" in classes:
            self.section = attrs.get("id")
        if self.capture:
            if tag in ("div", "br"):
                self.parts.append(" ")
            return
        if (tag == "pre" and "item-decl" in classes
                or tag == "dt" and attrs.get("id", "").startswith("reexport.")
                or tag in ("h3", "h4") and "code-header" in classes
                and self.section != "blanket-implementations"):
            self.capture = tag
            self.parts = []

    def handle_data(self, data):
        if self.capture:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag != self.capture:
            return
        value = " ".join("".join(self.parts).split())
        self.capture = None
        # rustdoc collapses large structs behind a field-count toggle.
        value = re.sub(r"{Show [0-9]+ fields ", "{ ", value).replace("]pub ", "] pub ")
        if tag == "pre":
            # A type alias can be followed by a second, expanded declaration.
            if self.item is None:
                self.item = value
        elif tag == "h3":
            # A newer compiler can introduce additional auto traits for
            # every type. Track only the auto traits present at the MSRV.
            if self.section == "synthetic-implementations" and not re.search(
                r" !?(Freeze|RefUnwindSafe|Send|Sync|Unpin|UnwindSafe) for ", value
            ):
                return
            self.impl = value
            self.entries.append(value)
        elif tag == "h4":
            # Trait-provided methods belong to the upstream trait.
            if value.startswith("pub "):
                self.entries.append(f"{self.impl} :: {value.removesuffix(' ⓘ')}")
        else:
            self.entries.append(value)


def inventory(doc):
    for crate in ("fsprims_core", "fsprims_root"):
        root = doc / crate
        for path in sorted(root.rglob("*.html")):
            if path.name == "all.html":
                continue
            parser = Declarations()
            parser.feed(path.read_text(encoding="utf-8"))
            parser.close()
            module = "::".join((crate, *path.relative_to(root).parent.parts))
            if path.name == "index.html":
                yield f"mod {module}"
            elif parser.item:
                yield f"{module} :: {parser.item}"
            else:
                raise ValueError(f"unrecognized rustdoc page {path.name}")
            for entry in parser.entries:
                yield f"{module} :: {entry}"
        if not (root / "index.html").is_file():
            raise ValueError(f"missing rustdoc output for {crate}")


if __name__ == "__main__":
    # A reused doc directory can retain pages for removed or renamed exports.
    with tempfile.TemporaryDirectory() as target:
        subprocess.run(["cargo", "doc", "--locked", "--no-deps", "--target-dir",
                        target, "-p", "fsprims-core", "-p", "fsprims-root"], check=True)
        doc = Path(target) / os.environ.get("CARGO_BUILD_TARGET", "") / "doc"
        print(*sorted(inventory(doc)), sep="\n")
