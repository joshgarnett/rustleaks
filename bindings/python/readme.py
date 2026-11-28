"""Writes bindings/python/README.md, the PyPI long description, from the
Python guide in docs/user/python.md.

Run it from the repository root with:

    bazelisk run //bindings/python:readme

The package tests fail when the README differs from what this writes. The
transform is fixed:

- the title becomes "rustleaks for Python";
- the text between the "pypi-readme: skip" and "pypi-readme: end skip"
  comments is left out;
- links relative to the guide become absolute GitHub links, because PyPI
  does not resolve relative links; links to a heading of the guide point
  at that heading of the guide on GitHub, because a version's PyPI page
  cannot be changed and its heading anchors are not guaranteed;
- a license section is added at the end.
"""

from __future__ import annotations

import os
import posixpath
import re
import sys

GUIDE = "docs/user/python.md"
README = "bindings/python/README.md"
REPOSITORY = "https://github.com/joshgarnett/rustleaks"
REF = "main"
TITLE = "# rustleaks for Python"

HEADER = (
    f"<!-- Generated from {GUIDE} by `bazelisk run //bindings/python:readme`."
    " Edit the guide, not this file. -->\n"
)

LICENSE = f"""
## License

The Python code is under the MIT license. The native library in each wheel
also holds code under BSD-3-Clause, Apache-2.0 and Apache-2.0 WITH
LLVM-exception; the wheel's `licenses` folder holds every license text and
notice.

The code lives in `bindings/python/` of
[joshgarnett/rustleaks]({REPOSITORY}).
Report issues and send pull requests there.
"""

SKIP = "<!-- pypi-readme: skip -->"
END_SKIP = "<!-- pypi-readme: end skip -->"

# The target of an inline Markdown link: the text after "](" up to ")".
LINK = re.compile(r"\]\(([^)\s]+)\)")


def absolute(target: str) -> str:
    """The absolute link for a link target of the guide."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target):
        return target
    if target.startswith("#"):
        return f"{REPOSITORY}/blob/{REF}/{GUIDE}{target}"
    path, _, anchor = target.partition("#")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(GUIDE), path))
    if resolved.startswith("../"):
        raise ValueError(f"the link {target!r} leaves the repository")
    kind = "tree" if path.endswith("/") else "blob"
    suffix = "/" if path.endswith("/") else ""
    link = f"{REPOSITORY}/{kind}/{REF}/{resolved}{suffix}"
    return f"{link}#{anchor}" if anchor else link


def render(guide: str) -> str:
    """The README for the text of the guide."""
    lines = guide.splitlines(keepends=True)
    if not lines or not lines[0].startswith("# "):
        raise ValueError("the guide does not start with a title")
    kept = [TITLE + "\n"]
    skipping = False
    fenced = False
    for line in lines[1:]:
        marker = line.strip()
        if marker == SKIP:
            if skipping:
                raise ValueError("the guide opens a skipped part twice")
            skipping = True
        elif marker == END_SKIP:
            if not skipping:
                raise ValueError("the guide ends a skipped part that it did not open")
            skipping = False
        elif skipping:
            continue
        elif not marker and not fenced and not kept[-1].strip():
            # Outside code blocks a run of blank lines becomes one, such as
            # the blank lines on both sides of a skipped part.
            continue
        else:
            if marker.startswith("```"):
                fenced = not fenced
            if not fenced:
                line = LINK.sub(lambda match: f"]({absolute(match.group(1))})", line)
            kept.append(line)
    if skipping:
        raise ValueError("the guide does not end its skipped part")
    return HEADER + "\n" + "".join(kept).rstrip("\n") + "\n" + LICENSE


def main() -> int:
    root = os.environ.get("BUILD_WORKSPACE_DIRECTORY")
    if not root:
        print("run this with bazelisk run //bindings/python:readme", file=sys.stderr)
        return 2
    with open(os.path.join(root, GUIDE), encoding="utf-8") as file:
        guide = file.read()
    with open(os.path.join(root, README), "w", encoding="utf-8", newline="\n") as file:
        file.write(render(guide))
    print(f"wrote {README}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
