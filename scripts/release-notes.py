#!/usr/bin/env python3
"""Write the text of a GitHub release from docs/release-notes/<tag>.md.

The notes link to other files of the repository by relative path, which works
where the file is viewed and breaks on a release page. This reads the notes as
they are at the tag and writes them with every relative link as a full URL at
that tag, and every relative image as a raw URL. It stops, writing nothing, if
a link or an image names a file the tag does not hold, or if the result is
longer than GitHub accepts.

Usage: release-notes.py TAG OUTPUT.md
Then:  gh release edit TAG --notes-file OUTPUT.md
"""

import posixpath
import re
import subprocess
import sys

REPO = "mallard1983/ferrowarden"
NOTES_DIR = "docs/release-notes"
# GitHub's limit on the text of a release, in characters.
MAX_CHARS = 125_000

# Code is matched first, so that a link written inside it is left as it is.
TOKEN = re.compile(
    r"(?P<code>^```.*?^```|`[^`\n]+`)"
    r"|(?P<open>(?P<bang>!?)\[[^\]]*\]\()(?P<link>[^)\s]+)"
    r"|(?P<attr>\b(?:src|href)=\")(?P<url>[^\"]+)",
    re.DOTALL | re.MULTILINE,
)
ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|#|//")


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        sys.exit(f"release-notes: git {args[0]}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode("utf-8")


def rewrite(text, tag, files):
    """`text` with full URLs, and the relative targets that are not in `files`."""
    missing = []

    def full(target, image):
        if ABSOLUTE.match(target):
            return target
        path, hash_, anchor = target.partition("#")
        path = posixpath.normpath(posixpath.join(NOTES_DIR, path))
        if path not in files:
            missing.append(target)
        if image:
            return f"https://raw.githubusercontent.com/{REPO}/{tag}/{path}"
        return f"https://github.com/{REPO}/blob/{tag}/{path}{hash_}{anchor}"

    def replace(m):
        if m["code"]:
            return m["code"]
        if m["link"]:
            return m["open"] + full(m["link"], bool(m["bang"]))
        return m["attr"] + full(m["url"], m["attr"].startswith("src"))

    return TOKEN.sub(replace, text), missing


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: release-notes.py TAG OUTPUT.md")
    tag, output = sys.argv[1:]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", tag):
        sys.exit(f"release-notes: {tag!r} is not a release tag (vX.Y.Z)")
    ref = f"refs/tags/{tag}"
    files = set(git("ls-tree", "-r", "-z", "--full-tree", "--name-only", ref).split("\0"))
    text, missing = rewrite(git("show", f"{ref}:{NOTES_DIR}/{tag}.md"), tag, files)
    if missing:
        sys.exit(f"release-notes: not in {tag}: {', '.join(missing)}")
    if len(text) > MAX_CHARS:
        sys.exit(f"release-notes: {len(text)} characters; GitHub accepts {MAX_CHARS}")
    with open(output, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    print(f"release-notes: wrote {output} ({len(text)} characters)")


if __name__ == "__main__":
    main()
