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
from urllib.parse import unquote

REPO = "mallard1983/ferrowarden"
NOTES_DIR = "docs/release-notes"
# GitHub's limit on the text of a release, in characters.
MAX_CHARS = 125_000

# Code is matched first, so that a link written inside it is left as it is. An
# image is matched before a link, so that an image inside a link is one.
TOKEN = re.compile(
    r"(?P<code>^[ \t]*(?P<fence>`{3,}|~{3,}).*?(?:^[ \t]*(?P=fence)[`~]*[ \t]*$|\Z)|`[^`\n]+`)"
    r"|(?P<image>!\[[^\[\]]*\]\(\s*<?)(?P<image_url>(?:[^()\s<>]|\([^()\s<>]*\))+)"
    r"|(?P<link>\]\(\s*<?)(?P<link_url>(?:[^()\s<>]|\([^()\s<>]*\))+)"
    r"|(?P<ref>^ {0,3}\[(?!\^)[^\]\n]+\]:\s*<?)(?P<ref_url>[^\s>]+)"
    r"|(?P<set>\bsrcset=(?P<q1>[\"']))(?P<set_urls>.*?)(?=(?P=q1))"
    r"|(?P<attr>\b(?P<name>src|href)=(?P<q2>[\"']))(?P<attr_url>.*?)(?=(?P=q2))",
    re.DOTALL | re.MULTILINE,
)
# "URL [descriptor]", separated by commas. A URL ends at a space or at a comma
# before one, so it may hold commas.
CANDIDATE = re.compile(r"([\s,]*)([^\s,]\S*?)(,+(?=\s|$)|\s+[^,]*(?:,|$)|$)")
ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|#|//")
# A reference does not say whether an image or a link uses it: its file does.
IMAGE_FILE = re.compile(r"\.(?:png|svg|gif|jpe?g|webp)$", re.IGNORECASE)


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        sys.exit(f"release-notes: git {args[0]}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode("utf-8")


def rewrite(text, tag, files, dirs):
    """`text` with full URLs, and the relative targets the tag does not hold."""
    missing = []

    def full(target, image):
        if ABSOLUTE.match(target):
            return target
        path, rest = re.fullmatch(r"([^?#]*)(.*)", target, re.DOTALL).groups()
        path = posixpath.normpath(posixpath.join(NOTES_DIR, path))
        name = unquote(path)
        if name not in files and (image or name not in dirs):
            missing.append(target)
        if image:
            return f"https://raw.githubusercontent.com/{REPO}/{tag}/{path}{rest}"
        kind = "tree" if name in dirs else "blob"
        return f"https://github.com/{REPO}/{kind}/{tag}/{path}{rest}"

    def candidate(m):
        return m[1] + full(m[2], True) + m[3]

    def replace(m):
        if m["code"]:
            return m["code"]
        if m["image"]:
            return m["image"] + full(m["image_url"], True)
        if m["link"]:
            return m["link"] + full(m["link_url"], False)
        if m["ref"]:
            url = m["ref_url"]
            return m["ref"] + full(url, bool(IMAGE_FILE.search(re.split(r"[?#]", url)[0])))
        if m["set"]:
            return m["set"] + CANDIDATE.sub(candidate, m["set_urls"])
        return m["attr"] + full(m["attr_url"], m["name"] == "src")

    return TOKEN.sub(replace, text), missing


def entries(ref, *options):
    out = git("ls-tree", "-r", "-z", "--full-tree", "--name-only", *options, ref)
    return set(filter(None, out.split("\0")))


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: release-notes.py TAG OUTPUT.md")
    tag, output = sys.argv[1:]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", tag):
        sys.exit(f"release-notes: {tag!r} is not a release tag (vX.Y.Z)")
    ref = f"refs/tags/{tag}"
    files, dirs = entries(ref), entries(ref, "-d") | {"."}
    text, missing = rewrite(git("show", f"{ref}:{NOTES_DIR}/{tag}.md"), tag, files, dirs)
    if missing:
        sys.exit(f"release-notes: not in {tag}: {', '.join(missing)}")
    if len(text) > MAX_CHARS:
        sys.exit(f"release-notes: {len(text)} characters; GitHub accepts {MAX_CHARS}")
    with open(output, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    print(f"release-notes: wrote {output} ({len(text)} characters)")


if __name__ == "__main__":
    main()
