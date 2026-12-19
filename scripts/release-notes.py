#!/usr/bin/env python3
"""Write the text of a GitHub release from docs/release-notes/<tag>.md.

The notes link to other files of the repository by relative path, which works
where the file is viewed and breaks on a release page. This reads the notes as
they are at the tag and writes them with every relative link as a full URL at
that tag, and every relative image as a raw URL.

The rewrite knows plain inline links, images and HTML `src` and `href`, not all
of Markdown. So GitHub renders the text before and after it, and the script
stops, writing nothing, unless in the rendered page every link and image is a
full URL, each one into this repository at the tag names something the tag
holds, and the visible text is unchanged (an example in a code block was not
rewritten). A form it does not know, such as a reference link, is refused, not
passed through: write it as an inline link.

Usage: release-notes.py TAG OUTPUT.md     (needs `gh`, signed in)
Then:  gh release edit TAG --notes-file OUTPUT.md
"""

import json
import posixpath
import re
import subprocess
import sys
from html.parser import HTMLParser
from urllib.parse import unquote

REPO = "mallard1983/ferrowarden"
NOTES_DIR = "docs/release-notes"
# GitHub's limit on the text of a release, in characters.
MAX_CHARS = 125_000

TOKEN = re.compile(
    r"(?P<code>^[ \t]*```.*?^[ \t]*```|`[^`\n]+`)"
    r"|(?P<image>!\[[^\[\]]*\]\(<?|\bsrc=\")(?P<image_url>[^)\s>\"]+)"
    r"|(?P<link>\]\(<?|\bhref=\")(?P<link_url>[^)\s>\"]+)",
    re.DOTALL | re.MULTILINE,
)
ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|#|//")


def run(*args, stdin=None):
    data = None if stdin is None else stdin.encode("utf-8")
    result = subprocess.run(args, input=data, capture_output=True)
    if result.returncode != 0:
        error = result.stderr.decode(errors="replace").strip()
        sys.exit(f"release-notes: {args[0]} {args[1]}: {error}")
    return result.stdout.decode("utf-8")


def rewrite(text, tag, dirs):
    """`text` with the relative links it finds as full URLs at `tag`."""

    def full(target, image):
        if ABSOLUTE.match(target):
            return target
        path, rest = re.fullmatch(r"([^?#]*)(.*)", target).groups()
        path = posixpath.normpath(posixpath.join(NOTES_DIR, path))
        if image:
            return f"https://raw.githubusercontent.com/{REPO}/{tag}/{path}{rest}"
        kind = "tree" if unquote(path) in dirs else "blob"
        return f"https://github.com/{REPO}/{kind}/{tag}/{path}{rest}"

    def replace(m):
        if m["code"]:
            return m["code"]
        if m["image"]:
            return m["image"] + full(m["image_url"], True)
        return m["link"] + full(m["link_url"], False)

    return TOKEN.sub(replace, text)


class Page(HTMLParser):
    """The visible text of a rendered page, and the URLs it loads or links to."""

    def __init__(self, html):
        super().__init__()
        self.text = []
        self.urls = []  # (URL, whether an image is loaded from it)
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("src", "href"):
                self.urls.append((value or "", name == "src"))
            elif name == "srcset":
                # GitHub keeps it on <source>. One URL, with or without a
                # descriptor, is all the notes may use.
                self.urls.append((re.sub(r"\s+[\d.]+[wx]$", "", (value or "").strip()), True))

    def handle_data(self, data):
        self.text.append(data)


def render(text):
    body = json.dumps({"mode": "markdown", "text": text})
    return Page(run("gh", "api", "markdown", "--input", "-", stdin=body))


def problems(before, after, tag, files, dirs):
    """Why the rendered page `after` cannot be the release text made from `before`."""
    found = []
    # GitHub turns an image's blob URL into its raw one.
    bases = [f"https://raw.githubusercontent.com/{REPO}/{tag}/"]
    bases += [f"https://github.com/{REPO}/{kind}/{tag}/" for kind in ("raw", "blob", "tree")]
    for url, image in after.urls:
        if not image and url.startswith(("#", "mailto:")):
            continue
        if not re.match(r"https?://[^\s,]+$", url):
            found.append(f"not a full URL: {url}")
            continue
        for base in bases:
            if url.startswith(base):
                name = posixpath.normpath(unquote(re.split(r"[?#]", url[len(base) :])[0]))
                if name not in files and (image or name not in dirs):
                    found.append(f"not in {tag}: {name}")
    if "".join(before.text) != "".join(after.text):
        found.append("the visible text changed: is there a link in a code example?")
    return list(dict.fromkeys(found))


def entries(ref, *options):
    out = run("git", "ls-tree", "-r", "-z", "--full-tree", "--name-only", *options, ref)
    return set(filter(None, out.split("\0")))


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: release-notes.py TAG OUTPUT.md")
    tag, output = sys.argv[1:]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", tag):
        sys.exit(f"release-notes: {tag!r} is not a release tag (vX.Y.Z)")
    ref = f"refs/tags/{tag}"
    files, dirs = entries(ref), entries(ref, "-d") | {"."}
    notes = run("git", "show", f"{ref}:{NOTES_DIR}/{tag}.md")
    text = rewrite(notes, tag, dirs)
    if len(text) > MAX_CHARS:
        sys.exit(f"release-notes: {len(text)} characters; GitHub accepts {MAX_CHARS}")
    found = problems(render(notes), render(text), tag, files, dirs)
    if found:
        sys.exit("release-notes: wrote nothing:\n  " + "\n  ".join(found))
    with open(output, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    print(f"release-notes: wrote {output} ({len(text)} characters)")


if __name__ == "__main__":
    main()
