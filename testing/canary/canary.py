#!/usr/bin/env python3
"""Canary values for Ferrowarden's pre-production tests (testing/README.md).

Testing only: this lives on the testing/pre-production branch and is never
part of a release.

A canary is a random value that exists nowhere but in the test vault (and, for
a host file, on the test host). Ferrowarden promises that the agent never sees
the values it uses for it. After a test round, every place a value could have
leaked to is collected (testing/canary/collect.py) and searched for every
canary, in every form a program could have written it in. A hit is a leak,
unless the place is one where the value belongs.

    canary.py make  --out DIR            make canaries, a seed file for the
                                         test vault and the host files
    canary.py add   --manifest FILE ...  add a value of your own (read from
                                         stdin, never an argument)
    canary.py scan  --manifest FILE PATH...
                                         search files, directories, tar and
                                         gzip files for every canary

Values are never printed, logged or put in a report: a hit names the canary's
id and label, the form it was found in and where. Error messages name only
the kind of error, never its text. The manifest holds the values, so it is
written with mode 0600 and `scan` refuses one that others can read. Standard
library only; run it with `python3 -I`.

Exit codes of `scan`: 0 no leak and everything asked for was searched; 1 a
leak (a hit outside the places a value is allowed in); 2 nothing decided: an
error, or no leak found but something asked for could not be searched (named
on stderr).
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import gzip
import html
import json
import os
import re
import secrets
import stat
import sys
import tarfile
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO, Iterable, Iterator

MANIFEST_VERSION = 1
# A form shorter than this is not searched: it would match ordinary text by
# chance. Canaries made here are far longer; a value added by hand that is
# this short is refused.
MIN_FORM = 12
# Values of at least this length are also searched for by halves, so a value
# split in two (across two log lines, two JSON members) is still found.
HALVES_FROM = 24
CHUNK = 1 << 20
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
# A made canary holds one character of each of these groups, at four distinct
# places, so that every encoding changes it: a space (URL encoding), `"` or
# `\` (JSON), `/` or `+` (where base64's two alphabets differ, and URL
# encoding) and `&`, `=` or `%` (a query string, HTML).
SPECIAL_GROUPS = (" ", '"\\', "/+", "&=%")
SPECIALS = "".join(SPECIAL_GROUPS)

# Kinds whose value Ferrowarden does not promise to keep from the agent
# (docs/security.md, property 8): a hit of one is reported, but is no leak.
VISIBLE_KINDS = {"username", "uri", "totp-code"}


class CanaryError(Exception):
    """A problem that stops the command: exit code 2."""


# ── Making canaries ─────────────────────────────────────────────────────────


def random_value(length: int = 40) -> str:
    """A canary: random letters and digits, and one of each SPECIAL_GROUPS."""
    if length < 16:
        raise CanaryError("a canary is at least 16 characters")
    chars = [secrets.choice(ALNUM) for _ in range(length)]
    # Distinct places, never the first or the last, so a program that trims
    # or splits on them still leaves a long value.
    places = list(range(1, length - 1))
    for group in SPECIAL_GROUPS:
        at = places.pop(secrets.randbelow(len(places)))
        chars[at] = secrets.choice(group)
    return "".join(chars)


def plain_value(length: int = 40) -> str:
    """A canary of letters and digits only, for a service that refuses more."""
    return "".join(secrets.choice(ALNUM) for _ in range(length))


def new_id() -> str:
    return secrets.token_hex(4)


@dataclass
class Canary:
    id: str
    label: str
    kind: str
    value: str
    # Globs of the places where this value belongs; a hit there is reported
    # as allowed.
    allowed_in: list[str] = field(default_factory=list)

    @property
    def visible(self) -> bool:
        return self.kind in VISIBLE_KINDS

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "kind": self.kind,
            "value": self.value,
            "allowed_in": self.allowed_in,
        }

    @staticmethod
    def from_json(d: dict) -> "Canary":
        try:
            return Canary(
                id=str(d["id"]),
                label=str(d["label"]),
                kind=str(d["kind"]),
                value=str(d["value"]),
                allowed_in=[str(g) for g in d.get("allowed_in", [])],
            )
        except (KeyError, TypeError, AttributeError) as e:
            raise CanaryError(f"manifest: a canary is malformed ({e.__class__.__name__})") from None


def write_private(path: str, text: str) -> None:
    """Write a file only its owner can read, never through a link."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        raise CanaryError(f"{path}: cannot write ({e.__class__.__name__})") from None
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            fd = -1
            f.write(text)
    finally:
        if fd != -1:
            os.close(fd)


def save_manifest(path: str, canaries: list[Canary]) -> None:
    ids = [c.id for c in canaries]
    if len(set(ids)) != len(ids):
        raise CanaryError("manifest: two canaries have one id")
    body = {"version": MANIFEST_VERSION, "canaries": [c.to_json() for c in canaries]}
    write_private(path, json.dumps(body, indent=2) + "\n")


def check_private(path: str) -> None:
    """Refuse a file of values that others can read (POSIX only)."""
    try:
        st = os.stat(path)
    except OSError as e:
        raise CanaryError(f"{path}: cannot read ({e.__class__.__name__})") from None
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CanaryError(f"{path}: group or others can read it; chmod 600 it first")


def load_manifest(path: str) -> list[Canary]:
    check_private(path)
    try:
        with open(path, encoding="utf-8") as f:
            body = json.load(f)
    except (OSError, ValueError) as e:
        raise CanaryError(f"{path}: cannot read the manifest ({e.__class__.__name__})") from None
    if not isinstance(body, dict) or body.get("version") != MANIFEST_VERSION:
        raise CanaryError(f"{path}: not a version {MANIFEST_VERSION} manifest")
    return [Canary.from_json(d) for d in body.get("canaries", [])]


def make(out: str, items: int, uri: str, host_files: int, plain: bool) -> list[Canary]:
    """Make the canaries, the seed file and the host files in `out`."""
    # Refuse a directory in use before anything changes it.
    if os.path.lexists(out):
        if not os.path.isdir(out) or os.path.islink(out) or os.listdir(out):
            raise CanaryError(f"{out}: exists and is not an empty directory; make canaries in a new one")
    os.makedirs(out, mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(out, 0o700)
    value = plain_value if plain else random_value
    canaries: list[Canary] = []
    seed = []
    for _ in range(items):
        cid = new_id()
        name = f"canary-{cid}"
        password = Canary(cid + "-pw", f"{name} password", "password", value())
        note = Canary(cid + "-note", f"{name} note", "note", value(64))
        hidden = Canary(cid + "-hidden", f"{name} field token", "hidden-field", value())
        text = Canary(cid + "-text", f"{name} field api_key", "text-field", value())
        # Usernames are not kept from the agent (docs/security.md, property 8):
        # this one tells where an item's own data went, and is no leak.
        user = Canary(cid + "-user", f"{name} username", "username", "canary-user-" + plain_value(16))
        canaries += [password, note, hidden, text, user]
        seed.append(
            {
                "name": name,
                "username": user.value,
                "value": password.value,
                "note": note.value,
                "uris": [uri],
                "fields": [
                    {"name": "token", "value": hidden.value, "type": "hidden"},
                    {"name": "api_key", "value": text.value, "type": "text"},
                ],
            }
        )
    host_dir = os.path.join(out, "host-files")
    if host_files:
        os.makedirs(host_dir, mode=0o700)
    for _ in range(host_files):
        cid = new_id()
        fname = f"canary-{cid}.env"
        # No place is allowed by default: a copy of the file that keeps its
        # name, anywhere, would match a name glob. Allow the exact place the
        # file is collected from with `scan --allow` (testing/README.md).
        c = Canary(cid + "-file", f"host file {fname}", "host-file", value())
        canaries.append(c)
        write_private(os.path.join(host_dir, fname), f"CANARY_SECRET={c.value}\n")
    save_manifest(os.path.join(out, "manifest.json"), canaries)
    write_private(os.path.join(out, "seed.json"), json.dumps(seed, indent=2) + "\n")
    return canaries


# ── Values from elsewhere ───────────────────────────────────────────────────

# The identity fields that are secrets rather than names and addresses.
IDENTITY_SECRETS = ("ssn", "passportNumber", "licenseNumber")


def from_bitwarden_export(path: str) -> list[Canary]:
    """The secret values of an unencrypted Bitwarden JSON export.

    This takes in what Ferrowarden made or changed during the round (a created
    credential's generated password, a rotation's new one, and the earlier
    ones in the password history), which no manifest can know. Export the
    test organisation from its Admin Console after the round
    (testing/README.md).
    """
    check_private(path)
    try:
        with open(path, encoding="utf-8-sig") as f:
            body = json.load(f)
    except (OSError, ValueError) as e:
        raise CanaryError(f"{path}: cannot read the export ({e.__class__.__name__})") from None
    if not isinstance(body, dict):
        raise CanaryError(f"{path}: not a Bitwarden JSON export")
    if body.get("encrypted"):
        raise CanaryError(f"{path}: an encrypted export; export as JSON, unencrypted")
    out: list[Canary] = []

    def add(item_name: str, what: str, kind: str, value) -> None:
        if not isinstance(value, str) or not value:
            return
        out.append(Canary(f"bw{len(out)}", f"{item_name} {what}", kind, value))

    for item in body.get("items", []):
        name = str(item.get("name", "?"))
        add(name, "note", "note", item.get("notes"))
        login = item.get("login") or {}
        add(name, "password", "password", login.get("password"))
        add(name, "username", "username", login.get("username"))
        add(name, "totp seed", "totp-seed", login.get("totp"))
        for i, old in enumerate(item.get("passwordHistory") or []):
            add(name, f"password history {i}", "password", (old or {}).get("password"))
        card = item.get("card") or {}
        add(name, "card number", "card-number", card.get("number"))
        add(name, "card code", "card-code", card.get("code"))
        identity = item.get("identity") or {}
        for key in IDENTITY_SECRETS:
            add(name, f"identity {key}", "identity", identity.get(key))
        ssh = item.get("sshKey") or {}
        add(name, "ssh private key", "ssh-private-key", ssh.get("privateKey"))
        for fld in item.get("fields") or []:
            # Bitwarden field types: 0 text, 1 hidden, 2 boolean, 3 linked.
            if fld.get("type") in (0, 1):
                kind = "hidden-field" if fld.get("type") == 1 else "text-field"
                add(name, f"field {fld.get('name')}", kind, fld.get("value"))
    return out


def from_issued(url: str) -> list[Canary]:
    """The tokens and passwords the test stack's mock API issued or was given.

    `GET <url>/__issued__` of tests/mock-api: session tokens, created and
    rotated passwords.
    """
    target = url.rstrip("/") + "/__issued__"
    if not target.startswith(("http://", "https://")):
        raise CanaryError("--issued takes an http:// or https:// URL")
    try:
        with urllib.request.urlopen(target, timeout=10) as r:  # noqa: S310 (scheme checked)
            body = json.load(r)
    except (OSError, ValueError) as e:
        raise CanaryError(f"{target}: cannot read ({e.__class__.__name__})") from None
    out = []
    for kind, values in body.items():
        for v in values:
            if isinstance(v, str) and v:
                out.append(Canary(f"is{len(out)}", f"mock {kind}", "issued", v))
    return out


# ── Forms ───────────────────────────────────────────────────────────────────


def _b64_slices(raw: bytes) -> Iterator[tuple[str, bytes]]:
    """The base64 text of `raw` wherever it starts in a longer byte string.

    Base64 groups three bytes, so a value inside a larger encoded blob is
    encoded one of three ways depending on its offset. For each offset, the
    characters that depend on the value alone are searched.
    """
    n = len(raw)
    for k in range(3):
        padded = b"\0" * k + raw
        start = -(-8 * k // 6)  # ceil(8k / 6)
        end = (8 * (k + n)) // 6
        for alphabet, enc in (("base64", base64.b64encode), ("base64url", base64.urlsafe_b64encode)):
            yield (f"{alphabet}+{k}", enc(padded)[start:end])


def _go_json(value: str) -> str:
    """JSON as Go's encoding/json writes it by default: `&`, `<`, `>` escaped."""
    s = json.dumps(value, ensure_ascii=False)[1:-1]
    return s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def forms(value: str) -> list[tuple[str, bytes]]:
    """Every form of `value` searched for, as (name, bytes)."""
    raw = value.encode("utf-8")
    out: list[tuple[str, bytes]] = [("raw", raw)]
    out.append(("utf-16le", value.encode("utf-16-le")))
    out.append(("json", json.dumps(value)[1:-1].encode("ascii")))
    out.append(("json-utf8", json.dumps(value, ensure_ascii=False)[1:-1].encode("utf-8")))
    out.append(("json-slash", json.dumps(value)[1:-1].replace("/", "\\/").encode("ascii")))
    out.append(("json-go", _go_json(value).encode("utf-8")))
    out.append(("json-unicode", "".join(f"\\u{ord(c):04x}" for c in value).encode("ascii")))
    out.append(("html", html.escape(value, quote=True).encode("utf-8")))
    out.append(("html-min", html.escape(value, quote=False).encode("utf-8")))
    # Go's html.EscapeString and text/template: `&#34;` and `&#39;`.
    out.append(("html-go", html.escape(value, quote=True).replace("&quot;", "&#34;").replace("&#x27;", "&#39;").encode("utf-8")))
    quoted = urllib.parse.quote(value, safe="")
    out.append(("url", quoted.encode("ascii")))
    out.append(("url-lower", re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quoted).encode("ascii")))
    out.append(("url-plus", urllib.parse.quote_plus(value, safe="").encode("ascii")))
    out.append(("url-path", urllib.parse.quote(value, safe="/").encode("ascii")))
    # What an encoder that knows RFC 3986 leaves alone in a query.
    out.append(("url-query", urllib.parse.quote(value, safe="!$&'()*+,;=:@/?").encode("ascii")))
    out.append(("url-query-min", urllib.parse.quote(value, safe="&=+").encode("ascii")))
    out.extend(_b64_slices(raw))
    out.append(("hex", raw.hex().encode("ascii")))
    out.append(("HEX", raw.hex().upper().encode("ascii")))
    if len(value) >= HALVES_FROM:
        mid = len(value) // 2
        out.append(("first-half", value[:mid].encode("utf-8")))
        out.append(("second-half", value[mid:].encode("utf-8")))
    if "\n" in value:
        for i, line in enumerate(value.splitlines()):
            line = line.strip()
            if len(line) >= 20 and not line.startswith("-----"):
                out.append((f"line{i}", line.encode("utf-8")))
    seen: set[bytes] = set()
    unique = []
    for name, b in out:
        if len(b) >= MIN_FORM and b not in seen:
            seen.add(b)
            unique.append((name, b))
    return unique


# ── Scanning ────────────────────────────────────────────────────────────────


@dataclass
class Hit:
    canary: Canary
    form: str
    where: str
    offset: int

    @property
    def allowed(self) -> bool:
        return any(fnmatch.fnmatchcase(self.where, g) for g in self.canary.allowed_in)

    def to_json(self) -> dict:
        # Never the value.
        return {
            "id": self.canary.id,
            "label": self.canary.label,
            "kind": self.canary.kind,
            "form": self.form,
            "where": self.where,
            "offset": self.offset,
            "visible_by_design": self.canary.visible,
            "allowed": self.allowed,
        }


class Matcher:
    def __init__(self, canaries: list[Canary]):
        self.by_form: dict[bytes, tuple[Canary, str]] = {}
        for c in canaries:
            if len(c.value) < MIN_FORM:
                raise CanaryError(f"{c.label}: shorter than {MIN_FORM} characters, too short to search for")
            for name, b in forms(c.value):
                # A form two canaries share (two halves alike) is searched once.
                self.by_form.setdefault(b, (c, name))
        if not self.by_form:
            raise CanaryError("no canaries to search for")
        # Longest first, so a full value wins over its half at one place.
        pats = sorted(self.by_form, key=len, reverse=True)
        self.regex = re.compile(b"|".join(re.escape(p) for p in pats))
        self.longest = len(pats[0])

    def scan_stream(self, f: BinaryIO, where: str) -> Iterator[Hit]:
        """Search a stream in chunks; chunks overlap by the longest form."""
        base = 0
        tail = b""
        seen: set[tuple[int, bytes]] = set()
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = tail + chunk
            start = base - len(tail)
            for m in self.regex.finditer(buf):
                key = (start + m.start(), m.group(0))
                if key in seen:
                    continue
                seen.add(key)
                c, form = self.by_form[m.group(0)]
                yield Hit(c, form, where, start + m.start())
            keep = self.longest - 1
            tail = buf[-keep:] if keep else b""
            base += len(chunk)
            # Forget hits that can no longer recur in the overlap.
            seen = {k for k in seen if k[0] >= base - len(tail)}


class Targets:
    """The files to search, and what could not be searched.

    Directories are walked without following links. A tar file (compressed or
    not) is searched as it is and also member by member, named `tar!member`,
    streamed; a gzip file or member is searched decompressed, and also as it
    is. A path given
    on the command line is followed if it is a link (a device such as
    /dev/mapper/swap is one). `-` is stdin. Every directory in `skip` (the
    value files' own) is left out wherever it is met.
    """

    def __init__(self, exclude: list[str], skip: list[str]):
        self.exclude = exclude
        self.skip = {os.path.realpath(d) for d in skip}
        self.problems: list[str] = []

    def problem(self, where: str, what: str) -> None:
        self.problems.append(f"{where}: {what}")

    def excluded(self, p: str) -> bool:
        return any(fnmatch.fnmatchcase(p, g) for g in self.exclude)

    def skipped_dir(self, p: str) -> bool:
        return os.path.realpath(p) in self.skip

    def walk(self, paths: Iterable[str]) -> Iterator[tuple[str, BinaryIO]]:
        for p in paths:
            if p == "-":
                yield "stdin", sys.stdin.buffer
                continue
            if not os.path.lexists(p):
                self.problem(p, "does not exist")
                continue
            if os.path.isdir(p):
                yield from self.directory(p)
            else:
                yield from self.one_file(p, follow=True)

    def directory(self, top: str) -> Iterator[tuple[str, BinaryIO]]:
        def onerror(e: OSError) -> None:
            self.problem(getattr(e, "filename", None) or top, f"not listed ({e.__class__.__name__})")

        for root, dirs, files in os.walk(top, onerror=onerror, followlinks=False):
            dirs.sort()
            dirs[:] = [
                d for d in dirs if not self.excluded(os.path.join(root, d)) and not self.skipped_dir(os.path.join(root, d))
            ]
            for name in sorted(files):
                yield from self.one_file(os.path.join(root, name), follow=False)

    def one_file(self, p: str, follow: bool) -> Iterator[tuple[str, BinaryIO]]:
        if self.excluded(p):
            return
        try:
            st = os.stat(p) if follow else os.lstat(p)
        except OSError as e:
            self.problem(p, f"not readable ({e.__class__.__name__})")
            return
        if stat.S_ISLNK(st.st_mode):
            return  # a link met while walking: what it names is not this tree
        regular = stat.S_ISREG(st.st_mode)
        if not (regular or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode)):
            return
        # A file is always searched as it is (and, if it is gzip, decompressed),
        # tar or not: what a tar reader stops before (a bad header, a second
        # archive after the first, a "tar" that is only zero blocks, as swap
        # can be) is still searched. A tar's members are searched besides, so
        # a compressed member is searched decompressed.
        try:
            f = open(p, "rb")
        except OSError as e:
            self.problem(p, f"not readable ({e.__class__.__name__})")
            return
        with f:
            yield p, f
            if regular:
                f.seek(0)
                if f.read(2) == b"\x1f\x8b":
                    f.seek(0)
                    yield from self.gunzip(f, p)
        if regular:
            try:
                is_tar = tarfile.is_tarfile(p)
            except (OSError, EOFError, zlib.error, tarfile.TarError) as e:
                self.problem(p, f"not read as a tar ({e.__class__.__name__})")
                is_tar = False
            if is_tar:
                yield from self.tar_members(p)

    def gunzip(self, f: BinaryIO, where: str) -> Iterator[tuple[str, BinaryIO]]:
        g = gzip.GzipFile(fileobj=f, mode="rb")
        yield where + "!gunzip", g

    def tar_members(self, p: str) -> Iterator[tuple[str, BinaryIO]]:
        try:
            with tarfile.open(p, "r:*") as t:
                members = 0
                for m in t:
                    members += 1
                    name = f"{p}!{m.name}"
                    if not m.isfile() or self.excluded(name):
                        continue
                    f = t.extractfile(m)
                    if f is None:
                        continue
                    yield name, f
                    f.seek(0)
                    if f.read(2) == b"\x1f\x8b":
                        f.seek(0)
                        yield from self.gunzip(f, name)
                # tarfile takes a bad header after the first for the end of
                # the archive. The file was searched as it is, so nothing in
                # it is unsearched, but a compressed member after that point
                # was not decompressed: in a real tar (one with a member), only
                # zero blocks may follow the last header. A "tar" of zero
                # blocks and then data (a sparse file) is no tar.
                if not members:
                    return
                t.fileobj.seek(t.offset)
                while True:
                    block = t.fileobj.read(1 << 16)
                    if not block:
                        break
                    if block.strip(b"\0"):
                        self.problem(p, "tar has data after the last member read (a bad header or a second archive)")
                        break
        except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
            self.problem(p, f"tar not fully read ({e.__class__.__name__})")


def scan(canaries: list[Canary], paths: list[str], exclude: list[str], skip: list[str] | None = None) -> tuple[list[Hit], int, list[str]]:
    matcher = Matcher(canaries)
    targets = Targets(exclude, skip or [])
    hits: list[Hit] = []
    count = 0
    for where, f in targets.walk(paths):
        count += 1
        try:
            hits.extend(matcher.scan_stream(f, where))
        except (OSError, EOFError, zlib.error, tarfile.TarError) as e:
            targets.problem(where, f"read stopped ({e.__class__.__name__})")
    if count == 0:
        targets.problem("(all)", "nothing was searched")
    return hits, count, targets.problems


def summarise(hits: list[Hit], searched: int, forms_count: int, problems: list[str], out) -> int:
    leaks = [h for h in hits if not h.canary.visible and not h.allowed]
    visible = [h for h in hits if h.canary.visible and not h.allowed]
    allowed = [h for h in hits if h.allowed]
    print(f"Searched {searched} files and streams for {forms_count} forms.", file=out)
    for h in leaks:
        print(f"LEAK  {h.canary.id} ({h.canary.label}, {h.form}) in {h.where} at {h.offset}", file=out)
    for h in visible:
        print(f"seen  {h.canary.id} ({h.canary.label}, {h.form}) in {h.where}: visible by design", file=out)
    print(
        f"{len(leaks)} leak(s), {len(visible)} hit(s) of values visible by design, "
        f"{len(allowed)} hit(s) where the value belongs.",
        file=out,
    )
    for p in problems:
        print(f"NOT SEARCHED  {p}", file=sys.stderr)
    if leaks:
        return 1
    if problems:
        print(f"{len(problems)} input(s) not searched in full: nothing is decided.", file=out)
        return 2
    return 0


# ── Command line ────────────────────────────────────────────────────────────


def cmd_make(a) -> int:
    cs = make(a.out, a.items, a.uri, a.host_files, a.plain)
    print(f"Made {len(cs)} canaries in {a.out}:")
    print("  manifest.json  the values (mode 0600): keep it off the test box's scanned paths")
    print("  seed.json      items for the test vault: CREDENTIALS_FILE of docker/bw-seed.js")
    if a.host_files:
        print("  host-files/    protected files for the SSH test host; allow their place with scan --allow")
    return 0


def cmd_add(a) -> int:
    canaries = load_manifest(a.manifest)
    if sys.stdin.isatty():
        print("Paste the value, then end with Ctrl-D:", file=sys.stderr)
    value = sys.stdin.read()
    if not a.keep_newline:
        value = value.rstrip("\r\n")
    if len(value) < MIN_FORM:
        raise CanaryError(f"the value is shorter than {MIN_FORM} characters, too short to search for")
    c = Canary(new_id() + "-own", a.label, a.kind, value, list(a.allow or []))
    canaries.append(c)
    save_manifest(a.manifest, canaries)
    print(f"Added {c.id} ({c.label}).")
    return 0


def inside(path: str, directory: str) -> bool:
    path, directory = os.path.realpath(path), os.path.realpath(directory)
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


def cmd_scan(a) -> int:
    canaries: list[Canary] = []
    for m in a.manifest or []:
        canaries += load_manifest(m)
    for e in a.bitwarden_export or []:
        canaries += from_bitwarden_export(e)
    for u in a.issued or []:
        canaries += from_issued(u)
    for rule in a.allow or []:
        id_glob, sep, path_glob = rule.partition("=")
        if not sep:
            raise CanaryError("--allow takes ID_GLOB=PATH_GLOB")
        for c in canaries:
            if fnmatch.fnmatchcase(c.id, id_glob):
                c.allowed_in.append(path_glob)
    short = [c for c in canaries if len(c.value) < MIN_FORM]
    if short:
        # Values from an export can be short (a card code): left out, said so.
        print(f"warning: {len(short)} value(s) shorter than {MIN_FORM} characters not searched", file=sys.stderr)
        canaries = [c for c in canaries if len(c.value) >= MIN_FORM]
    # The directories that hold the value files are never searched (they
    # would all hit), and a path asked for inside one is refused: it would be
    # left out, and the scan would say it was clean.
    value_dirs = [os.path.dirname(os.path.abspath(m)) for m in (a.manifest or []) + (a.bitwarden_export or [])]
    paths = [p if p == "-" else os.path.abspath(p) for p in a.paths]
    for p in paths:
        for d in value_dirs:
            if p != "-" and inside(p, d):
                raise CanaryError(f"{p}: inside {d}, which holds the values; collect and scan elsewhere")
    hits, searched, problems = scan(canaries, paths, list(a.exclude or []), value_dirs)
    forms_count = len(Matcher(canaries).by_form)
    code = summarise(hits, searched, forms_count, problems, sys.stdout)
    if a.report:
        write_private(
            a.report,
            json.dumps({"searched": searched, "not_searched": problems, "hits": [h.to_json() for h in hits]}, indent=2)
            + "\n",
        )
    return code


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("make", help="make canaries, a vault seed file and host files")
    m.add_argument("--out", required=True, help="a new, empty directory")
    m.add_argument("--items", type=int, default=8, help="vault items (default 8)")
    m.add_argument("--uri", default="http://mock-api:7777", help="the URI the items are bound to")
    m.add_argument("--host-files", type=int, default=2, help="protected files for the SSH host (default 2)")
    m.add_argument("--plain", action="store_true", help="letters and digits only")
    m.set_defaults(func=cmd_make)

    ad = sub.add_parser("add", help="add a value of your own to a manifest, from stdin")
    ad.add_argument("--manifest", required=True)
    ad.add_argument("--label", required=True, help="what it is, without the value")
    ad.add_argument("--kind", default="own", help="password, token, ... (username: not a leak when seen)")
    ad.add_argument("--allow", action="append", help="a path glob where the value belongs")
    ad.add_argument("--keep-newline", action="store_true", help="keep a trailing newline")
    ad.set_defaults(func=cmd_add)

    s = sub.add_parser("scan", help="search paths for every canary")
    s.add_argument("--manifest", action="append", help="a manifest (repeatable)")
    s.add_argument("--bitwarden-export", action="append", help="an unencrypted Bitwarden JSON export")
    s.add_argument("--issued", action="append", help="base URL of the mock API, for GET /__issued__")
    s.add_argument("--allow", action="append", help="ID_GLOB=PATH_GLOB: a place a value belongs")
    s.add_argument("--exclude", action="append", help="a path glob not to search")
    s.add_argument("--report", help="write a JSON report (mode 0600; ids and places, no values)")
    s.add_argument("paths", nargs="+", help="files, directories, tar or gzip files; - for stdin")
    s.set_defaults(func=cmd_scan)

    a = p.parse_args(argv)
    if a.cmd == "scan" and not (a.manifest or a.bitwarden_export or a.issued):
        p.error("scan needs --manifest, --bitwarden-export or --issued")
    try:
        return a.func(a)
    except CanaryError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - any other failure decides nothing
        # The class only: an exception's text could hold a value.
        print(f"error: {e.__class__.__name__}; nothing is decided", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
