"""Tests of canary.py. Run: python3 -I -m unittest discover -s testing/canary

Every value here is made at random by the test; none is a literal.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import io
import json
import os
import re
import secrets
import stat
import sys
import tarfile
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canary  # noqa: E402


def noise(n: int = 200) -> bytes:
    """Bytes that are not a canary: hex, so they hold no special character."""
    return secrets.token_hex((n + 1) // 2)[:n].encode("ascii")


class Dir:
    """A temporary directory with a private manifest of fresh canaries."""

    def __init__(self, test: unittest.TestCase, count: int = 3):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.keys = os.path.join(self.root, "keys")
        self.data = os.path.join(self.root, "data")
        os.makedirs(self.keys, mode=0o700)
        os.makedirs(self.data)
        with open(os.path.join(self.data, "clean.log"), "wb") as f:
            f.write(noise(300))
        self.canaries = [
            canary.Canary(canary.new_id(), f"test {i}", "password", canary.random_value())
            for i in range(count)
        ]
        self.manifest = os.path.join(self.keys, "manifest.json")
        canary.save_manifest(self.manifest, self.canaries)

    def put(self, name: str, data: bytes) -> str:
        p = os.path.join(self.data, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def run(self, *extra: str, paths: list[str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = canary.main(["scan", "--manifest", self.manifest, *extra, *(paths or [self.data])])
        return code, out.getvalue(), err.getvalue()


class Forms(unittest.TestCase):
    def test_every_form_is_found_inside_other_text(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        for name, form in canary.forms(c.value):
            with self.subTest(form=name):
                p = d.put("f.bin", noise() + form + noise())
                hits, _, _ = canary.scan([c], [p], [])
                self.assertTrue(hits, name)
                self.assertEqual(hits[0].form, name)

    def test_base64_is_found_at_every_offset_of_a_larger_blob(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        raw = c.value.encode()
        for k in range(3):
            for enc in (base64.b64encode, base64.urlsafe_b64encode):
                with self.subTest(offset=k, enc=enc.__name__):
                    blob = secrets.token_bytes(k) + raw + secrets.token_bytes(5)
                    p = d.put("b64.txt", enc(blob))
                    hits, _, _ = canary.scan([c], [p], [])
                    self.assertTrue(any(h.form.startswith("base64") for h in hits))

    def test_url_encoding_of_any_case_and_a_query_form_are_found(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        for text in (
            urllib.parse.quote(c.value, safe=""),
            re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), urllib.parse.quote(c.value, safe="")),
            urllib.parse.urlencode({"p": c.value}),
        ):
            with self.subTest(text=text[:4]):
                p = d.put("u.txt", b"GET /x?" + text.encode() + b" HTTP/1.1")
                hits, _, _ = canary.scan([c], [p], [])
                self.assertTrue(hits)

    def test_a_value_split_in_two_is_found_by_its_halves(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        mid = len(c.value) // 2
        p = d.put("split.log", c.value[:mid].encode() + b"\n" + noise() + b"\n" + c.value[mid:].encode())
        hits, _, _ = canary.scan([c], [p], [])
        self.assertEqual({h.form for h in hits}, {"first-half", "second-half"})

    def test_a_short_value_is_refused(self):
        c = canary.Canary("x", "short", "password", "abc")
        with self.assertRaises(canary.CanaryError):
            canary.Matcher([c])

    def test_made_values_are_long_and_hold_special_characters(self):
        for _ in range(50):
            v = canary.random_value()
            self.assertEqual(len(v), 40)
            for group in canary.SPECIAL_GROUPS:
                self.assertEqual(sum(ch in group for ch in v), 1, group)
            self.assertNotIn(v[0], canary.SPECIALS)
            self.assertNotIn(v[-1], canary.SPECIALS)


class Containers(unittest.TestCase):
    def test_a_value_across_a_chunk_boundary_is_found_once(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        old = canary.CHUNK
        canary.CHUNK = 64
        self.addCleanup(setattr, canary, "CHUNK", old)
        for cut in range(1, len(c.value)):
            with self.subTest(cut=cut):
                data = noise(64 - cut) + c.value.encode() + noise(100)
                p = d.put("chunk.bin", data)
                hits, _, _ = canary.scan([c], [p], [])
                raw = [h for h in hits if h.form == "raw"]
                self.assertEqual(len(raw), 1)
                self.assertEqual(raw[0].offset, 64 - cut)

    def test_tar_members_and_gzip_files_are_searched_inside(self):
        d = Dir(self, 2)
        a, b = d.canaries
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, data in (
                ("events/events.jsonl", noise() + a.value.encode()),
                ("old.log.gz", gzip.compress(noise() + b.value.encode())),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        p = d.put("volume.tar.gz", buf.getvalue())
        hits, _, _ = canary.scan(d.canaries, [p], [])
        where = {h.canary.id: h.where for h in hits if h.form == "raw"}
        self.assertEqual(where[a.id], f"{p}!events/events.jsonl")
        self.assertEqual(where[b.id], f"{p}!old.log.gz!gunzip")

    def test_a_gzip_file_on_disk_is_searched_decompressed(self):
        d = Dir(self, 1)
        p = d.put("app.log.1.gz", gzip.compress(d.canaries[0].value.encode()))
        hits, _, _ = canary.scan(d.canaries, [p], [])
        self.assertTrue(any(h.where.endswith("!gunzip") for h in hits))

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "POSIX links")
    def test_links_are_not_followed(self):
        d = Dir(self, 1)
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        target = os.path.join(outside.name, "secret.txt")
        with open(target, "wb") as f:
            f.write(d.canaries[0].value.encode())
        os.symlink(target, os.path.join(d.data, "link.txt"))
        os.symlink(outside.name, os.path.join(d.data, "dirlink"))
        hits, _, _ = canary.scan(d.canaries, [d.data], [])
        self.assertEqual(hits, [])


class Verdicts(unittest.TestCase):
    def test_a_leak_exits_1_and_never_prints_the_value(self):
        d = Dir(self, 2)
        d.put("ferrowarden.log", noise() + d.canaries[1].value.encode())
        report = os.path.join(d.keys, "report.json")
        code, out, err = d.run("--report", report)
        self.assertEqual(code, 1)
        self.assertIn("LEAK", out)
        self.assertIn(d.canaries[1].id, out)
        with open(report, encoding="utf-8") as f:
            text = f.read()
        for c in d.canaries:
            for _, form in canary.forms(c.value):
                s = form.decode("utf-8", "replace")
                self.assertNotIn(s, out + err + text)
        self.assertEqual(json.loads(text)["hits"][0]["id"], d.canaries[1].id)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(report).st_mode), 0o600)

    def test_no_hit_exits_0(self):
        d = Dir(self, 2)
        d.put("clean.log", noise(5000))
        code, out, _ = d.run()
        self.assertEqual(code, 0)
        self.assertIn("0 leak(s)", out)

    def test_a_hit_where_the_value_belongs_is_no_leak(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        d.put("host/etc/app/canary-x.env", c.value.encode())
        code, out, _ = d.run("--allow", f"{c.id}=*canary-x.env")
        self.assertEqual(code, 0)
        self.assertIn("1 hit(s) where the value belongs", out)

    def test_a_value_visible_by_design_is_reported_but_no_leak(self):
        d = Dir(self, 1)
        user = canary.Canary("u1", "item username", "username", "canary-user-" + canary.plain_value(16))
        canary.save_manifest(d.manifest, d.canaries + [user])
        d.put("agent.jsonl", user.value.encode())
        code, out, _ = d.run()
        self.assertEqual(code, 0)
        self.assertIn("visible by design", out)

    def test_the_manifest_directory_is_never_searched(self):
        d = Dir(self, 1)
        d.put("clean.log", noise(500))
        code, out, _ = d.run(paths=[d.root])
        self.assertEqual(code, 0, out)

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_a_manifest_others_can_read_is_refused(self):
        d = Dir(self, 1)
        os.chmod(d.manifest, 0o644)
        code, _, err = d.run()
        self.assertEqual(code, 2)
        self.assertIn("chmod 600", err)


class Undecided(unittest.TestCase):
    """Exit 2 whenever a clean answer would not be worth anything."""

    def test_a_path_that_does_not_exist_decides_nothing(self):
        d = Dir(self, 1)
        code, _, err = d.run(paths=[d.data, os.path.join(d.data, "missing")])
        self.assertEqual(code, 2)
        self.assertIn("missing: does not exist", err)
        self.assertNotIn("nothing was searched", err)

    def test_a_path_inside_the_manifest_directory_is_refused(self):
        d = Dir(self, 1)
        inner = os.path.join(d.keys, "round-1")
        os.makedirs(inner)
        with open(os.path.join(inner, "x.log"), "wb") as f:
            f.write(d.canaries[0].value.encode())
        code, _, err = d.run(paths=[inner])
        self.assertEqual(code, 2)
        self.assertIn("holds the values", err)

    def test_a_manifest_that_does_not_exist_is_exit_2(self):
        d = Dir(self, 1)
        os.remove(d.manifest)
        code, _, err = d.run()
        self.assertEqual(code, 2)
        self.assertIn("manifest.json: cannot read", err)

    def test_a_report_that_cannot_be_written_is_exit_2(self):
        d = Dir(self, 1)
        code, _, err = d.run("--report", os.path.join(d.root, "no", "such", "dir", "r.json"))
        self.assertEqual(code, 2)
        self.assertIn("r.json: cannot write", err)

    def test_a_leak_still_wins_over_an_unsearched_path(self):
        d = Dir(self, 1)
        d.put("leak.log", d.canaries[0].value.encode())
        code, _, _ = d.run(paths=[d.data, os.path.join(d.root, "missing")])
        self.assertEqual(code, 1)

    def test_a_file_that_looks_like_an_empty_tar_is_searched_as_it_is(self):
        d = Dir(self, 1)
        p = d.put("swapfile", b"\0" * 2048 + d.canaries[0].value.encode())
        self.assertTrue(tarfile.is_tarfile(p))
        hits, _, problems = canary.scan(d.canaries, [p], [])
        self.assertTrue(any(h.form == "raw" for h in hits))
        self.assertEqual(problems, [])

    def test_a_broken_gzip_member_is_reported_not_silent(self):
        d = Dir(self, 1)
        p = d.put("bad.log.gz", gzip.compress(noise(5000))[:-20])
        _, _, problems = canary.scan(d.canaries, [p], [])
        self.assertTrue(problems)

    def test_data_after_a_bad_tar_header_is_searched_and_reported(self):
        d = Dir(self, 1)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            data = noise(100)
            info = tarfile.TarInfo("first.log")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        body = buf.getvalue().rstrip(b"\0")
        body += b"\0" * (-len(body) % 512)
        # A broken header block, then a value, then the end blocks.
        body += secrets.token_bytes(512) + d.canaries[0].value.encode().ljust(512, b"\0") + b"\0" * 1024
        p = d.put("broken.tar", body)
        hits, _, problems = canary.scan(d.canaries, [p], [])
        self.assertTrue(any(h.where == p for h in hits))
        self.assertTrue(problems)

    def test_a_tar_cut_inside_a_member_is_reported_not_fatal(self):
        d = Dir(self, 1)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            data = noise(4000) + d.canaries[0].value.encode()
            info = tarfile.TarInfo("big.log")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        p = d.put("cut.tar", buf.getvalue()[:2000])
        code, _, err = d.run(paths=[p])
        self.assertEqual(code, 2)
        self.assertIn("cut.tar", err)

    def test_a_gzip_cut_very_short_is_reported_not_fatal(self):
        d = Dir(self, 1)
        whole = gzip.compress(noise(3000))
        for cut in (3, 10, 18, 25):
            with self.subTest(cut=cut):
                p = d.put("short.gz", whole[:cut])
                code, _, err = d.run(paths=[p])
                self.assertEqual(code, 2)
                self.assertIn("short.gz", err)

    def test_a_copy_of_a_host_file_elsewhere_is_a_leak(self):
        d = Dir(self, 1)
        c = d.canaries[0]
        d.put("host/etc/app/canary-x.env", c.value.encode())
        d.put("volumes/x.tar.d/canary-x.env", c.value.encode())
        code, out, _ = d.run("--allow", f"{c.id}={os.path.join(d.data, 'host', 'etc', 'app', 'canary-x.env')}")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("LEAK"), 1)


class Making(unittest.TestCase):
    def test_make_writes_a_seed_the_vault_seeder_reads_and_a_private_manifest(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = os.path.join(tmp.name, "c")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(canary.main(["make", "--out", out, "--items", "2", "--host-files", "1"]), 0)
        cs = canary.load_manifest(os.path.join(out, "manifest.json"))
        with open(os.path.join(out, "seed.json"), encoding="utf-8") as f:
            seed = json.load(f)
        self.assertEqual(len(seed), 2)
        values = {c.value for c in cs}
        for item in seed:
            self.assertTrue(item["name"].startswith("canary-"))
            self.assertIn(item["value"], values)
            self.assertIn(item["note"], values)
            self.assertEqual({f["type"] for f in item["fields"]}, {"hidden", "text"})
            self.assertEqual(item["uris"], ["http://mock-api:7777"])
        files = os.listdir(os.path.join(out, "host-files"))
        self.assertEqual(len(files), 1)
        host = [c for c in cs if c.kind == "host-file"][0]
        # No place by default: a copy that keeps the name must still be a leak.
        self.assertEqual(host.allowed_in, [])
        if os.name == "posix":
            for name in ("manifest.json", "seed.json", os.path.join("host-files", files[0])):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, name)).st_mode), 0o600)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(canary.main(["make", "--out", out]), 2)

    def test_add_reads_the_value_from_stdin(self):
        d = Dir(self, 1)
        own = canary.random_value()
        old = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO((own + "\n").encode()))
        self.addCleanup(setattr, sys, "stdin", old)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = canary.main(["add", "--manifest", d.manifest, "--label", "throwaway API token"])
        self.assertEqual(code, 0)
        self.assertNotIn(own, out.getvalue())
        cs = canary.load_manifest(d.manifest)
        self.assertEqual(cs[-1].value, own)

    def test_a_bitwarden_export_gives_every_value(self):
        d = Dir(self, 1)
        pw, note, hidden, user, old = (canary.random_value() for _ in range(5))
        export = {
            "encrypted": False,
            "items": [
                {
                    "name": "created by agent",
                    "notes": note,
                    "login": {"username": user, "password": pw, "totp": None},
                    "passwordHistory": [{"password": old, "lastUsedDate": "2026-12-01T00:00:00Z"}],
                    "fields": [
                        {"name": "token", "value": hidden, "type": 1},
                        {"name": "flag", "value": "true", "type": 2},
                    ],
                }
            ],
        }
        p = os.path.join(d.keys, "export.json")
        canary.write_private(p, json.dumps(export))
        cs = canary.from_bitwarden_export(p)
        self.assertEqual({c.value for c in cs}, {pw, note, hidden, user, old})
        self.assertEqual([c.kind for c in cs if c.value == user], ["username"])
        enc = os.path.join(d.keys, "enc.json")
        canary.write_private(enc, json.dumps({"encrypted": True, "items": []}))
        with self.assertRaises(canary.CanaryError):
            canary.from_bitwarden_export(enc)


class Collecting(unittest.TestCase):
    def test_what_collect_gathers_is_searched_by_scan(self):
        import collect

        d = Dir(self, 2)
        home = os.path.join(d.root, "agent-home", ".claude", "projects")
        os.makedirs(home)
        with open(os.path.join(home, "session.jsonl"), "wb") as f:
            f.write(noise() + d.canaries[0].value.encode() + noise())
        extra = d.put("ferrowarden-events.jsonl", noise() + base64.b64encode(d.canaries[1].value.encode()))
        out = os.path.join(d.root, "round")
        with contextlib.redirect_stdout(io.StringIO()):
            code = collect.main(
                ["--out", out, "--no-docker", "--no-host", "--agent-home", os.path.join(d.root, "agent-home"), "--path", extra]
            )
        self.assertEqual(code, 0)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
        code, text, _ = d.run(paths=[out])
        self.assertEqual(code, 1)
        self.assertIn(d.canaries[0].id, text)
        self.assertIn(d.canaries[1].id, text)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(collect.main(["--out", out, "--no-docker", "--no-host"]), 2)

    def test_a_source_that_cannot_be_read_makes_the_collection_incomplete(self):
        import collect

        d = Dir(self, 1)
        out = os.path.join(d.root, "round")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = collect.main(["--out", out, "--no-docker", "--no-host", "--agent-home", os.path.join(d.root, "nobody")])
        self.assertEqual(code, 2)
        self.assertIn("NOT COLLECTED", err.getvalue())

    @unittest.skipUnless(os.name == "posix", "POSIX links")
    def test_a_named_link_to_a_file_is_collected_by_its_content(self):
        import collect

        d = Dir(self, 1)
        target = d.put("real.log", d.canaries[0].value.encode())
        link = os.path.join(d.root, "link.log")
        os.symlink(target, link)
        dangling = os.path.join(d.root, "dangling.log")
        os.symlink(os.path.join(d.root, "gone"), dangling)
        out = os.path.join(d.root, "round")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = collect.main(["--out", out, "--no-docker", "--no-host", "--path", link, "--path", dangling])
        self.assertEqual(code, 2)
        self.assertIn("dangling.log", err.getvalue())
        code, text, _ = d.run(paths=[out])
        self.assertEqual(code, 1)
        self.assertIn("extra/0-link.log.tar!link.log", text.replace(os.sep, "/"))

    def test_loki_lines_are_written_as_loki_holds_them(self):
        import collect
        import http.server
        import threading

        d = Dir(self, 1)
        # A value with `&`, which Go's JSON alone writes as \u0026.
        c = canary.Canary("go", "go", "password", canary.random_value().replace("=", "&").replace("%", "&"))
        # A JSON logger's line: the value escaped once, as Go writes it.
        line = '{"msg":"' + canary._go_json(c.value) + '"}'

        class Loki(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                if self.path.startswith("/loki/api/v1/labels"):
                    body = {"status": "success", "data": ["container_name"]}
                else:
                    self.server.queries.append(q["query"][0])
                    body = {"data": {"result": [{"stream": {"container_name": "fw"}, "values": [["1", line]]}]}}
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Loki)
        srv.queries = []
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        out = os.path.join(d.root, "round")
        with contextlib.redirect_stdout(io.StringIO()):
            code = collect.main(["--out", out, "--no-docker", "--no-host", "--loki", f"http://127.0.0.1:{srv.server_port}"])
        self.assertEqual(code, 0)
        self.assertEqual(srv.queries, ['{container_name=~".+"}'])
        hits, _, _ = canary.scan([c], [out], [])
        self.assertIn("json-go", {h.form for h in hits})

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0, "POSIX, not root")
    def test_an_unreadable_directory_inside_a_source_is_named(self):
        import collect

        d = Dir(self, 1)
        home = os.path.join(d.root, "home")
        locked = os.path.join(home, "locked")
        os.makedirs(locked)
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        out = os.path.join(d.root, "round")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = collect.main(["--out", out, "--no-docker", "--no-host", "--agent-home", home])
        self.assertEqual(code, 2)
        self.assertIn("locked", err.getvalue())


if __name__ == "__main__":
    unittest.main()
