#!/usr/bin/env python3
"""Collect everything a canary could have leaked to, for canary.py scan.

Run it on the test box (testing/README.md), as a user that may use Docker,
after a test round:

    python3 -I testing/canary/collect.py --out /var/tmp/round-3 \\
        --agent-home /home/agent --loki http://127.0.0.1:3100 \\
        --metrics http://127.0.0.1:9095/metrics --metrics-token-file ./metrics_token \\
        --export ssh-target
    python3 -I testing/canary/canary.py scan --manifest ~/canaries/manifest.json /var/tmp/round-3

It gathers, into a new directory only its owner can read:
  containers/NAME.log      `docker logs` of every container, running or not
  containers/NAME.json     `docker inspect` (its environment, its mounts)
  fs/NAME.tar              `docker export` of the containers --export names
  volumes/NAME.tar         every Docker volume, read-only, through a container
                           with no network
  host/journal.txt         the systemd journal, if there is one
  host/var-log.tar         /var/log, what this user can read of it
  agent/N.tar              each --agent-home (the agent's transcripts, its
                           MCP logs, its shell history)
  loki/streams.txt         every line Loki holds in the window, as it holds it
  metrics.txt              one scrape of /metrics
  extra/N.tar              each --path

What it gathers holds the canaries wherever they leaked, and real secrets of
the box: delete the directory when the round is judged.

Exit codes: 0 everything asked for was collected; 2 a source was not
collected in full (each is named on stderr), so a clean scan of the result
does not judge the round.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request

# The image that reads a volume: small, with tar. Pin it by digest with
# --reader-image on the test box.
READER = "busybox:1.37"


PROBLEMS: list[str] = []


def problem(what: str) -> None:
    """A source that was not collected in full: the round is not judged."""
    PROBLEMS.append(what)
    print(f"NOT COLLECTED  {what}", file=sys.stderr)


def run(args: list[str], out_path: str | None = None, what: str | None = None) -> bytes:
    """Run a command; its stdout to `out_path` (or returned). A failure is a problem."""
    try:
        if out_path:
            with open(out_path, "wb") as f:
                r = subprocess.run(args, stdout=f, stderr=subprocess.PIPE)
        else:
            r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        problem(f"{what or args[0]}: {e.__class__.__name__}")
        return b""
    if r.returncode != 0:
        problem(f"{what or ' '.join(args[:2])}: exit {r.returncode}")
    return r.stdout if not out_path else b""


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:120] or "_"


def private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)


def tar_path(src: str, dest: str) -> None:
    """A tar of `src`, links kept as links. What cannot be read is a problem."""
    if not os.path.lexists(src):
        problem(f"{src}: does not exist")
        return

    def keep(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        return ti if (ti.isfile() or ti.isdir() or ti.issym()) else None

    def onerror(e: OSError) -> None:
        problem(f"{getattr(e, 'filename', None) or src}: not listed ({e.__class__.__name__})")

    with tarfile.open(dest, "w") as t:
        if not os.path.isdir(src):
            # A source the operator names is followed if it is a link: its
            # content is what was asked for.
            real = os.path.realpath(src)
            if not os.path.isfile(real):
                problem(f"{src}: not a regular file or a directory")
                return
            try:
                t.add(real, arcname=os.path.basename(src), filter=keep)
            except OSError as e:
                problem(f"{src}: not readable ({e.__class__.__name__})")
            return
        for root, dirs, files in os.walk(src, onerror=onerror, followlinks=False):
            for name in dirs + files:
                p = os.path.join(root, name)
                arc = os.path.relpath(p, src)
                try:
                    if os.path.isdir(p) and not os.path.islink(p):
                        t.add(p, arcname=arc, recursive=False, filter=keep)
                    else:
                        t.add(p, arcname=arc, filter=keep)
                except OSError as e:
                    problem(f"{p}: not readable ({e.__class__.__name__})")


def collect_docker(out: str, export: list[str], reader: str, skip_volumes: list[str]) -> None:
    cdir = os.path.join(out, "containers")
    private_dir(cdir)
    names = run(["docker", "ps", "-a", "--format", "{{.Names}}"], what="docker ps").decode().split()
    for n in names:
        # `docker logs` gives the container's stdout on ours and its stderr on
        # our stderr: both are kept, each in its own file.
        log = os.path.join(cdir, safe(n) + ".log")
        try:
            with open(log, "wb") as fo, open(log[:-4] + ".stderr.log", "wb") as fe:
                r = subprocess.run(["docker", "logs", "--timestamps", n], stdout=fo, stderr=fe)
            if r.returncode != 0:
                problem(f"docker logs {n}: exit {r.returncode}")
        except OSError as e:
            problem(f"docker logs {n}: {e.__class__.__name__}")
        run(["docker", "inspect", n], os.path.join(cdir, safe(n) + ".json"), what=f"docker inspect {n}")
    if export:
        fdir = os.path.join(out, "fs")
        private_dir(fdir)
        for pat in export:
            if not any(re.search(pat, n) for n in names):
                problem(f"--export {pat}: no container matches")
        for n in names:
            if any(re.search(p, n) for p in export):
                run(["docker", "export", "-o", os.path.join(fdir, safe(n) + ".tar"), n], what=f"docker export {n}")
    vdir = os.path.join(out, "volumes")
    private_dir(vdir)
    for v in run(["docker", "volume", "ls", "-q"], what="docker volume ls").decode().split():
        if any(re.search(p, v) for p in skip_volumes):
            continue
        run(
            ["docker", "run", "--rm", "--network", "none", "-v", f"{v}:/v:ro", reader, "tar", "-C", "/v", "-cf", "-", "."],
            os.path.join(vdir, safe(v) + ".tar"),
            what=f"volume {v}",
        )


def collect_host(out: str) -> None:
    hdir = os.path.join(out, "host")
    private_dir(hdir)
    if shutil.which("journalctl"):
        run(["journalctl", "--no-pager", "-o", "cat"], os.path.join(hdir, "journal.txt"), what="journalctl")
    if os.path.isdir("/var/log"):
        tar_path("/var/log", os.path.join(hdir, "var-log.tar"))


def fetch(url: str, headers: dict | None = None, timeout: int = 30) -> bytes:
    if not url.startswith(("http://", "https://")):
        raise ValueError("an http:// or https:// URL")
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (scheme checked)
        return r.read()


LOKI_PAGE = 5000


def collect_loki(out: str, base: str, hours: float) -> None:
    """Every line Loki holds in the window.

    Loki has no selector for every stream, but every stream has a label. So
    each label name Loki knows is queried with `{name=~".+"}`, paged oldest
    first. A stream with several labels is written more than once, which
    changes no verdict.
    """
    ldir = os.path.join(out, "loki")
    private_dir(ldir)
    base = base.rstrip("/")
    end = int(time.time() * 1e9)
    begin = end - int(hours * 3600 * 1e9)
    try:
        q = urllib.parse.urlencode({"start": begin, "end": end})
        names = json.loads(fetch(f"{base}/loki/api/v1/labels?{q}")).get("data") or []
    except (OSError, ValueError) as e:
        problem(f"loki labels: {e.__class__.__name__}")
        return
    names = [n for n in names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n)]
    if not names:
        problem("loki: no labels in the window, so no stream was read")
        return
    total = 0
    # Each line as Loki holds it, never JSON-encoded again (a canary already
    # escaped once by a JSON logger would be escaped twice): a header line of
    # the stream's labels and time, then the line itself.
    with open(os.path.join(ldir, "streams.txt"), "w", encoding="utf-8", newline="") as f:
        for name in names:
            start = begin
            while True:
                q = urllib.parse.urlencode(
                    {"query": f'{{{name}=~".+"}}', "start": start, "end": end, "limit": LOKI_PAGE, "direction": "forward"}
                )
                try:
                    body = json.loads(fetch(f"{base}/loki/api/v1/query_range?{q}"))
                except (OSError, ValueError) as e:
                    problem(f"loki {name}: {e.__class__.__name__}")
                    break
                last, got = start, 0
                for stream in body.get("data", {}).get("result", []):
                    for ts, line in stream.get("values", []):
                        f.write(f"# {ts} {json.dumps(stream.get('stream', {}), sort_keys=True)}\n{line}\n")
                        last = max(last, int(ts))
                        got += 1
                total += got
                if got < LOKI_PAGE:
                    break
                if last == start:
                    problem(f"loki {name}: more than {LOKI_PAGE} lines at one instant")
                    break
                # The next page starts at the last instant read, inclusive: a
                # line written again changes no verdict; one skipped would.
                start = last
    print(f"loki: {total} lines from {len(names)} labels")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--out", required=True, help="a new directory")
    p.add_argument("--export", action="append", default=[], help="regex of container names to `docker export`")
    p.add_argument("--skip-volume", action="append", default=[], help="regex of volume names to leave out")
    p.add_argument("--reader-image", default=READER, help="image with tar that reads volumes")
    p.add_argument("--no-docker", action="store_true")
    p.add_argument("--no-host", action="store_true", help="skip the journal and /var/log")
    p.add_argument("--agent-home", action="append", default=[], help="a directory of the agent (repeatable)")
    p.add_argument("--path", action="append", default=[], help="another file or directory (repeatable)")
    p.add_argument("--loki", help="Loki's base URL")
    p.add_argument("--loki-hours", type=float, default=168, help="the window, in hours (default 168: a week)")
    p.add_argument("--metrics", help="the /metrics URL")
    p.add_argument("--metrics-token-file", help="a file holding the metrics bearer token")
    a = p.parse_args(argv)
    PROBLEMS.clear()

    if os.path.exists(a.out) and os.listdir(a.out):
        print(f"error: {a.out}: not empty; collect into a new directory", file=sys.stderr)
        return 2
    private_dir(a.out)
    if not a.no_docker:
        collect_docker(a.out, a.export, a.reader_image, a.skip_volume)
    if not a.no_host:
        collect_host(a.out)
    for i, home in enumerate(a.agent_home):
        private_dir(os.path.join(a.out, "agent"))
        tar_path(home, os.path.join(a.out, "agent", f"{i}-{safe(os.path.basename(home.rstrip('/')))}.tar"))
    for i, extra in enumerate(a.path):
        private_dir(os.path.join(a.out, "extra"))
        dest = os.path.join(a.out, "extra", f"{i}-{safe(os.path.basename(extra.rstrip('/')))}.tar")
        tar_path(extra, dest)
    if a.loki:
        collect_loki(a.out, a.loki, a.loki_hours)
    if a.metrics:
        headers = {}
        if a.metrics_token_file:
            with open(a.metrics_token_file, encoding="utf-8") as f:
                headers["Authorization"] = "Bearer " + f.read().strip()
        try:
            data = fetch(a.metrics, headers)
            with open(os.path.join(a.out, "metrics.txt"), "wb") as f:
                f.write(data)
        except (OSError, ValueError) as e:
            problem(f"metrics: {e.__class__.__name__}")
    print(f"Collected into {a.out}. It holds secrets: delete it once the round is judged.")
    if PROBLEMS:
        print(f"{len(PROBLEMS)} source(s) not collected in full: a scan of this does not judge the round.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
