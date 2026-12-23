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
  loki/streams.jsonl       every line Loki holds in the window
  metrics.txt              one scrape of /metrics
  extra/N.tar              each --path

What it gathers holds the canaries wherever they leaked, and real secrets of
the box: delete the directory when the round is judged.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request

# The image that reads a volume: small, with tar. Pinned by digest in the
# test plan's setup; overridable for an offline box.
DEFAULT_READER = "busybox:1.37"


def run(args: list[str], out_path: str | None = None, check: bool = True) -> bytes:
    """Run a command; its stdout to `out_path` (or returned), stderr to ours."""
    if out_path:
        with open(out_path, "wb") as f:
            r = subprocess.run(args, stdout=f, stderr=subprocess.PIPE)
    else:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0 and check:
        msg = r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["?"]
        print(f"warning: {' '.join(args[:3])}...: {msg[0]}", file=sys.stderr)
    return r.stdout if not out_path else b""


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:120] or "_"


def private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)


def tar_path(src: str, dest: str) -> None:
    """A tar of `src`, links kept as links, what cannot be read skipped."""

    def keep(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        return ti if (ti.isfile() or ti.isdir() or ti.issym()) else None

    with tarfile.open(dest, "w") as t:
        for root, dirs, files in os.walk(src, followlinks=False):
            for name in dirs + files:
                p = os.path.join(root, name)
                arc = os.path.relpath(p, src)
                try:
                    if os.path.isdir(p) and not os.path.islink(p):
                        t.add(p, arcname=arc, recursive=False, filter=keep)
                    else:
                        t.add(p, arcname=arc, filter=keep)
                except OSError:
                    pass


def collect_docker(out: str, export: list[str], reader: str, skip_volumes: list[str]) -> None:
    cdir = os.path.join(out, "containers")
    private_dir(cdir)
    names = run(["docker", "ps", "-a", "--format", "{{.Names}}"]).decode().split()
    for n in names:
        run(["docker", "logs", "--timestamps", n], os.path.join(cdir, safe(n) + ".log"))
        # Both streams: `docker logs` writes the container's stderr to ours.
        with open(os.path.join(cdir, safe(n) + ".stderr.log"), "wb") as f:
            subprocess.run(["docker", "logs", n], stdout=subprocess.DEVNULL, stderr=f)
        run(["docker", "inspect", n], os.path.join(cdir, safe(n) + ".json"))
    if export:
        fdir = os.path.join(out, "fs")
        private_dir(fdir)
        for n in names:
            if any(re.search(p, n) for p in export):
                run(["docker", "export", "-o", os.path.join(fdir, safe(n) + ".tar"), n])
    vdir = os.path.join(out, "volumes")
    private_dir(vdir)
    for v in run(["docker", "volume", "ls", "-q"]).decode().split():
        if any(re.search(p, v) for p in skip_volumes):
            continue
        run(
            ["docker", "run", "--rm", "--network", "none", "-v", f"{v}:/v:ro", reader, "tar", "-C", "/v", "-cf", "-", "."],
            os.path.join(vdir, safe(v) + ".tar"),
        )


def collect_host(out: str) -> None:
    hdir = os.path.join(out, "host")
    private_dir(hdir)
    if subprocess.run(["sh", "-c", "command -v journalctl"], stdout=subprocess.DEVNULL).returncode == 0:
        run(["journalctl", "--no-pager", "-o", "cat"], os.path.join(hdir, "journal.txt"), check=False)
    if os.path.isdir("/var/log"):
        tar_path("/var/log", os.path.join(hdir, "var-log.tar"))


def fetch(url: str, headers: dict | None = None, timeout: int = 30) -> bytes:
    if not url.startswith(("http://", "https://")):
        raise ValueError("an http:// or https:// URL")
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (scheme checked)
        return r.read()


def collect_loki(out: str, base: str, hours: float) -> None:
    """Every line Loki holds in the window, page by page, oldest first."""
    ldir = os.path.join(out, "loki")
    private_dir(ldir)
    end = int(time.time() * 1e9)
    start = end - int(hours * 3600 * 1e9)
    n = 0
    with open(os.path.join(ldir, "streams.jsonl"), "w", encoding="utf-8") as f:
        while start < end:
            # Loki takes one selector; `{job=~".+"}` matches every stream a
            # Promtail or Alloy config labels with a job, which is the norm.
            q = urllib.parse.urlencode({"query": '{job=~".+"}', "start": start, "end": end, "limit": 5000, "direction": "forward"})
            try:
                body = json.loads(fetch(f"{base.rstrip('/')}/loki/api/v1/query_range?{q}"))
            except (OSError, ValueError) as e:
                print(f"warning: loki: {e.__class__.__name__}", file=sys.stderr)
                return
            last = start
            got = 0
            for stream in body.get("data", {}).get("result", []):
                for ts, line in stream.get("values", []):
                    f.write(json.dumps({"labels": stream.get("stream", {}), "ts": ts, "line": line}) + "\n")
                    last = max(last, int(ts))
                    got += 1
            n += got
            if got < 5000:
                break
            start = last + 1
    print(f"loki: {n} lines")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--out", required=True, help="a new directory")
    p.add_argument("--export", action="append", default=[], help="regex of container names to `docker export`")
    p.add_argument("--skip-volume", action="append", default=[], help="regex of volume names to leave out")
    p.add_argument("--reader-image", default=DEFAULT_READER, help="image with tar that reads volumes")
    p.add_argument("--no-docker", action="store_true")
    p.add_argument("--no-host", action="store_true", help="skip the journal and /var/log")
    p.add_argument("--agent-home", action="append", default=[], help="a directory of the agent (repeatable)")
    p.add_argument("--path", action="append", default=[], help="another file or directory (repeatable)")
    p.add_argument("--loki", help="Loki's base URL")
    p.add_argument("--loki-hours", type=float, default=48)
    p.add_argument("--metrics", help="the /metrics URL")
    p.add_argument("--metrics-token-file", help="a file holding the metrics bearer token")
    a = p.parse_args(argv)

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
        if os.path.isdir(extra):
            tar_path(extra, dest)
        else:
            with tarfile.open(dest, "w") as t:
                t.add(extra, arcname=os.path.basename(extra))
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
            print(f"warning: metrics: {e.__class__.__name__}", file=sys.stderr)
    print(f"Collected into {a.out}. It holds secrets: delete it once the round is judged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
