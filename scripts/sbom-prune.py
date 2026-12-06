#!/usr/bin/env python3
"""Keep in a CycloneDX SBOM only the crates the release is built from.

cargo-cyclonedx (0.5.10) reads `cargo metadata`, whose dependency graph
includes optional dependencies that no enabled feature turns on, and the
dev-dependencies and theirs. It lists them as `required`, so the
v0.4.0 SBOM named `ring` although no binary contains it (upstream:
CycloneDX/cyclonedx-rust-cargo#766 and #877).

`cargo tree` applies features. The release workflow runs

    cargo tree --locked --target all --all-features -e normal,build \
        --prefix none -f '{p}'

and passes its output here. This script removes every component that is not
in that list, and every reference to one in `dependencies`, and rewrites the
SBOM in place. It stops, writing nothing, if a crate in the list is missing
from the SBOM (a crate the release is built from must never be dropped), if
two components share a name and version, or if the result refers to a
component it does not hold.

Usage: sbom-prune.py SBOM.cdx.json CARGO_TREE_OUTPUT
"""

import json
import re
import sys

LINE = re.compile(r"^([A-Za-z0-9_-]+) v(\S+)")


def built_crates(path):
    """`name@version` of each line of `cargo tree --prefix none -f '{p}'`."""
    built = set()
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            m = LINE.match(line)
            if not m:
                sys.exit(f"sbom-prune: unexpected cargo tree line: {line!r}")
            built.add(f"{m.group(1)}@{m.group(2)}")
    return built


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip().splitlines()[-1])
    sbom_path, tree_path = sys.argv[1], sys.argv[2]
    built = built_crates(tree_path)
    with open(sbom_path, encoding="utf-8") as f:
        sbom = json.load(f)

    root = sbom["metadata"]["component"]
    built.discard(f"{root['name']}@{root['version']}")

    components = sbom.get("components", [])
    seen = set()
    for c in components:
        key = f"{c['name']}@{c['version']}"
        if key in seen:
            sys.exit(f"sbom-prune: two components are {key}; cannot tell them apart")
        seen.add(key)
    missing = sorted(built - seen)
    if missing:
        sys.exit(f"sbom-prune: crates the release is built from are not in the SBOM: {missing}")

    kept = [c for c in components if f"{c['name']}@{c['version']}" in built]
    removed = sorted(f"{c['name']}@{c['version']}" for c in components if c not in kept)
    refs = {root["bom-ref"]} | {c["bom-ref"] for c in kept}

    dependencies = []
    for d in sbom.get("dependencies", []):
        if d["ref"] not in refs:
            continue
        entry = dict(d)
        if "dependsOn" in d:
            entry["dependsOn"] = [r for r in d["dependsOn"] if r in refs]
        dependencies.append(entry)
    for d in dependencies:
        for r in [d["ref"], *d.get("dependsOn", [])]:
            if r not in refs:
                sys.exit(f"sbom-prune: dependency refers to a missing component: {r}")

    sbom["components"] = kept
    sbom["dependencies"] = dependencies
    with open(sbom_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(sbom, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"sbom-prune: kept {len(kept)} components, removed {len(removed)} not in the build:")
    for r in removed:
        print(f"  {r}")


if __name__ == "__main__":
    main()
