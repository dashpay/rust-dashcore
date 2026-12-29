#!/usr/bin/env python3
"""sbom.py CARGO_LOCK COMMIT BIN_PACKAGE... < `cargo metadata`: a CycloneDX 1.5 bill of materials of
the crates the packages are built from, build dependencies included and test ones not."""

import json
import sys
import tomllib


def main():
    lock_path, commit, *roots = sys.argv[1:]
    meta = json.load(sys.stdin)
    with open(lock_path, "rb") as lock:
        locked = tomllib.load(lock)["package"]
    checksums = {(p["name"], p["version"], p.get("source")): p.get("checksum") for p in locked}
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    def uses(node):
        for dep in nodes[node]["deps"]:
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"]):
                yield dep["pkg"]

    todo = [i for i, p in packages.items() if p["source"] is None and p["name"] in roots]
    assert len(todo) == len(roots), roots
    seen = set(todo)
    while todo:
        for dep in uses(todo.pop()):
            if dep not in seen:
                seen.add(dep)
                todo.append(dep)

    def ref(node):
        p = packages[node]
        purl = f"pkg:cargo/{p['name']}@{p['version']}"
        source = p["source"]
        if source is None:
            return f"{purl}?vcs_url=git+https://github.com/dashpay/rust-dashcore@{commit}"
        if source.startswith("git+"):
            url, _, rev = source.partition("#")
            return f"{purl}?vcs_url={url.partition('?')[0]}@{rev}"
        return purl

    def component(node):
        p = packages[node]
        out = {
            "type": "application" if p["source"] is None and p["name"] in roots else "library",
            "bom-ref": ref(node),
            "name": p["name"],
            "version": p["version"],
            "purl": ref(node),
        }
        if p["license"]:
            out["licenses"] = [{"expression": p["license"].replace("/", " OR ")}]
        checksum = checksums[p["name"], p["version"], p["source"]]
        if checksum:
            out["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        return out

    order = sorted(seen, key=ref)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [component(node) for node in order],
        "dependencies": [
            {"ref": ref(node), "dependsOn": sorted({ref(dep) for dep in uses(node)})} for node in order
        ],
    }
    json.dump(bom, sys.stdout, indent=1)
    print()


main()
