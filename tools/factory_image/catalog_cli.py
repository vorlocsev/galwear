"""Analyze explicitly selected extracted libraries; never execute them."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from elf_dynamic import inspect_dynamic
from dependency_graph import build_graph
from soong_plan import generate

def catalog(root, members):
    root = Path(root).resolve(strict=True)
    records = []
    for member in sorted(set(members)):
        if not re.fullmatch(r"(?:system|vendor)/lib(?:64)?/[A-Za-z0-9_.+-]+\.so", member):
            raise ValueError("Unsupported member path")
        path = root
        for part in member.split("/"):
            path = path / part
            if path.is_symlink():
                raise ValueError("Symbolic link rejected")
        if not path.is_file() or path.stat().st_size > 256 * 1024**2:
            raise ValueError("Expected bounded regular file")
        h = hashlib.sha256()
        with path.open("rb") as src:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                h.update(chunk)
        records.append({"path": member, "sha256": h.hexdigest(), **inspect_dynamic(path)})
    if not records:
        raise ValueError("No libraries selected")
    graph = build_graph(records)
    try:
        blueprint = generate(records)
        blocker = None
    except ValueError as exc:
        blueprint = None
        blocker = str(exc)
    return {"schema": 1, "records": records, "graph": graph,
            "blueprint": blueprint, "blueprint_blocker": blocker,
            "soong_build_verified": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root")
    parser.add_argument("members", nargs="+")
    args = parser.parse_args()
    print(json.dumps(catalog(args.root, args.members), indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
