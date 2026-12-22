#!/usr/bin/env python3
"""Compare compiled DTBs, not hardware compatibility or boot readiness."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess

def get(dtb, *args):
    n = 2 if args[0] == "-t" else 1
    return subprocess.check_output(["fdtget", *args[:n], str(dtb), *args[n:]],
                                   text=True, timeout=10).strip()

def inspect(dtb):
    if not dtb.is_file() or dtb.is_symlink() or dtb.stat().st_size > 8*1024*1024:
        raise ValueError("Invalid DTB input")
    raw = dtb.read_bytes()
    if len(raw) < 40:
        raise ValueError("Truncated DTB")
    magic, total = struct.unpack_from(">II", raw)
    if magic != 0xd00dfeed or not 40 <= total <= len(raw):
        raise ValueError("Invalid DTB header")
    nodes = defaultdict(list)
    stack = [("/", True)]
    count = 0
    while stack:
        path, parent_enabled = stack.pop()
        count += 1
        if count > 10000:
            raise ValueError("DTB node limit exceeded")
        props = set(get(dtb, "-p", path).splitlines())
        status = get(dtb, "-t", "s", path, "status") if "status" in props else "okay"
        enabled = parent_enabled and status in ("okay", "ok")
        if "compatible" in props:
            for compat in get(dtb, "-t", "s", path, "compatible").split():
                nodes[compat].append(dict(path=path, enabled=enabled))
        for child in get(dtb, "-l", path).splitlines():
            if child:
                stack.append((path.rstrip("/") + "/" + child, enabled))
    root_props = get(dtb, "-p", "/").splitlines()
    model = get(dtb, "-t", "s", "/", "model") if "model" in root_props else None
    return dict(model=model, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                node_count=count, compatible=dict(sorted(nodes.items())))

def compare(pixel, r800):
    if r800["model"] != "GALILEO-LARGE-BT":
        raise ValueError("Wrong R800 board model")
    a = {k for k, nodes in pixel["compatible"].items() if any(n["enabled"] for n in nodes)}
    b = {k for k, nodes in r800["compatible"].items() if any(n["enabled"] for n in nodes)}
    if not a or not b:
        raise ValueError("Empty enabled compatible inventory")
    return dict(schema=1, pixel_watch=pixel, r800=r800,
                common_enabled_compatible=sorted(a & b),
                pixel_only_enabled_compatible=sorted(a - b),
                r800_only_enabled_compatible=sorted(b - a),
                driver_binding_verified=False, dtb_hardware_compatible=False,
                r800_boot_tested=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("pixel_dtb", type=Path)
    p.add_argument("r800_dtb", type=Path)
    a = p.parse_args()
    print(json.dumps(compare(inspect(a.pixel_dtb), inspect(a.r800_dtb)), indent=2))

if __name__ == "__main__":
    main()
