#!/usr/bin/env python3
"""Stage narrowly selected historical fence changes in a disposable kernel tree."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DPU = "drivers/video/fbdev/exynos/dpu30/"
CORE = DPU + "decon_core.c"
HEADER = DPU + "decon.h"
FENCE = DPU + "fence.c"
EXPECTED = {CORE: ("2720", "3049"), HEADER: ("1492",), FENCE: ("68", "162")}

def subset(source):
    sections = re.split(r"(?=^diff --git )", source, flags=re.M)
    selected = {}
    for section in sections:
        if not section.startswith("diff --git "):
            continue
        path = section.splitlines()[0].split()[2][2:]
        if path not in EXPECTED:
            continue
        if path in selected:
            raise ValueError("Duplicate section: " + path)
        chunks = re.split(r"(?=^@@ )", section, flags=re.M)
        hunks = {}
        for chunk in chunks[1:]:
            m = re.match(r"@@ -(\d+)(?:,\d+)? \+", chunk)
            if not m:
                raise ValueError("Invalid hunk")
            if m[1] in hunks:
                raise ValueError("Duplicate hunk")
            hunks[m[1]] = chunk
        if any(start not in hunks for start in EXPECTED[path]):
            raise ValueError("Required historical hunk missing: " + path)
        # Strip original full-file blob IDs: this is an intentional partial patch.
        prefix = "\n".join(line for line in chunks[0].splitlines()
                           if not line.startswith("index ")) + "\n"
        selected[path] = prefix + "".join(hunks[start] for start in EXPECTED[path])
    if set(selected) != set(EXPECTED):
        raise ValueError("Incomplete fence patch")
    return "".join(selected[path] for path in EXPECTED)

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   text=True, timeout=60)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    if git(root, "rev-parse", "HEAD").strip() != PIN:
        raise ValueError("Unexpected kernel revision")
    if git(root, "diff", "--name-only", "HEAD", "--", *EXPECTED).strip():
        raise ValueError("Fence source already modified")
    patch = subset(a.patch.read_text())
    target = a.report.with_name("r800-fence-selected.patch")
    target.write_text(patch)
    git(root, "apply", "--check", str(target.resolve()))
    git(root, "apply", str(target.resolve()))
    changed = set(git(root, "diff", "--name-only", "HEAD", "--", *EXPECTED).splitlines())
    if changed != set(EXPECTED):
        raise ValueError("Unexpected fence source changes")
    result = dict(schema=1, revision=PIN, selected_hunks=EXPECTED,
        patch_sha256=hashlib.sha256(patch.encode()).hexdigest(),
        source_sha256={path: hashlib.sha256((root/path).read_bytes()).hexdigest()
                       for path in EXPECTED},
        display_power_changes_applied=False, source_prepared=True,
        compiled=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
