#!/usr/bin/env python3
"""Stage historical DSIM transport fixes, excluding power and timing changes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DRIVER = "drivers/video/fbdev/exynos/dpu30/dsim_drv.c"
STARTS = (436, 549, 578, 595, 617, 641, 655, 688)

def subset(source):
    sections = [s for s in re.split(r"(?=^diff --git )", source, flags=re.M)
                if s.startswith("diff --git a/" + DRIVER + " b/" + DRIVER + "\n")]
    if len(sections) != 1:
        raise ValueError("Expected one DSIM patch section")
    chunks = re.split(r"(?=^@@ )", sections[0], flags=re.M)
    hunks = {}
    for chunk in chunks[1:]:
        m = re.match(r"@@ -(\d+)(?:,\d+)? \+", chunk)
        if not m or int(m[1]) in hunks:
            raise ValueError("Invalid or duplicate hunk")
        hunks[int(m[1])] = chunk
    if not set(STARTS) <= hunks.keys():
        raise ValueError("Missing DSIM transport hunk")
    prefix = "\n".join(line for line in chunks[0].splitlines()
                       if not line.startswith("index ")) + "\n"
    return prefix + "".join(hunks[start] for start in STARTS)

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
    if git(root, "diff", "--name-only", "HEAD", "--", DRIVER).strip():
        raise ValueError("DSIM source already modified")
    patch = subset(a.patch.read_text())
    target = a.report.with_name("r800-dsim-selected.patch")
    target.write_text(patch)
    git(root, "apply", "--check", str(target.resolve()))
    git(root, "apply", str(target.resolve()))
    if git(root, "diff", "--name-only", "HEAD", "--", DRIVER).strip() != DRIVER:
        raise ValueError("DSIM change missing")
    result = dict(schema=1, revision=PIN, selected_hunks=STARTS,
        patch_sha256=hashlib.sha256(patch.encode()).hexdigest(),
        source_sha256=hashlib.sha256((root/DRIVER).read_bytes()).hexdigest(),
        source_prepared=True, power_timing_changes_applied=False,
        compiled=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
