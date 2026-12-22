#!/usr/bin/env python3
"""Source evidence only: Android 15 init dependency review, not boot proof."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess

FILES = {
    "init/first_stage_init.cpp": {
        "mounts": r'\bmount\s*\(',
        "device_nodes": r'\bmknod\s*\(',
        "first_stage": r'\bFirstStageMount\b|\bDoFirstStageMount\b',
        "selinux": r'\bselinux\b|selinux_setup',
    },
    "init/first_stage_mount.cpp": {
        "fstab": r'\bReadDefaultFstab\b|\bReadFstabFromDt\b|\bfstab\b',
        "logical_partitions": r'\bCreateLogicalPartitions\b|\bIsLogical\b|\bis_logical\b',
        "avb": r'\bAvbHandle\b|\bSetUpAvb\b|\bavb\b',
        "mount": r'\bMountPartition\b|\bfs_mgr_do_mount_one\b',
    },
    "init/selinux.cpp": {
        "policy": r'\bLoadPolicy\b|\bLoadSelinuxPolicy\b|\bselinux_android_load_policy\b',
        "enforcing": r'\bsecurity_setenforce\b|\bIsEnforcing\b',
    },
    "init/init.cpp": {
        "second_stage": r'\bSecondStageMain\b',
        "cgroups": r'\bCgroupSetup\b|\bSetTaskProfiles\b|\bcgroup\b',
        "property_service": r'\bStartPropertyService\b|\bPropertyInit\b',
    },
}

def fetch(sha, path):
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("invalid pinned source revision")
    url = f"https://android.googlesource.com/platform/system/core/+/{sha}/{path}?format=TEXT"
    raw = subprocess.check_output(
        ["curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
         "--max-filesize", "4194304", url], timeout=70)
    return base64.b64decode(b"".join(raw.split()), validate=True)

def inspect(path, data, patterns):
    lines = data.decode("utf-8").splitlines()
    matches = {}
    for key, pattern in patterns.items():
        matches[key] = [{"line": i + 1, "text": line.strip()}
                        for i, line in enumerate(lines) if re.search(pattern, line)]
    return dict(path=path, sha256=hashlib.sha256(data).hexdigest(),
                matches=matches)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("build/aosp15-priority-lock.json"))
    args = parser.parse_args()
    sha = json.loads(args.lock.read_text())["projects"]["platform/system/core"]
    sources = [inspect(path, fetch(sha, path), patterns)
               for path, patterns in FILES.items()]
    print(json.dumps(dict(schema=1, revision=sha, sources=sources,
                          source_review_only=True, init_runtime_verified=False,
                          r800_boot_tested=False, safe_to_flash=False), indent=2))

if __name__ == "__main__":
    main()
