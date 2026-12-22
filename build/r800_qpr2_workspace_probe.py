#!/usr/bin/env python3
"""Resolve Google QPR2 build components; inspect only, never build or flash."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

BASE = "https://android.googlesource.com/"
TAG = "refs/tags/android-wear-15.0.0_r0.11"
BRANCH = "refs/heads/android-exynos-r11-4.19-android15-qpr2"
PROJECTS = (
    "kernel/exynos", "kernel/exynos-modules/config",
    "kernel/exynos-modules/devicetree", "kernel/exynos-modules/drivers",
    "kernel/build", "kernel/prebuilts/build-tools",
    "platform/prebuilts/misc", "platform/prebuilts/clang/host/linux-x86",
    "kernel/manifest",
)

def resolve(project):
    raw = subprocess.check_output(["git", "ls-remote", BASE + project,
        TAG, TAG + "^{}", BRANCH], text=True, timeout=90)
    refs = {}
    for line in raw.splitlines():
        sha, ref = line.split("\t")
        if not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError("Invalid remote object")
        refs[ref] = sha
    return dict(project=project, tag_object=refs.get(TAG),
                tagged_revision=refs.get(TAG+"^{}", refs.get(TAG)),
                branch_revision=refs.get(BRANCH))

def fetch(project, revision, path, mode="TEXT"):
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid revision")
    url = f"{BASE}{project}/+/{revision}/{path}?format={mode}"
    raw = subprocess.check_output(["curl", "--fail", "--silent", "--show-error",
        "--location", "--proto", "=https", "--proto-redir", "=https",
        "--max-time", "90", "--max-filesize", "4194304", url], timeout=100)
    if mode == "JSON":
        if not raw.startswith(b")]}'\n"):
            raise ValueError("Unexpected Gitiles JSON envelope")
        return json.loads(raw.split(b"\n", 1)[1])
    return base64.b64decode(b"".join(raw.split()), validate=True)

def main():
    root = Path(__file__).resolve().parents[1]
    pin = json.loads((root/"src/kernel/r800-qpr2-reference.json").read_text())
    refs = {p: resolve(p) for p in PROJECTS}
    if refs["kernel/exynos"]["tagged_revision"] != pin["commit"]:
        raise ValueError("Kernel release pin mismatch")
    sources = {}
    for project, paths in {
        "kernel/exynos-modules/config": ["build.config", "r11_defconfig"],
        "kernel/exynos-modules/devicetree": ["Makefile", "r11.dts"],
        "kernel/build": ["build.sh"],
    }.items():
        revision = refs[project]["tagged_revision"]
        if not revision:
            raise ValueError("Missing release tag: " + project)
        for path in paths:
            data = fetch(project, revision, path)
            lines = data.decode("utf-8").splitlines()
            sources[project+"/"+path] = dict(sha256=hashlib.sha256(data).hexdigest(),
                selected_lines=[line for line in lines if re.search(
                    r"^(?:ARCH|DEFCONFIG|KERNEL_DIR|CLANG_PREBUILT_BIN|CROSS_COMPILE|CONFIG_ANDROID_BINDER|CONFIG_COMPAT|CONFIG_UCLAMP|CONFIG_EROFS|CONFIG_EXT4|CONFIG_CGROUP)", line)])
    drivers = "kernel/exynos-modules/drivers"
    rev = refs[drivers]["tagged_revision"]
    if not rev:
        raise ValueError("Missing driver release tag")
    wifi = fetch(drivers, rev, "net/wireless/bcmdhd/", "JSON")
    names = sorted(e["name"] for e in wifi["entries"])
    manifest = refs["kernel/manifest"]
    report = dict(schema=1, projects=list(refs.values()), sources=sources,
        wifi_external_entries=names,
        official_manifest_revision=manifest["tagged_revision"] or manifest["branch_revision"],
        workspace_synced=False, baseline_built=False,
        r800_hardware_tested=False, safe_to_flash=False)
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
