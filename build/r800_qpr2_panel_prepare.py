#!/usr/bin/env python3
"""Stage historical R800 AMOLED panel for object compilation only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DPU = "drivers/video/fbdev/exynos/dpu30"
PANEL = DPU + "/panels/panel-samsung-s6e36w3x01.c"
KBUILD = DPU + "/panels/Makefile"
KCONFIG = DPU + "/Kconfig"
SHARED = (DPU + "/decon_core.c", DPU + "/dsim_drv.c",
          DPU + "/cal_9110/dsim_reg.c", DPU + "/fence.c",
          DPU + "/panels/exynos_panel_drv.c",
          DPU + "/panels/exynos_panel_drv.h")

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   text=True, timeout=60)

def panel_kbuild(text):
    if "panel-samsung-s6e36w3x01.o" in text:
        raise ValueError("Panel already registered")
    if not re.search(r"(?m)^obj-\$\(CONFIG_EXYNOS_COMMON_PANEL\)[ \t]*\+=", text):
        raise ValueError("Common panel Kbuild mapping missing")
    return text.rstrip() + "\nobj-$(CONFIG_EXYNOS_COMMON_PANEL) += panel-samsung-s6e36w3x01.o\n"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    if git(root, "rev-parse", "HEAD").strip() != PIN:
        raise ValueError("Unexpected QPR2 revision")
    if git(root, "diff", "--name-only", "HEAD", "--", DPU).strip():
        raise ValueError("Display source already changed")
    if (root/PANEL).exists() or (root/PANEL).is_symlink():
        raise ValueError("Panel source already exists")
    before = {path: hashlib.sha256((root/path).read_bytes()).hexdigest()
              for path in SHARED}
    mapping = panel_kbuild((root/KBUILD).read_text())
    patch = a.patch.resolve(strict=True)
    git(root, "apply", "--check", "--include=" + PANEL, str(patch))
    git(root, "apply", "--include=" + PANEL, str(patch))
    (root/KBUILD).write_text(mapping)
    source = (root/PANEL).read_text()
    if not re.search(r"\.id\s*=\s*\{\s*0x407052\s*,", source):
        raise ValueError("Expected historical R800 panel ID missing")
    if any(hashlib.sha256((root/path).read_bytes()).hexdigest() != digest
           for path, digest in before.items()):
        raise ValueError("Shared display source changed")
    changed = set(git(root, "diff", "--name-only", "HEAD", "--", DPU).splitlines())
    if changed != {KBUILD}:
        raise ValueError("Unexpected tracked display changes")
    result = dict(schema=1, revision=PIN, panel="S6E36W3X01",
        historical_panel_id="0x407052", source_sha256=hashlib.sha256((root/PANEL).read_bytes()).hexdigest(),
        shared_source_sha256=before, shared_display_code_unchanged=True,
        panel_registered_in_dispatcher=False, compile_verified=False,
        panel_power_sequence_verified=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
