#!/usr/bin/env python3
"""Register the R800 panel by exact ID in disposable QPR2 source, no boot."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DPU = "drivers/video/fbdev/exynos/dpu30"
DISPATCH = DPU + "/panels/exynos_panel_drv.c"
HEADER = DPU + "/panels/exynos_panel_drv.h"
PANEL = DPU + "/panels/panel-samsung-s6e36w3x01.c"
ANCHOR = """static int exynos_panel_register_ops(struct exynos_panel_device *panel)
{
	int i, j;
	bool found = false;
"""
EXTERN = "extern struct exynos_panel_ops panel_s6e36w3x01_ops;"
REGISTER = """
	/* GalWear compile/link experiment: match only the exact R800 panel ID.
	 * Do not interpret the historical 0xffffff placeholders as matches.
	 */
	if (panel->lcd_info.id == 0x407052) {
		panel->ops = &panel_s6e36w3x01_ops;
		panel->id_index = 0;
		return 0;
	}
"""

def register(source, header):
    if source.count(ANCHOR) != 1 or "panel_s6e36w3x01_ops" in source or EXTERN in header:
        raise ValueError("Unexpected panel dispatcher or duplicate registration")
    anchor = "extern struct exynos_panel_ops panel_hb120blx01_ops;"
    if header.count(anchor) != 1:
        raise ValueError("Unexpected panel declaration")
    return (source.replace(ANCHOR, ANCHOR + REGISTER, 1),
            header.replace(anchor, anchor + "\n" + EXTERN, 1))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--source-report", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    actual = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                     text=True, timeout=30).strip()
    if actual != PIN:
        raise ValueError("Unexpected QPR2 revision")
    previous = json.loads(a.source_report.read_text())
    if previous["revision"] != PIN or digest(root/PANEL) != previous["source_sha256"]:
        raise ValueError("Panel source identity mismatch")
    for path, sha in previous["shared_source_sha256"].items():
        if digest(root/path) != sha:
            raise ValueError("Unexpected shared display modification: " + path)
    source, header = register((root/DISPATCH).read_text(), (root/HEADER).read_text())
    (root/DISPATCH).write_text(source)
    (root/HEADER).write_text(header)
    report = dict(schema=1, revision=PIN, exact_panel_id="0x407052",
        source_sha256={path: digest(root/path) for path in (PANEL, DISPATCH, HEADER)},
        registration_source_prepared=True, power_sequence_changes_applied=False,
        linked_into_image=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(report, indent=2)+"\n")

if __name__ == "__main__":
    main()
