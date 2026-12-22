#!/usr/bin/env python3
"""Stage R800-specific DSIM link options in pinned QPR2, for compile/link only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DRIVER = "drivers/video/fbdev/exynos/dpu30/cal_9110/dsim_reg.c"
ANCHOR = """static void dsim_reg_set_config(u32 id, struct exynos_panel_info *lcd_info,
		struct dsim_clks *clks)
{
"""
PARAM = """/* Experimental R800 link options; off by default, immutable after boot. */
static bool r800_dsim_timing;
module_param(r800_dsim_timing, bool, 0444);

"""
DECL = """	int idx;
"""
PROFILE = """	/* Limit historical link options to the known R800 panel geometry. */
	bool r800_profile = r800_dsim_timing && lcd_info->id == 0x407052 &&
		lcd_info->mode == DECON_MIPI_COMMAND_MODE &&
		lcd_info->xres == 360 && lcd_info->yres == 360 &&
		lcd_info->data_lane == 1;
"""
REPLACEMENTS = (
    ("dsim_reg_enable_noncont_clock(id, 1);",
     "dsim_reg_enable_noncont_clock(id, !r800_profile);"),
    ("dsim_reg_set_cmd_transfer_mode(id, 1);",
     "dsim_reg_set_cmd_transfer_mode(id, !r800_profile);"),
    ("dsim_reg_set_config_options(id, lcd_info->data_lane -1, 1,\n"
     "\t\t\t1, DSIM_PIXEL_FORMAT_RGB24, 0);",
     "dsim_reg_set_config_options(id, lcd_info->data_lane -1, !r800_profile,\n"
     "\t\t\t!r800_profile, DSIM_PIXEL_FORMAT_RGB24, 0);"),
)

def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Unexpected source anchor: " + old[:80])
    return text.replace(old, new, 1)

def prepare(source):
    if "r800_dsim_timing" in source:
        raise ValueError("Timing profile already present")
    start = source.index(ANCHOR)
    end = source.index("\n}\n", start) + 3
    body = source[start:end]
    body = once(body, DECL, DECL + PROFILE)
    for old, new in REPLACEMENTS:
        body = once(body, old, new)
    result = source[:start] + PARAM + body + source[end:]
    if "#include <linux/moduleparam.h>" not in result:
        result = once(result, '#include "../dsim.h"',
                      '#include <linux/moduleparam.h>\n#include "../dsim.h"')
    return result

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   text=True, timeout=60)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    if git(root, "rev-parse", "HEAD").strip() != PIN:
        raise ValueError("Unexpected QPR2 revision")
    if git(root, "diff", "--name-only", "HEAD", "--", DRIVER).strip():
        raise ValueError("DSIM register source already modified")
    driver = root / DRIVER
    old = driver.read_text()
    new = prepare(old)
    driver.write_text(new)
    result = dict(schema=1, revision=PIN, exact_panel_id="0x407052",
        mode="command", resolution=[360, 360], data_lanes=1,
        opt_in_parameter="r800_dsim_timing", enabled_by_default=False,
        historical_options=["continuous_clock", "lpdt_off", "eotp_off", "per_frame_read_off"],
        source_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
        source_prepared=True, te_override_applied=False,
        power_sequence_changes_applied=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
