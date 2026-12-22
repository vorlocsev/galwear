#!/usr/bin/env python3
"""Stage an opt-in TE experiment in the existing DSIM transport tree."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DRIVER = "drivers/video/fbdev/exynos/dpu30/dsim_drv.c"
ANCHOR = "static int dsim_enable(struct dsim_device *dsim)\n"
CALL = """	else if (prev_state != DSIM_STATE_INIT)
		dsim_call_panel_ops(dsim, EXYNOS_PANEL_IOC_DISPLAYON, NULL);
"""
WRAPPER = """/* Experimental R800 TE init override; immutable and off by default. */
static bool r800_te_init;
module_param(r800_te_init, bool, 0444);

static int r800_te_displayon(struct dsim_device *dsim)
{
	u32 saved0, saved1;
	int ret;

	/* Caller owns the existing display state transition. Do not hold
	 * cmd_lock over the panel ioctl: panel commands acquire it themselves.
	 */
	saved0 = dsim_read(dsim->id, DSIM_CMD_TE_CTRL0);
	saved1 = dsim_read(dsim->id, DSIM_CMD_TE_CTRL1);
	dsim_write(dsim->id, DSIM_CMD_TE_CTRL0, 0);
	dsim_write(dsim->id, DSIM_CMD_TE_CTRL1, 0);
	ret = dsim_call_panel_ops(dsim, EXYNOS_PANEL_IOC_DISPLAYON, NULL);
	dsim_write(dsim->id, DSIM_CMD_TE_CTRL0, saved0);
	dsim_write(dsim->id, DSIM_CMD_TE_CTRL1, saved1);
	return ret;
}

"""
REPLACEMENT = """	else if (prev_state != DSIM_STATE_INIT) {
		if (r800_te_init && prev_state == DSIM_STATE_OFF &&
				!IS_ERR_OR_NULL(dsim->panel) &&
				dsim->panel->lcd_info.id == 0x407052 &&
				dsim->panel->lcd_info.mode == DECON_MIPI_COMMAND_MODE &&
				dsim->panel->lcd_info.xres == 360 &&
				dsim->panel->lcd_info.yres == 360 &&
				dsim->panel->lcd_info.data_lane == 1) {
			ret = r800_te_displayon(dsim);
			if (ret < 0)
				goto out;
		} else {
			dsim_call_panel_ops(dsim, EXYNOS_PANEL_IOC_DISPLAYON, NULL);
		}
	}
"""

def prepare(source):
    if "r800_te_init" in source or "r800_te_displayon" in source:
        raise ValueError("TE experiment already present")
    if source.count(ANCHOR) != 1:
        raise ValueError("Unexpected DSIM enable function")
    start = source.index(ANCHOR)
    end = source.index("\n}\n", start) + 3
    body = source[start:end]
    if body.count(CALL) != 1:
        raise ValueError("Unexpected display-on call")
    body = body.replace(CALL, REPLACEMENT, 1)
    return source[:start] + WRAPPER + body + source[end:]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--transport-report", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    actual = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                     text=True, timeout=30).strip()
    if actual != PIN:
        raise ValueError("Unexpected kernel revision")
    driver = root / DRIVER
    previous = json.loads(a.transport_report.read_text())
    if previous["revision"] != PIN or hashlib.sha256(driver.read_bytes()).hexdigest() != previous["source_sha256"]:
        raise ValueError("DSIM transport source identity mismatch")
    driver.write_text(prepare(driver.read_text()))
    result = dict(schema=1, revision=PIN, exact_panel_id="0x407052",
        transition="OFF-to-ON", opt_in_parameter="r800_te_init",
        enabled_by_default=False, register_snapshot="local",
        restore_after_ioctl=True, propagate_ioctl_error=True,
        source_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
        source_prepared=True, doze_override_applied=False,
        power_sequence_changes_applied=False, concurrency_verified=False,
        runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
