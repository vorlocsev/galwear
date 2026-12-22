#!/usr/bin/env python3
"""Fail closed on incomplete R800 panel power bindings; offline link only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
DRIVER = "drivers/video/fbdev/exynos/dpu30/panels/exynos_panel_drv.c"
MUX = "bool check_mux_state(struct exynos_panel_device *panel)\n"
RESET = "static int exynos_panel_reset(struct exynos_panel_device *panel)\n"
POWER = "static int exynos_panel_set_power(struct exynos_panel_device *panel, bool on)\n"
HELPERS = """/* R800 power contract: never infer a reset GPIO or regulator from
 * a missing binding. The panel ID is available before lcd_info is parsed.
 */
static bool r800_panel_power_target(struct exynos_panel_device *panel)
{
	u32 id;
	struct device_node *np = panel->dev->of_node;

	return np && !of_property_read_u32(np, "ddi_id", &id) &&
		id == 0x407052;
}

static bool r800_panel_reset_bound(struct exynos_panel_device *panel)
{
	return of_find_property(panel->dev->of_node, "gpios", NULL) &&
		gpio_is_valid(panel->res.lcd_reset);
}

static bool r800_panel_power_bound(struct exynos_panel_device *panel)
{
	struct device_node *np = panel->dev->of_node;

	return r800_panel_reset_bound(panel) &&
		of_find_property(np, "1p8v-supply", NULL) &&
		of_find_property(np, "3p3v-supply", NULL) &&
		!IS_ERR_OR_NULL(panel->res.regulator[0]) &&
		!IS_ERR_OR_NULL(panel->res.regulator[1]);
}

"""
MUX_GUARD = """	/* R800 has no display mux in its historical board description. */
	if (r800_panel_power_target(panel) &&
			!of_find_property(panel->dev->of_node, "mux-gpios", NULL))
		return true;
	if (r800_panel_power_target(panel) &&
			(!gpio_is_valid(res->mux_select) ||
			 !gpio_is_valid(res->mux_output_enable)))
		return false;
"""
RESET_GUARD = """	if (r800_panel_power_target(panel) && !r800_panel_reset_bound(panel))
		return -ENODEV;

"""
POWER_GUARD = """	if (r800_panel_power_target(panel) && !r800_panel_power_bound(panel))
		return -ENODEV;

"""

def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("Unexpected source anchor: " + old[:80])
    return source.replace(old, new, 1)

def within(source, anchor, old, new):
    if source.count(anchor) != 1:
        raise ValueError("Unexpected function")
    start = source.index(anchor)
    end = source.index("\n}\n", start) + 3
    return source[:start] + once(source[start:end], old, new) + source[end:]

def prepare(source):
    if "r800_panel_power_target" in source:
        raise ValueError("Power guard already present")
    source = once(source, MUX, HELPERS + MUX)
    source = within(source, MUX, "\tval = gpio_get_value(res->mux_select);",
                    MUX_GUARD + "\tval = gpio_get_value(res->mux_select);")
    source = within(source, RESET, "\tcheck_mux_state(panel);",
                    RESET_GUARD + "\tcheck_mux_state(panel);")
    source = within(source, POWER, "\tif (on) {",
                    POWER_GUARD + "\tif (on) {")
    return source

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--registration-report", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                       text=True, timeout=30).strip()
    if revision != PIN:
        raise ValueError("Unexpected kernel revision")
    driver = root / DRIVER
    previous = json.loads(a.registration_report.read_text())
    if previous["revision"] != PIN or hashlib.sha256(driver.read_bytes()).hexdigest() != previous["source_sha256"][DRIVER]:
        raise ValueError("Panel registration source identity mismatch")
    driver.write_text(prepare(driver.read_text()))
    result = dict(schema=1, revision=PIN, exact_panel_id="0x407052",
        missing_reset_rejected=True, missing_supplies_rejected=True,
        absent_mux_skipped=True, source_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
        source_prepared=True, power_sequence_validated=False,
        regulator_ownership_verified=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
