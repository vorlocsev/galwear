#!/usr/bin/env python3
"""Read-only cross-reference of R800 panel power candidates; no DT mutation."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PANEL = "/exynos_panel"
TIMING = "/s6e36w3x01_large"
DSIM = "/dsim@0x148E0000"
DECON = "/decon_f@0x148B0000"
BANK = "/pinctrl@139B0000"
PMIC = "/speedy@11A20000/s2mpw02mfd@00/regulators"

def read(dtb, node, prop, kind):
    return subprocess.check_output(
        ["fdtget", "-t", kind, str(dtb), node, prop], text=True, timeout=10).strip()

def cells(dtb, node, prop):
    return [int(value, 16) for value in read(dtb, node, prop, "x").split()]

def cell(dtb, node, prop):
    values = cells(dtb, node, prop)
    if len(values) != 1:
        raise ValueError(f"Expected single cell: {node}/{prop}")
    return values[0]

def inspect(dtb):
    if not dtb.is_file() or dtb.is_symlink() or dtb.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Invalid DTB")
    if read(dtb, "/", "model", "s") != "GALILEO-LARGE-BT":
        raise ValueError("Unexpected board model")
    panel_id = cell(dtb, PANEL, "ddi_id")
    if panel_id != 0x407052 or cell(dtb, TIMING, "id") != panel_id:
        raise ValueError("Unexpected panel ID")
    if cell(dtb, PANEL, "lcd_info") != cell(dtb, TIMING, "phandle"):
        raise ValueError("Panel timing phandle mismatch")
    gpio = cells(dtb, TIMING, "gpios")
    if gpio != cells(dtb, DSIM, "gpios") or len(gpio) != 12:
        raise ValueError("Panel/DSIM GPIO lists disagree")
    bank = BANK + "/gpg3"
    if cell(dtb, bank, "#gpio-cells") != 2 or gpio[:2] != [cell(dtb, bank, "phandle"), 1]:
        raise ValueError("Expected historical reset candidate gpg3-1")
    states = {}
    for name, ds_prop, dc_prop in (("disp-rst-prev", "pinctrl-1", "pinctrl-0"),
                                   ("disp-rst-in", "pinctrl-2", "pinctrl-1")):
        path = BANK + "/" + name
        handle = cell(dtb, path, "phandle")
        if (read(dtb, path, "samsung,pins", "s") != "gpg3-1"
                or handle not in cells(dtb, DSIM, ds_prop)
                or handle not in cells(dtb, DECON, dc_prop)):
            raise ValueError("Reset pinctrl cross-reference mismatch")
        states[name] = dict(path=path, phandle=handle,
                            pin_function=cell(dtb, path, "samsung,pin-function"),
                            pin_con_pdn=cell(dtb, path, "samsung,pin-con-pdn"))
    rails = {}
    for number, name, voltage in ((21, "1p8v", 1800000), (20, "3p3v", 3300000)):
        path = PMIC + "/LDO" + str(number)
        regulator = read(dtb, path, "regulator-name", "s")
        low = cell(dtb, path, "regulator-min-microvolt")
        high = cell(dtb, path, "regulator-max-microvolt")
        if regulator != "vdd_ldo" + str(number) or not low <= voltage <= high:
            raise ValueError("Historical regulator candidate mismatch")
        rails[name] = dict(path=path, regulator=regulator, phandle=cell(dtb, path, "phandle"),
                           min_microvolt=low, max_microvolt=high,
                           proposed_microvolt=voltage,
                           consumer_mapping_verified=False)
    return dict(schema=1, model="GALILEO-LARGE-BT", panel_id=hex(panel_id),
                dtb_sha256=hashlib.sha256(dtb.read_bytes()).hexdigest(),
                reset_candidate=dict(bank=bank, pin=1, raw_gpio_cells=gpio[:3],
                                     matching_gpio_lists=True, pinctrl_states=states,
                                     gpio_polarity_verified=False,
                                     physical_mapping_verified=False),
                supply_candidates=rails,
                supply_mapping_basis="historical panel source comment plus regulator ranges; not independent Samsung source verification",
                original_samsung_source_verified=False,
                candidate_bindings_applied=False, voltage_programmed=False,
                power_sequence_verified=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dtb", type=Path)
    a = p.parse_args()
    print(json.dumps(inspect(a.dtb), indent=2))

if __name__ == "__main__":
    main()
