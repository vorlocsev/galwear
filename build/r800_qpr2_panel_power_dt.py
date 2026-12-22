#!/usr/bin/env python3
"""Read-only panel binding contract for historical R800 DTB."""
import argparse
import json
from pathlib import Path
import subprocess

def get(dtb, *args):
    return subprocess.check_output(["fdtget", *args[:1], str(dtb), *args[1:]],
                                   text=True, timeout=10).strip()

def inspect(dtb):
    if not dtb.is_file() or dtb.is_symlink():
        raise ValueError("Invalid DTB")
    node = "/exynos_panel"
    panel_id = subprocess.check_output(["fdtget", "-t", "x", str(dtb), node, "ddi_id"],
                                      text=True, timeout=10).strip()
    if panel_id != "407052":
        raise ValueError("Unexpected panel ID")
    props = set(get(dtb, "-p", node).splitlines())
    required = {"gpios", "1p8v-supply", "3p3v-supply"}
    missing = sorted(required - props)
    return dict(schema=1, node=node, panel_id="0x407052",
                present_required_properties=sorted(required & props),
                missing_required_properties=missing,
                mux_property_present="mux-gpios" in props,
                required_properties_present=not missing,
                reset_gpio_verified=False, regulator_mapping_verified=False,
                power_sequence_verified=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dtb", type=Path)
    a = p.parse_args()
    print(json.dumps(inspect(a.dtb), indent=2))

if __name__ == "__main__":
    main()
