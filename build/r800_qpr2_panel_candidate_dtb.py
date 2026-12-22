#!/usr/bin/env python3
"""Build a disabled, non-bootable panel binding candidate for offline inspection."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

import r800_qpr2_panel_power_candidates as candidates

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def put(dtb, prop, kind, values):
    subprocess.run(["fdtput", "-t", kind, str(dtb), candidates.PANEL, prop,
                    *values], check=True, timeout=10)

def build(source, output):
    if output.exists() or output.is_symlink():
        raise ValueError("Refusing to overwrite destination")
    if source.resolve() == output.resolve():
        raise ValueError("Source and destination must differ")
    evidence = candidates.inspect(source)
    original_hash = digest(source)
    properties = subprocess.check_output(
        ["fdtget", "-p", str(source), candidates.PANEL], text=True, timeout=10).splitlines()
    if {"gpios", "1p8v-supply", "3p3v-supply"} & set(properties):
        raise ValueError("Unexpected existing panel power bindings")
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        dtb = Path(temp)/"candidate.dtb"
        shutil.copyfile(source, dtb)
        # Disable the panel before staging any candidate bindings.
        put(dtb, "status", "s", ["disabled"])
        gpio = evidence["reset_candidate"]["raw_gpio_cells"]
        put(dtb, "gpios", "x", [format(x, "x") for x in gpio])
        for supply, info in evidence["supply_candidates"].items():
            put(dtb, supply+"-supply", "x", [format(info["phandle"], "x")])
        if candidates.read(dtb, candidates.PANEL, "status", "s") != "disabled":
            raise ValueError("Candidate node not disabled")
        if candidates.cells(dtb, candidates.PANEL, "gpios") != gpio:
            raise ValueError("Reset candidate mismatch")
        for supply, info in evidence["supply_candidates"].items():
            if candidates.cell(dtb, candidates.PANEL, supply+"-supply") != info["phandle"]:
                raise ValueError("Supply candidate mismatch")
        if digest(source) != original_hash:
            raise ValueError("Historical DTB changed")
        # Exclusive output creation; candidate is never used for boot packaging.
        with output.open("xb") as f:
            f.write(dtb.read_bytes())
    return dict(schema=1, original_dtb_sha256=original_hash,
                candidate_dtb_sha256=digest(output),
                candidate_bindings_structurally_present=True,
                panel_node_disabled=True, original_dtb_unchanged=True,
                original_samsung_source_verified=False,
                gpio_polarity_verified=False, regulator_mapping_verified=False,
                voltage_constraints_changed=False, hardware_tested=False,
                boot_test_authorized=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    print(json.dumps(build(a.source, a.output), indent=2))

if __name__ == "__main__":
    main()
