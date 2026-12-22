#!/usr/bin/env python3
"""Check reviewed Android init Kconfig prerequisites; no hardware access."""
import argparse
import hashlib
import json
from pathlib import Path
import re

def audit(config, contract):
    values = {}
    for line in config.splitlines():
        enabled = re.fullmatch(r"CONFIG_([A-Za-z0-9_]+)=(.*)", line)
        disabled = re.fullmatch(r"# CONFIG_([A-Za-z0-9_]+) is not set", line)
        if not (enabled or disabled):
            continue
        key = (enabled or disabled)[1]
        if key in values:
            raise ValueError("Duplicate Kconfig symbol: " + key)
        values[key] = enabled[2] if enabled else "n"
    def group(name):
        return {key: values.get(key, "absent") for key in contract[name]}
    first = group("first_stage_builtin")
    if not first:
        raise ValueError("Empty first-stage contract")
    return {
        "schema": 1,
        "config_sha256": hashlib.sha256(config.encode()).hexdigest(),
        "first_stage_builtin": first,
        "first_stage_builtin_passed": all(value == "y" for value in first.values()),
        "second_stage_review": group("second_stage_review"),
        "storage_candidates": group("storage_candidates"),
        "android_init_runtime_verified": False,
        "safe_to_flash": False,
    }

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("contract", type=Path)
    args = p.parse_args()
    result = audit(args.config.read_text(), json.loads(args.contract.read_text()))
    print(json.dumps(result, indent=2))
    return 0 if result["first_stage_builtin_passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
