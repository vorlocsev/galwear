"""Compare Kconfig declarations with the reviewed baseline, not Android certification."""
import argparse
import hashlib
import json
from pathlib import Path
import re

def audit(config, baseline):
    values = {}
    for line in config.splitlines():
        match = re.fullmatch(r"CONFIG_([A-Z0-9_]+)=(.*)", line)
        disabled = re.fullmatch(r"# CONFIG_([A-Z0-9_]+) is not set", line)
        if match or disabled:
            key, value = match.groups() if match else (disabled[1], "n")
            if key in values:
                raise ValueError("Duplicate Kconfig symbol: " + key)
            values[key] = value
    checks = []
    for group, expected in (("enabled", "y"), ("disabled", "n")):
        for key in baseline[group]:
            actual = values.get(key)
            checks.append({"symbol":key,"expected":expected,"actual":actual,
                           "matches":actual == expected})
    expected = '"' + ",".join(baseline["binder_devices"]) + '"'
    actual = values.get("ANDROID_BINDER_DEVICES")
    checks.append({"symbol":"ANDROID_BINDER_DEVICES","expected":expected,
                   "actual":actual,"matches":actual == expected})
    return {"checks":checks,"baseline_matches":all(c["matches"] for c in checks),
            "android15_compatibility_verified":False,"safe_to_flash":False}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("baseline", type=Path)
    args = p.parse_args()
    raw = args.config.read_bytes()
    result = audit(raw.decode(), json.loads(args.baseline.read_text()))
    result["config_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, indent=2))
    return 0 if result["baseline_matches"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
