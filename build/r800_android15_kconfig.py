#!/usr/bin/env python3
"""Experimental Android 15 blkio and utilization clamp overlay; never modify the baseline defconfig."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ALLOWED = {
    "CONFIG_BLK_CGROUP": "y", "CONFIG_CFQ_GROUP_IOSCHED": "y",
    "CONFIG_UCLAMP_TASK": "y", "CONFIG_UCLAMP_TASK_GROUP": "y",
}
PREREQUISITES = ("CONFIG_BLOCK", "CONFIG_CGROUPS", "CONFIG_IOSCHED_CFQ",
                 "CONFIG_CPU_FREQ_GOV_SCHEDUTIL", "CONFIG_CGROUP_SCHED")

def entries(text):
    result = {}
    for i, line in enumerate(text.splitlines()):
        m = re.fullmatch(r"(CONFIG_[A-Za-z0-9_]+)=(.*)", line)
        n = re.fullmatch(r"# (CONFIG_[A-Za-z0-9_]+) is not set", line)
        if m or n:
            key = (m or n)[1]
            if key in result:
                raise ValueError("Duplicate Kconfig symbol: " + key)
            result[key] = (i, m[2] if m else "n")
    return result

def fragment_settings(fragment):
    values = {k: v for k, (_, v) in entries(fragment).items()}
    if values != ALLOWED:
        raise ValueError("Unexpected Android 15 fragment")
    return values

def verify(config, fragment):
    required = fragment_settings(fragment)
    current = entries(config)
    for key in (*PREREQUISITES, *required):
        if current.get(key, (0, "absent"))[1] != "y":
            raise ValueError("Required built-in missing: " + key)
    return dict(schema=1, profile="android15_blkio_uclamp_experimental",
                checked_builtin=list(PREREQUISITES) + list(required),
                config_sha256=hashlib.sha256(config.encode()).hexdigest(),
                fragment_sha256=hashlib.sha256(fragment.encode()).hexdigest(),
                kconfig_verified=True, cgroup_runtime_verified=False,
                safe_to_flash=False)

def prepare(config, fragment):
    required = fragment_settings(fragment)
    current = entries(config)
    for key in PREREQUISITES:
        if current.get(key, (0, "absent"))[1] != "y":
            raise ValueError("Required baseline built-in missing: " + key)
    lines = config.splitlines()
    for key, value in required.items():
        if key in current:
            lines[current[key][0]] = f"{key}={value}"
        else:
            lines.append(f"{key}={value}")
    result = "\n".join(lines) + "\n"
    verify(result, fragment)
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("prepare", "verify"))
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--fragment", type=Path, required=True)
    p.add_argument("--report", type=Path)
    a = p.parse_args()
    if a.config.name != ".config" or a.config.is_symlink() or not a.config.is_file():
        p.error("Expected disposable kernel O= .config")
    config, fragment = a.config.read_text(), a.fragment.read_text()
    if a.mode == "prepare":
        if a.report:
            p.error("Report is for effective configuration only")
        a.config.write_text(prepare(config, fragment))
    else:
        report = json.dumps(verify(config, fragment), indent=2) + "\n"
        if a.report:
            a.report.write_text(report)
        print(report, end="")

if __name__ == "__main__":
    main()
