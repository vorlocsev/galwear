#!/usr/bin/env python3
"""Compare AOSP libprocessgroup defaults to R800 Kconfig; no runtime claim."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess

CONTROLLERS = {
    "cpu": "CGROUP_SCHED", "cpuacct": "CGROUP_CPUACCT",
    "cpuset": "CPUSETS", "memory": "MEMCG", "freezer": "CGROUP_FREEZER",
    "pids": "CGROUP_PIDS", "devices": "CGROUP_DEVICE",
    "blkio": "BLK_CGROUP", "io": "BLK_CGROUP", "bpf": "CGROUP_BPF",
}

def fetch(sha, path):
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("Invalid system/core revision")
    url = f"https://android.googlesource.com/platform/system/core/+/{sha}/{path}?format=TEXT"
    raw = subprocess.check_output(
        ["curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https",
         "--max-time", "60", "--max-filesize", "4194304", url], timeout=70)
    return base64.b64decode(b"".join(raw.split()), validate=True)

def parse_config(text):
    values = {}
    for line in text.splitlines():
        enabled = re.fullmatch(r"CONFIG_([A-Za-z0-9_]+)=(.*)", line)
        disabled = re.fullmatch(r"# CONFIG_([A-Za-z0-9_]+) is not set", line)
        if enabled or disabled:
            key = (enabled or disabled)[1]
            if key in values:
                raise ValueError("Duplicate Kconfig symbol: " + key)
            values[key] = enabled[2] if enabled else "n"
    return values

def audit(cgroups, profiles, config):
    values = parse_config(config)
    rows = []
    def add(entries, version):
        for entry in entries:
            name = entry["Controller"]
            key = CONTROLLERS.get(name)
            rows.append(dict(controller=name, hierarchy=version,
                             path=entry.get("Path"),
                             optional=entry.get("Optional"),
                             kconfig=key, kconfig_value=values.get(key, "absent") if key else None))
    add(cgroups.get("Cgroups", []), 1)
    v2 = cgroups.get("Cgroups2", {})
    if not isinstance(v2, dict):
        raise ValueError("Unexpected Cgroups2 schema")
    add(v2.get("Controllers", []), 2)
    if not rows:
        raise ValueError("No controller declarations found")
    attributes = profiles.get("Attributes", [])
    actions = []
    for profile in profiles.get("Profiles", []):
        for action in profile.get("Actions", []):
            params = action.get("Params", {})
            actions.append(dict(profile=profile["Name"], action=action["Name"],
                                controller=params.get("Controller"),
                                attribute=params.get("Name") if action["Name"] == "SetAttribute" else None))
    if not actions:
        raise ValueError("No task profile actions found")
    return dict(controllers=rows, attributes=attributes, actions=actions,
                unmapped_controllers=sorted({r["controller"] for r in rows if r["kconfig"] is None}),
                source_config_only=True, cgroup_runtime_verified=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock", type=Path, default=Path("build/aosp15-priority-lock.json"))
    p.add_argument("--config", type=Path, default=Path("src/kernel/r800.config"))
    args = p.parse_args()
    sha = json.loads(args.lock.read_text())["projects"]["platform/system/core"]
    files = {name: fetch(sha, "libprocessgroup/profiles/" + name)
             for name in ("cgroups.json", "task_profiles.json")}
    config = args.config.read_text()
    report = audit(json.loads(files["cgroups.json"]), json.loads(files["task_profiles.json"]), config)
    report.update(schema=1, revision=sha,
                  sources={name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
                  config_sha256=hashlib.sha256(config.encode()).hexdigest())
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
