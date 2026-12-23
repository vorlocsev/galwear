#!/usr/bin/env python3
"""Offline Composer-only matrix inspection, not a complete libvintf check."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

NAME = "android.hardware.graphics.composer"

def parse(path):
    raw = path.read_bytes()
    if len(raw) > 4 * 1024**2 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("Invalid XML input")
    return ET.fromstring(raw), hashlib.sha256(raw).hexdigest()

def admits_hidl_version(spec, candidate):
    m = re.fullmatch(r"(\d+)\.(\d+)(?:-(\d+))?", spec)
    if not m:
        raise ValueError("Unexpected HIDL version range: " + spec)
    major, low = int(m[1]), int(m[2])
    high = int(m[3]) if m[3] else low
    if high < low:
        raise ValueError("Reversed HIDL version range")
    return candidate[0] == major and low <= candidate[1] <= high

def read_candidate(path):
    root, digest = parse(path)
    if root.tag != "manifest" or root.get("type") != "device":
        raise ValueError("Expected device manifest")
    hals = root.findall("hal")
    if len(hals) != 1:
        raise ValueError("Expected one candidate HAL")
    hal = hals[0]
    if (hal.get("format") != "hidl" or hal.findtext("name") != NAME
            or hal.findtext("transport") != "hwbinder"
            or hal.findtext("version") != "2.1"
            or hal.findtext("interface/name") != "IComposer"
            or [e.text for e in hal.findall("interface/instance")] != ["default"]
            or len(hal.findall("version")) != 1 or len(hal.findall("interface")) != 1
            or hal.findall("fqname")):
        raise ValueError("Unexpected Composer candidate")
    return digest

def audit(candidate, directory):
    digest = read_candidate(candidate)
    rows = []
    for path in sorted(directory.glob("compatibility_matrix*.xml")):
        root, sha = parse(path)
        if root.tag != "compatibility-matrix" or root.get("type") != "framework":
            continue
        hals = []
        for hal in root.findall("hal"):
            if hal.findtext("name") != NAME:
                continue
            fmt = hal.get("format", "hidl")
            versions = [v.text for v in hal.findall("version")]
            default = any(i.findtext("name") == "IComposer" and
                          any(x.text == "default" for x in i.findall("instance"))
                          for i in hal.findall("interface"))
            matches = fmt == "hidl" and default and any(admits_hidl_version(v, (2,1)) for v in versions)
            hals.append(dict(format=fmt, versions=versions,
                             optional=hal.get("optional")=="true",
                             exact_default_instance=default,
                             candidate_version_in_listed_range=matches))
        rows.append(dict(file=path.name, level=root.get("level"), sha256=sha, composer=hals,
                         candidate_explicit_range_match=any(h["candidate_version_in_listed_range"] for h in hals)))
    if not rows or not any(r["composer"] for r in rows):
        raise ValueError("No framework Composer matrix entries found")
    return dict(schema=1, candidate_sha256=digest, candidate="hidl 2.1 IComposer/default",
                matrices=rows, selected_target_fcm=None,
                donor_vintf_verified=False, full_libvintf_check_performed=False,
                install_enabled=False, service_registered=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate", type=Path)
    p.add_argument("matrix_directory", type=Path)
    a = p.parse_args()
    print(json.dumps(audit(a.candidate, a.matrix_directory), indent=2))

if __name__ == "__main__":
    main()
