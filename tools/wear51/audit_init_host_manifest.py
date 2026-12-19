#!/usr/bin/env python3
"""Read-only inventory of candidate AOSP host-parser project seeds.

Input: resolved manifest XML produced by repo manifest -r. No sync or build.
This is NOT a dependency solver or proof of Soong graph completeness.
"""
import argparse
import json
from pathlib import PurePosixPath
import re
import sys
import xml.etree.ElementTree as ET

# Candidate owners to confirm against the pinned manifest. Direct library
# names are evidenced by system/core/init/Android.bp at android-15.0.0_r22;
# exact transitive owners and build-tool closure are not yet verified.
SEEDS = {
    # r22 definitions inspected in aosp-mirror/platform_system_core:
    # init/Android.bp: ed19b4b865d0a61fabafe5257c155d5ed5744c1e
    # libcutils/Android.bp: ec9b754931eece956ecc80a23b092c2c69e529d9
    # libprocessgroup/Android.bp: 1e76e766fc4249305c1480b4f7813268c6b87a81
    # libprocessgroup/util/Android.bp: 1c74d4ed52e169ab0e8f364cc96bf634ff1c0f73
    # property_service/libpropertyinfoserializer/Android.bp: f260450d931d7da6fa857edb42062ae534500987
    # property_service/libpropertyinfoparser/Android.bp: b4a16d38f6e01214029718612eb0d4fbaac02a60
    "system/core": ["libinit_host"],
    "system/core/libcutils": ["libcutils", "libcutils_sockets", "libcutils_headers"],
    "system/core/libprocessgroup": ["libprocessgroup", "libprocessgroup_headers"],
    "system/core/libprocessgroup/util": ["libprocessgroup_util"],
    # Both processgroup libraries declare libjsoncpp. Its exact r22
    # definition and project owner have not yet been fetched.
    "external/jsoncpp": ["libjsoncpp (candidate owner)"],
    "system/libbase": ["libbase"],
    "system/logging": ["liblog"],
    "external/selinux": ["libselinux"],
    "external/libcap": ["libcap"],
    "external/protobuf": ["libprotobuf-cpp-lite", "protoc"],
    "system/core/property_service/libpropertyinfoserializer": ["libpropertyinfoserializer"],
    "system/core/property_service/libpropertyinfoparser": ["libpropertyinfoparser"],
    "external/googletest": ["GoogleTest"],
    "build/make": ["build configuration"],
    "build/soong": ["Soong"],
    "build/blueprint": ["Blueprint"],
    "prebuilts/clang/host/linux-x86": ["Clang"],
    "prebuilts/build-tools": ["host tools"],
    "prebuilts/go/linux-x86": ["Go toolchain"],
}

def clean_path(value):
    if not value or value.startswith("/") or "\\" in value:
        raise ValueError("Expected relative POSIX project path: " + repr(value))
    if any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("Unsafe or ambiguous project path: " + repr(value))
    return str(PurePosixPath(value))

def audit(xml):
    root = ET.fromstring(xml)
    if root.tag != "manifest":
        raise ValueError("Expected repo manifest")
    if next(root.iter("include"), None) is not None or next(root.iter("submanifest"), None) is not None:
        raise ValueError("Use flattened resolved manifest; includes/submanifests unsupported")
    projects = {}
    for item in root.findall("project"):
        name = item.get("name")
        path = clean_path(item.get("path", name))
        revision = item.get("revision", "")
        if not name or not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
            raise ValueError("Project not pinned to a commit: " + path)
        if path in projects:
            raise ValueError("Duplicate project path: " + path)
        projects[path] = {"name": name, "revision": revision.lower()}
    if not projects:
        raise ValueError("Empty manifest")
    rows = []
    for seed, roles in sorted(SEEDS.items()):
        candidates = [p for p in projects if seed == p or seed.startswith(p + "/")]
        owner = max(candidates, key=len) if candidates else None
        rows.append({
            "candidate_path": seed, "roles": roles, "owner": owner,
            "project": projects.get(owner), "path_found": owner is not None,
        })
    return {
        "status": "CANDIDATE_PATH_INVENTORY_ONLY",
        "manifest_projects": len(projects),
        "seed_paths": rows,
        "missing_seed_paths": [r["candidate_path"] for r in rows if not r["path_found"]],
        "candidate_project_paths": sorted({r["owner"] for r in rows if r["owner"]}),
        "manifest_provenance_verified": False,
        "module_ownership_verified": False,
        "dependency_closure_verified": False,
        "build_executed": False,
        "safe_to_flash": False,
    }

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("manifest")
    args = ap.parse_args()
    try:
        with open(args.manifest, "rb") as f:
            data = f.read()
        result = audit(data)
    except (ValueError, OSError, ET.ParseError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc),
                          "safe_to_flash": False}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["missing_seed_paths"] else 0

if __name__ == "__main__":
    sys.exit(main())
