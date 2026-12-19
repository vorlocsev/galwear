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

# Engineering baseline only; not a proven match to factory Wear OS.
BASELINE_TAG = "android-15.0.0_r22"
BASELINE_MANIFEST_COMMIT = "5cf1dd6e4bc2717e9101c076b55039835f6e33c6"
BASELINE_DEFAULT_XML_BLOB = "6d78327a7e330fb8084a095637f87952afd9ec26"
# Exact 25Q1 project commits retrieved from AOSP mirror or Google Gitiles.
# Never add a 24Q3 observation to these pins.
VERIFIED_PROJECT_PINS = {
    "system/core": "00c7fec1bb09f3284aad6a6f96d2f63dfc3650ad",
    "external/protobuf": "1b3f573f81763fcece89efc2b6a5209149e44ab8",
    # Google Gitiles annotated tag object targets, BP1A.250305.020.A2:
    "external/selinux": "2d543d20722ada2425b5bdab9d0d1d29470e7bba",
    "external/libcap": "2810ac1b38eead2603277920c78344c84ddf3aff",
    "external/pcre": "22dc650d8ae982c6770746019a6f94af92b0f024",
}

# Additional peeled tag targets observed directly from Google in GitHub
# Actions run 50543070402, job 155955078008 (2026-12-19).
# These are not independently verified commit objects or a resolved manifest.
OBSERVED_PROJECT_PINS = {
    "build/blueprint": "1fa6dee971e1612fa5cc0aa5ca2d35a22e2c34a3",
    "build/make": "9ebd801cfa66227660c8441e0b5767cd117f19ac",
    "build/release": "fbad0c3e31f2a037e01db6279fac63a19ff7655d",
    "build/soong": "333d2b3687b3a337dbcca9d65000bca186795e39",
    "external/fmtlib": "5c90c05cd622c0a81b57953a4d343e0e489f2e08",
    "external/googletest": "481dde660366d6f317d242b6974ef1b20adb843c",
    "external/jsoncpp": "4484440890e2bc6e07362b4feaf15601abfe0071",
    "external/zlib": "86ee64e75fa5f8bce2c8c356138035642429cd05",
    "prebuilts/build-tools": "cda5da8d549138a6648c5ee6d7a49cf8f4a657be",
    "prebuilts/clang/host/linux-x86": "96266255abde668f1bf100bf2c47363b96b7a21e",
    "prebuilts/go/linux-x86": "ca01d12c22a71f397e6c9e8a1049253faf90ed6f",
    "prebuilts/jdk/jdk21": "ebc610a5337cd3f144943573ca01f072cc416182",
    "system/libbase": "8f0ba417480079999ba552f1087ae592091b9d02",
    "system/logging": "598139dc91b21518d67c408eaea2644226490971",
}
ALL_PROJECT_PINS = {**OBSERVED_PROJECT_PINS, **VERIFIED_PROJECT_PINS}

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
    # HISTORICAL 24Q3 source observations, not 25Q1 pins.
    # These paths are candidate hints only, pending 25Q1 verification.
    # Never use the historical blob hashes as 25Q1 build inputs.
    # external/jsoncpp/Android.bp: b8207b927764a5faa5d1cdc5e3d1c7a99236b586
    "external/jsoncpp": ["libjsoncpp"],
    # system/libbase/Android.bp: 6663bd9fc01c9c76573962c9b04e639efd8f78dc
    # external/fmtlib/Android.bp: e1fb5cb55fd1febde9431499a4b886b9bfde5efa
    "system/libbase": ["libbase", "libbase_headers"],
    "external/fmtlib": ["fmtlib", "fmtlib_headers"],
    # android-platform-15.0.0_r22, project 54d3fa266d2123c0b076c646fae60d049311052a
    # system/logging/liblog/Android.bp: f253edaea0bbfd28a6c7015b86b7ecf75152e333
    "system/logging/liblog": ["liblog", "liblog_headers"],
    # external/selinux/libselinux/Android.bp: eaefc974a6c1259f6a393faeb9e54b491cd706ad
    "external/selinux/libselinux": ["libselinux"],
    # android-platform-15.0.0_r22, project 8a8f7153df8d9582b9ce930eb9beacef4840a19e
    # external/pcre/Android.bp: 49413e2db9c7d6279a032211b195eb7f6f51fc56
    "external/pcre": ["libpcre2"],
    # external/libcap/Android.bp: b247e95daaf4f07c972299e8f729a9ce2c645001
    "external/libcap": ["libcap", "cap_names.h", "cap_names.list.h", "_makenames"],
    # external/protobuf/Android.bp at android-15.0.0_r22:
    # e194951b0570a770ea39e2bb82beb709b950adfa
    "external/protobuf": ["libprotobuf-cpp-lite", "aprotoc", "libprotoc"],
    # android-platform-15.0.0_r22, project 86056a43326ceb4d9f5c3ca2410e51dcdcb4517d
    # external/zlib/Android.bp: 56676ff53c49dd2d6e15325586007e2528ca4ce7
    "external/zlib": ["libz", "libz_static"],
    "system/core/property_service/libpropertyinfoserializer": ["libpropertyinfoserializer"],
    "system/core/property_service/libpropertyinfoparser": ["libpropertyinfoparser"],
    "external/googletest": ["GoogleTest"],
    "build/make": ["build configuration"],
    "build/soong": ["Soong"],
    "build/blueprint": ["Blueprint"],
    "build/release": ["release configuration"],
    "prebuilts/jdk/jdk21": ["JDK 21"],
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
        pin = ALL_PROJECT_PINS.get(owner)
        revision = projects[owner]["revision"] if owner else None
        pin_status = ("MISSING" if owner is None else
                      "UNVERIFIED" if pin is None else
                      "MISMATCH" if revision != pin else
                      "MATCH" if owner in VERIFIED_PROJECT_PINS else "OBSERVED_MATCH")
        rows.append({
            "candidate_path": seed, "roles": roles, "owner": owner,
            "project": projects.get(owner), "path_found": owner is not None,
            "expected_25q1_revision": pin, "revision_status": pin_status,
        })
    # Check exact known project paths even when a nested project owns a seed.
    mismatches = sorted(p for p, pin in ALL_PROJECT_PINS.items()
                        if p in projects and projects[p]["revision"] != pin)
    unverified = sorted({r["owner"] for r in rows if r["revision_status"] == "UNVERIFIED"})
    return {
        "status": "BLOCKED_PIN_MISMATCH" if mismatches else "CANDIDATE_PATH_INVENTORY_ONLY",
        "baseline_tag": BASELINE_TAG,
        "baseline_manifest_commit": BASELINE_MANIFEST_COMMIT,
        "baseline_default_xml_blob": BASELINE_DEFAULT_XML_BLOB,
        "known_25q1_pin_mismatches": mismatches,
        "unverified_project_paths": unverified,
        "observed_only_project_paths": sorted(OBSERVED_PROJECT_PINS),
        "tag_inventory_run_id": 50543070402,
        "tag_inventory_job_id": 155955078008,
        "object_types_verified": False,
        "build_lock_ready": False,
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
    if result["known_25q1_pin_mismatches"]:
        return 3
    return 2 if result["missing_seed_paths"] else 0

if __name__ == "__main__":
    sys.exit(main())
