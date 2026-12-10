#!/usr/bin/env python3
"""Fail-closed review matrix for donor RC references; never generate executable RC."""
from collections import Counter
import hashlib
from pathlib import Path
import re

from r800_graphics_donor_binding import checkout_sha
from r800_kernel_preflight import PINNED_BASE
from r800_wear51_boot_script import literal_path
from r800_wear51_driver_source_hints import scope_for

SOURCE_STATES={"DECLARATION_TOKEN_OBSERVED","TOKEN_OBSERVED","NOT_OBSERVED_IN_SCOPED_SEARCH"}


def classify(path,metadata,driver):
    status=metadata["status"]
    if status=="CPU_INDEX_OUTSIDE_TARGET_LIMIT":
        return "EXCLUDE_TARGET_CPU_CONFLICT"
    if status=="NANOHUB_CONFIG_REVIEW":
        cfg=metadata["config_hints"]
        if cfg.get("CONFIG_NANOHUB")=="n" and cfg.get("CONFIG_PIXEL_WATCH_NANOHUB")=="n" and cfg.get("CONFIG_SENSORS_SSP")=="y":
            return "REPLACE_WITH_TARGET_SENSOR_STACK"
        return "REVIEW_SENSOR_STACK"
    if re.match(r"/sys/devices/system/cpu/cpu[0-9]+/cpufreq/interactive/",path):
        return "REVIEW_CPU_GOVERNOR_POLICY"
    if status=="BCMDHD_CONFIG_REVIEW":
        return "REVIEW_TARGET_FIRMWARE_AND_NVRAM"
    if path.startswith(("/mnt/vendor/","/persist","/factory","/sys/block/","/sys/power/","/proc/")):
        return "REVIEW_STORAGE_OR_KERNEL_POLICY"
    if driver:
        return {"DECLARATION_TOKEN_OBSERVED":"REVIEW_DRIVER_BINDING_AND_MODE",
                "TOKEN_OBSERVED":"REVIEW_WEAK_SOURCE_EVIDENCE",
                "NOT_OBSERVED_IN_SCOPED_SEARCH":"REVIEW_UNOBSERVED_DRIVER_INTERFACE"}[driver["status"]]
    if path.startswith("/vendor/bin/"):
        return "REVIEW_VENDOR_EXECUTABLE_ABI"
    return "REVIEW_UNCLASSIFIED_REFERENCE"


def review_matrix(comparison,drivers,source):
    if (comparison.get("source_sha")!=source or drivers.get("source_sha")!=source or
            comparison.get("status")!="ORIGINAL_HARDWARE_RC_SOURCES_COMPARED_ONLY" or
            drivers.get("status")!="SCOPED_DRIVER_SOURCE_TOKEN_EVIDENCE_ONLY" or
            drivers.get("kernel_base_sha")!=PINNED_BASE or
            drivers.get("patch_reverse_check_passed") is not True or
            drivers.get("tracked_diff_unchanged") is not True):
        raise ValueError("Same-head target and driver source evidence required")
    if comparison.get("safe_to_flash") is not False or any(
            drivers.get(k) is not False for k in ("safe_to_flash","commands_executed",
                "runtime_sysfs_verified","driver_binding_verified","hardware_compatible_verified")):
        raise ValueError("Non-runtime evidence required")
    targets=comparison["target_metadata_hints"]
    scoped=drivers["rows"]
    if not targets or set(targets)!=set(scoped):
        raise ValueError("Driver source inventory coverage mismatch")
    output={}
    counts=Counter()
    for rc,report in sorted(targets.items()):
        if not literal_path(rc) or any(report.get(k) is not False for k in (
                "safe_to_flash","commands_executed","runtime_sysfs_verified","hardware_compatible_verified")):
            raise ValueError("Invalid target metadata report")
        observations=report["observations"]
        expected={path:scope_for(path) for path in observations if scope_for(path) is not None}
        if set(scoped[rc])!=set(expected):
            raise ValueError("Missing or unexpected scoped driver path")
        rows={}
        for path,metadata in sorted(observations.items()):
            if not literal_path(path):
                raise ValueError("Invalid donor path")
            driver=scoped[rc].get(path)
            if driver is not None:
                attribute,roots=expected[path]
                if (driver.get("attribute")!=attribute or driver.get("scope")!=list(roots) or
                        driver.get("status") not in SOURCE_STATES):
                    raise ValueError("Driver path evidence mismatch")
            decision=classify(path,metadata,driver)
            counts[decision]+=1
            rows[path]={"decision":decision,"metadata_status":metadata["status"],
                        "driver_source_status":driver["status"] if driver else None,
                        "approved_for_rc":False}
        output[rc]=rows
    if not counts:
        raise ValueError("Empty donor path review")
    return {"status":"R800_RC_ADAPTATION_REVIEW_ONLY","source_sha":source,
            "factory_sha256":comparison["factory_sha256"],"kernel_base_sha":PINNED_BASE,
            "project_patch_sha256":drivers["project_patch_sha256"],
            "counts":dict(sorted(counts.items())),"total_references":sum(counts.values()),
            "rows":output,"approved_reference_count":0,"rc_generated":False,
            "commands_executed":False,"runtime_verified":False,"safe_to_flash":False}


def inspect_rc_adaptation(comparison,drivers,source,repo):
    checkout_sha(source)
    patch=Path(repo)/"src/kernel/r800-wearos.patch"
    if hashlib.sha256(patch.read_bytes()).hexdigest()!=drivers.get("project_patch_sha256"):
        raise ValueError("Project patch evidence mismatch")
    result=review_matrix(comparison,drivers,source)
    checkout_sha(source)
    return result
