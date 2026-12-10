#!/usr/bin/env python3
"""Read-only, bounded driver-source evidence for original donor RC paths."""
import hashlib
from pathlib import Path
import re
import subprocess

from r800_graphics_donor_binding import checkout_sha
from r800_kernel_preflight import PINNED_BASE

# Scope searches to plausible subsystems; not an exhaustive source inventory.
SCOPES=(
    ("/sys/devices/platform/11400000.mali/", ("drivers/gpu/arm/t72x",)),
    ("/sys/devices/platform/148b0000.decon_f/", ("drivers/video/fbdev/exynos/dpu30",)),
    ("/sys/devices/platform/148e0000.dsim/", ("drivers/video/fbdev/exynos/dpu30",)),
    ("/sys/devices/platform/14a50000.abox/", ("sound/soc/samsung/abox",)),
    ("/sys/devices/platform/17000010.devfreq_mif/", ("drivers/devfreq",)),
    ("/sys/module/bcmdhd/parameters/", ("drivers/net/wireless/bcmdhd",)),
    ("/sys/class/backlight/", ("drivers/video/backlight","drivers/video/fbdev/exynos")),
)
MAX_HITS=40


def scope_for(path):
    for prefix,roots in SCOPES:
        if path.startswith(prefix):
            name=path.rsplit("/",1)[-1]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,95}",name):
                return name,roots
    return None


def source_hits(kernel,name,roots):
    # No shell, no source modification, no untracked/generated files.
    cmd=["git","-C",str(kernel),"grep","-n","-w","-F","-e",name,"--",*roots]
    result=subprocess.run(cmd,capture_output=True,timeout=60,check=False)
    if result.returncode not in (0,1) or len(result.stdout)>4*1024*1024:
        raise ValueError("Driver source search failed or exceeded budget")
    hits=[]
    lines=result.stdout.decode("utf-8",errors="replace").splitlines()
    for line in lines:
        match=re.fullmatch(r"([^:]+):([0-9]+):(.*)",line)
        if not match:
            raise ValueError("Unexpected git grep record")
        path,number,body=match.groups()
        if not path.endswith((".c",".h")):
            continue
        if not any(path.startswith(root+"/") for root in roots):
            raise ValueError("Driver search scope mismatch")
        # A macro name match is stronger than an ordinary token occurrence,
        # but still not proof of device binding, mode, or runtime registration.
        declaration=bool(re.search(
            r"\b(?:DEVICE_ATTR(?:_RO|_RW|_WO)?|__ATTR(?:_RO|_RW|_WO)?|module_param(?:_named|_string|_array)?)\s*\(\s*"
            +re.escape(name)+r"\b",body))
        hits.append({"file":path,"line":int(number),"declaration_token":declaration})
    hits.sort(key=lambda x:(not x["declaration_token"],x["file"],x["line"]))
    return {"hit_count":len(hits),"hits":hits[:MAX_HITS],"truncated":len(hits)>MAX_HITS,
            "status":("DECLARATION_TOKEN_OBSERVED" if any(h["declaration_token"] for h in hits)
                      else "TOKEN_OBSERVED" if hits else "NOT_OBSERVED_IN_SCOPED_SEARCH")}


def inspect_driver_sources(comparison,kernel,source,repo):
    checkout_sha(source)
    if (comparison.get("source_sha")!=source or
            comparison.get("status")!="ORIGINAL_HARDWARE_RC_SOURCES_COMPARED_ONLY" or
            comparison.get("safe_to_flash") is not False):
        raise ValueError("Same-head hardware comparison required")
    kernel=Path(kernel)
    patch=Path(repo)/"src/kernel/r800-wearos.patch"
    def git(*args):
        return subprocess.check_output(["git","-C",str(kernel),*args],timeout=60)
    if git("rev-parse","HEAD").decode().strip()!=PINNED_BASE:
        raise ValueError("Unexpected kernel base")
    # Existing disposable worktree already has the project patch applied.
    # Reverse check is read-only and does not attest all local modifications.
    git("apply","--reverse","--check",str(patch.resolve()))
    before=git("diff","--binary","HEAD")
    rows={}
    cache={}
    for rc,report in sorted(comparison["target_metadata_hints"].items()):
        if report.get("runtime_sysfs_verified") is not False or report.get("safe_to_flash") is not False:
            raise ValueError("Unverified metadata report required")
        found={}
        for path in sorted(report["observations"]):
            scope=scope_for(path)
            if scope is None:
                continue
            if scope not in cache:
                cache[scope]=source_hits(kernel,*scope)
            found[path]={"attribute":scope[0],"scope":list(scope[1]),**cache[scope]}
        rows[rc]=found
    if not any(rows.values()):
        raise ValueError("No scoped driver-source candidates")
    if git("diff","--binary","HEAD")!=before:
        raise ValueError("Kernel tracked diff changed during inspection")
    checkout_sha(source)
    return {"status":"SCOPED_DRIVER_SOURCE_TOKEN_EVIDENCE_ONLY","source_sha":source,
            "kernel_base_sha":PINNED_BASE,"project_patch_sha256":hashlib.sha256(patch.read_bytes()).hexdigest(),
            "observed_tracked_diff_sha256":hashlib.sha256(before).hexdigest(),
            "patch_reverse_check_passed":True,"tracked_diff_unchanged":True,"rows":rows,
            "runtime_sysfs_verified":False,"driver_binding_verified":False,
            "hardware_compatible_verified":False,"commands_executed":False,"safe_to_flash":False}
