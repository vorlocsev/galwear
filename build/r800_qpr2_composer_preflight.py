#!/usr/bin/env python3
"""Read-only source capability inventory; no service registration or HAL execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

def inspect(root, native, lock):
    projects = json.loads(lock.read_text())["projects"]
    results = {}
    for path, project in ((root, "platform/hardware/interfaces"),
                          (native, "platform/frameworks/native")):
        revision = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"],
                                           text=True, timeout=30).strip()
        if revision != projects[project]:
            raise ValueError("Unexpected revision: "+project)
        if subprocess.check_output(["git", "-C", str(path), "status", "--porcelain"],
                                   text=True, timeout=30).strip():
            raise ValueError("Dirty source: "+project)
        results[project] = revision
    graphics = root/"graphics/composer"
    sf = native/"services/surfaceflinger/DisplayHardware"
    evidence = {}
    markers = ("HWC2On1Adapter", "HwcLoader", "hw_get_module", "HidlComposer",
               "AidlComposer", "registerAsService", "IComposer/default",
               "IComposer::getService", "AServiceManager_isDeclared")
    for base, prefix in ((graphics, "interfaces"), (sf, "native")):
        if not base.is_dir():
            raise ValueError("Missing source directory: "+prefix)
        for file in sorted(base.rglob("*")):
            if file.is_symlink() or not file.is_file() or file.suffix not in (".cpp", ".h", ".bp", ".rc", ".xml"):
                continue
            if file.stat().st_size > 4*1024**2:
                continue
            data = file.read_bytes()
            source = data.decode("utf-8", errors="replace")
            found = [m for m in markers if m in source]
            modules = sorted(set(re.findall(r'\bname:\s*"([^"]*composer[^"]*)"', source, re.I))) if file.name == "Android.bp" else []
            if found or modules:
                evidence[prefix+":"+file.relative_to(base).as_posix()] = dict(
                    sha256=hashlib.sha256(data).hexdigest(), markers=found, modules=modules)
    loader_candidates = sorted(k for k,v in evidence.items()
        if "HWC2On1Adapter" in v["markers"] and "hw_get_module" in v["markers"])
    # Keep narrow line-numbered evidence for loader dispatch and service
    # discovery, rather than treating a filename or marker as compatibility.
    targets = {
        "loader_2_1": graphics/"2.1/utils/passthrough/include/composer-passthrough/2.1/HwcLoader.h",
        "loader_2_4": graphics/"2.4/utils/passthrough/include/composer-passthrough/2.4/HwcLoader.h",
        "service_2_1": graphics/"2.1/default/service.cpp",
        "service_2_4": graphics/"2.4/default/service.cpp",
        "hidl_client": sf/"HidlComposerHal.cpp",
        "aidl_client": sf/"AidlComposerHal.cpp",
        "client_selector": sf/"ComposerHal.cpp",
    }
    patterns = re.compile(r"HWC2On1Adapter|hw_get_module|HWC_DEVICE_API_VERSION|"
                          r"HARDWARE_MODULE_API_VERSION|HwcLoader|registerAsService|"
                          r"getService\s*\(|castFrom\s*\(|isDeclared\s*\(|"
                          r"waitForService\s*\(|loadHwc|loadComposer|IComposer/default")
    dispatch = {}
    for name, file in targets.items():
        if not file.is_file():
            dispatch[name] = dict(present=False, matches=[])
            continue
        data = file.read_bytes()
        lines = data.decode("utf-8", errors="replace").splitlines()
        hits = [i for i,line in enumerate(lines) if patterns.search(line)]
        indices = sorted({j for i in hits for j in range(max(0,i-2),min(len(lines),i+3))})
        dispatch[name] = dict(present=True, sha256=hashlib.sha256(data).hexdigest(),
                              matches=[dict(line=j+1, text=lines[j][:240]) for j in indices[:180]],
                              evidence_truncated=len(indices)>180)
    return dict(schema=2, source_revisions=results,
                dispatch_evidence=dispatch,
                candidate_service_for_review="android.hardware.graphics.composer@2.1-service",
                candidate_selection_final=False,
                adapter_source_present=any("HWC2On1Adapter" in v["markers"] for v in evidence.values()),
                legacy_loader_candidates=loader_candidates,
                hidl_client_source_present=any(k.startswith("native:") and "HidlComposer" in v["markers"] for k,v in evidence.items()),
                aidl_client_source_present=any(k.startswith("native:") and "AidlComposer" in v["markers"] for k,v in evidence.items()),
                source_evidence=evidence, selected_service=None,
                donor_vintf_verified=False, soong_build_verified=False,
                service_registered=False, runtime_verified=False, safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--interfaces", type=Path, required=True)
    p.add_argument("--native", type=Path, required=True)
    p.add_argument("--lock", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(inspect(a.interfaces, a.native, a.lock), indent=2))

if __name__ == "__main__":
    main()
