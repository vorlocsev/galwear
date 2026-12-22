#!/usr/bin/env python3
"""Read-only stock QPR2 Mali evidence; no clock changes or GPU access."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from r800_qpr2_dtb_compare import get

PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
BASE = "drivers/gpu/arm/t72x/"
VERSIONS = ("R21P0", "R28P0", "R29P0")

def config_values(text):
    return dict(re.findall(r"(?m)^(CONFIG_[A-Z0-9_]+)=(.*)$", text))

def active_revision(config):
    active = [v.lower() for v in VERSIONS if config.get("CONFIG_MALI_"+v) == "y"]
    if len(active) != 1 or config.get("CONFIG_MALI_T72X") != "y":
        raise ValueError("Expected one built-in T72x revision")
    return active[0]

def gpu_node(dtb, inventory):
    paths = [n["path"] for n in inventory["compatible"].get("arm,mali", [])
             if n["enabled"]]
    if len(paths) != 1:
        raise ValueError("Expected one enabled arm,mali node")
    path = paths[0]
    props = set(get(dtb, "-p", path).splitlines())
    def read(prop, kind):
        return get(dtb, "-t", kind, path, prop) if prop in props else None
    return dict(path=path, reg=read("reg", "x"), interrupts=read("interrupts", "x"),
                interrupt_names=read("interrupt-names", "s"),
                g3d_cmu_cal_id=read("g3d_cmu_cal_id", "x"),
                power_domains=read("power-domains", "x"),
                samsung_power_domain=read("samsung,power-domain", "x"),
                cooling_cells=read("#cooling-cells", "x"))

def defined_symbols(text):
    return {f[7] for line in text.splitlines()
            if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}

def dvfs_review(source):
    start = source.index("case GPU_DVFS_MIN_LOCK:")
    end = source.index("case GPU_DVFS_MAX_UNLOCK:", start)
    block = source[start:end]
    return dict(min_lock_compared_to_max="platform->min_lock <= platform->max_lock" in block,
                nonpositive_max_explicitly_handled=bool(re.search(
                    r"platform->max_lock\s*(?:<=\s*0|==\s*0|<\s*1)", block)),
                historical_patch_applied=False,
                thermal_and_frequency_policy_verified=False)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--comparison", type=Path, required=True)
    p.add_argument("--pixel-dtb", type=Path, required=True)
    p.add_argument("--r800-dtb", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    actual = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                     text=True, timeout=30).strip()
    if actual != PIN:
        raise ValueError("Unexpected kernel revision")
    cfg = config_values(a.config.read_text())
    rev = active_revision(cfg)
    driver = BASE + rev
    if rev != "r29p0":
        raise ValueError("Unexpected Google Mali revision")
    if subprocess.check_output(["git", "-C", str(root), "diff", "--name-only",
                                "HEAD", "--", BASE], text=True, timeout=30).strip():
        raise ValueError("GPU sources already modified")
    obj = a.out / driver / "mali_kbase_core_linux.o"
    api = a.out / driver / "platform/exynos/gpu_dvfs_api.o"
    elf = subprocess.check_output(["readelf", "-h", str(obj)], text=True, timeout=30)
    if not re.search(r"Machine:.*AArch64", elf):
        raise ValueError("Unexpected Mali object architecture")
    symbols = defined_symbols(subprocess.check_output(
        ["readelf", "-Ws", str(a.out/"vmlinux")], text=True, timeout=60))
    required = {"gpu_dvfs_clock_lock"}
    if not required <= symbols:
        raise ValueError("GPU DVFS symbol missing from linked kernel")
    comparison = json.loads(a.comparison.read_text())
    pixel = gpu_node(a.pixel_dtb, comparison["pixel_watch"])
    r800 = gpu_node(a.r800_dtb, comparison["r800"])
    if digest(a.pixel_dtb) != comparison["pixel_watch"]["sha256"] or digest(a.r800_dtb) != comparison["r800"]["sha256"]:
        raise ValueError("DTB evidence identity mismatch")
    # Inventory public-facing ioctl declarations and hash headers; no ABI claim.
    headers = {}
    for header in sorted((root/driver).rglob("*.h")):
        if "ioctl" not in header.name.lower():
            continue
        text = header.read_text(errors="replace")
        names = sorted(set(re.findall(r"(?m)^\s*#define\s+(KBASE_IOCTL_[A-Z0-9_]+)\b", text)))
        if names:
            headers[str(header.relative_to(root))] = dict(sha256=digest(header), ioctl_names=names)
    result = dict(schema=1, revision=PIN, stock_mali_revision=rev,
        historical_r800_revision="r28p0", driver_objects_compiled=True,
        gpu_linked_symbol_present=True,
        object_sha256={"core":digest(obj), "dvfs":digest(api)},
        config={k:v for k,v in cfg.items() if k.startswith("CONFIG_MALI_") or k in
                ("CONFIG_COMPAT", "CONFIG_DMA_SHARED_BUFFER", "CONFIG_SYNC_FILE", "CONFIG_ION", "CONFIG_ION_EXYNOS")},
        pixel_gpu=pixel, r800_gpu=r800,
        matching_gpu_properties=[k for k in pixel if k != "path" and pixel[k] is not None and pixel[k] == r800[k]],
        dvfs_review=dvfs_review((root/driver/"platform/exynos/gpu_dvfs_api.c").read_text()),
        ioctl_header_inventory=headers, ioctl_inventory_nonempty=bool(headers),
        factory_userspace_abi_verified=False, gpu_hardware_tested=False,
        gpu_source_modified=False, safe_to_flash=False)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
