#!/usr/bin/env python3
"""Verify actual Soong outputs, not an NDK substitute."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

MODULE = "galwear_r800_hwc_compile_probe"
LIBRARY = "hwcomposer.r800.so"

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def verify(output, manifest, target):
    base = output/"soong/.intermediates/vendor/galwear/r800-hwc-probe"/MODULE
    files = sorted(p for p in base.rglob(LIBRARY)
                   if p.is_file() and not p.is_symlink()
                   and any("android_vendor" in s for s in p.relative_to(base).parts))
    if not files:
        raise ValueError("No matching Soong vendor ELF outputs")
    installed = output/"target/product"
    if any(installed.rglob(LIBRARY)):
        raise ValueError("Unexpected installation of compile-only HWC")
    records = []
    for path in files:
        header = subprocess.check_output(["readelf","-h",str(path)],text=True,timeout=30)
        dynamic = subprocess.check_output(["readelf","-d",str(path)],text=True,timeout=30)
        symbols = subprocess.check_output(["readelf","--dyn-syms","--wide",str(path)],text=True,timeout=30)
        if not all(re.search(p,header) for p in (r"Class:\s+ELF32",r"Machine:\s+ARM\b",r"Type:\s+DYN")):
            raise ValueError("Unexpected Soong ELF architecture/type")
        if not re.search(r"\sOBJECT\s+GLOBAL\s+DEFAULT\s+\d+\s+HMI$",symbols,re.M):
            raise ValueError("Missing exported HMI")
        if re.findall(r"\(SONAME\).*?\[([^\]]+)\]",dynamic) != [LIBRARY]:
            raise ValueError("Incorrect SONAME")
        if re.search(r"\((?:RPATH|RUNPATH|TEXTREL)\)",dynamic):
            raise ValueError("Unexpected dynamic search path or text relocation")
        needed = sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",dynamic)))
        if not needed or not set(needed) <= {"libc.so","libm.so","libdl.so","liblog.so"}:
            raise ValueError("Unexpected dependencies: "+repr(needed))
        records.append(dict(path=path.relative_to(output).as_posix(),sha256=sha(path),
                            bytes=path.stat().st_size,needed=needed,hmi_exported=True))
    return dict(schema=1,module=MODULE,reference_lunch_target=target,
                resolved_manifest_sha256=sha(manifest),verified_elf_outputs=records,
                soong_output_elf_checks_passed=True,soong_invocation_independently_verified=False,
                installed_product_library_found=False,
                hwc_service_registered=False,runtime_verified=False,safe_to_flash=False)

if __name__ == "__main__":
    if len(sys.argv)!=4:
        raise SystemExit("usage: verify.py <OUT_DIR> <resolved manifest> <lunch target>")
    print(json.dumps(verify(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3]),indent=2))
