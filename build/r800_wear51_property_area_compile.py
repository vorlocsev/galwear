#!/usr/bin/env python3
"""Compile-only ARM32 diagnostic with a pinned NDK; never executes it."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from r800_android_linker_audit import inspect
from r800_wear51_sm_system import elf_interpreter
from r800_graphics_donor_binding import checkout_sha

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def compile_probe(ndk,output,source):
    checkout_sha(source)
    ndk=Path(ndk)
    output=Path(output)
    if output.exists():
        raise ValueError("Fresh probe output required")
    if not re.search(r"^Pkg.Revision\s*=\s*27\.2\.12479018\s*$",
                     (ndk/"source.properties").read_text(),re.M):
        raise ValueError("Pinned NDK r27c required")
    cc=ndk/"toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang"
    driver=Path(__file__).resolve().parents[1]/"src/android/wear51-property-area-probe.c"
    output.mkdir()
    target=output/"property-area-probe"
    subprocess.run([str(cc),"-std=gnu11","-O2","-Wall","-Wextra","-Werror",
                    "-fPIE","-pie","-Wl,--no-undefined",
                    "-Wl,--dynamic-linker=/apex/com.android.runtime/bin/linker",
                    str(driver),"-ldl","-o",str(target)],
                   check=True,timeout=60)
    if not 0<target.stat().st_size<=1024*1024:
        raise ValueError("Probe ELF exceeds bound")
    raw=target.read_bytes()
    elf=inspect(raw)
    interp=elf_interpreter(raw)
    if (elf["abi"]!="arm" or elf["elf_type"]!="ET_DYN" or not elf["has_dynamic"] or
            interp!="/apex/com.android.runtime/bin/linker" or not set(elf["needed"])<= {"libc.so","libdl.so","libm.so"} or
            "libc.so" not in elf["needed"]):
        raise ValueError("Unexpected diagnostic ELF ABI/dependency contract")
    checkout_sha(source)
    result={"status":"WEAR51_PROPERTY_AREA_PROBE_COMPILED_ONLY","source_sha":source,
            "source_file_sha256":sha(driver),"probe_sha256":sha(target),
            "bytes":len(raw),"abi":elf["abi"],"pt_interp":interp,"needed":elf["needed"],
            "diagnostic_executed":False,"property_area_initialized":False,
            "property_service_ready_verified":False,"hardware_tested":False,"safe_to_flash":False}
    (output/"property-area-compile.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("WEAR51_PROPERTY_AREA_COMPILE",json.dumps(result,sort_keys=True))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--ndk",required=True)
    parser.add_argument("--output",required=True)
    parser.add_argument("--source-sha",required=True)
    args=parser.parse_args()
    compile_probe(args.ndk,args.output,args.source_sha)
