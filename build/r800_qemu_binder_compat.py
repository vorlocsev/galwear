#!/usr/bin/env python3
"""Verify ARM32 Binder IPC in a separate generic AArch64 VM, no host Binder."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from r800_qemu_guest_abi import verify_baseline, read_bounded_json
from r800_qemu_system_init import run, kernel_bytes
from r800_qemu_user_init import EXPECTED, HEARTBEAT_PREFIX

MARKERS = [
    b"r800-compat: arm32 pointer-bits=32 binder-wire-bits=64",
    b"r800-compat: binder version=8 mmap=PASS",
    b"r800-binder: transaction roundtrip=PASS distinct-processes=1",
    b"r800-compat: ARM32_BINDER_ROUNDTRIP_PASS",
    b"r800-compat: child exit=0 cleanup=PASS",
]

def arm32_binary(path):
    if path.is_symlink() or not path.is_file() or not 128 <= path.stat().st_size <= 1024*1024:
        raise ValueError("Invalid ARM32 diagnostic file")
    raw=path.read_bytes()
    if raw[:7]!=b"\x7fELF\x01\x01\x01" or struct.unpack_from("<H",raw,18)[0]!=40:
        raise ValueError("Expected ARM32 ELF")
    off=struct.unpack_from("<I",raw,28)[0]
    size,count=struct.unpack_from("<HH",raw,42)
    if size!=32 or not 1<=count<=128 or off<52 or off+size*count>len(raw):
        raise ValueError("Invalid ARM32 program headers")
    if any(struct.unpack_from("<I",raw,off+i*size)[0]==3 for i in range(count)):
        raise ValueError("ARM32 diagnostic must be static")
    return raw

def inspect_console(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    actual=[l for l in lines if l.startswith((b"r800-compat:",b"r800-binder:"))]
    if actual!=MARKERS:
        raise ValueError("ARM32 Binder diagnostic sequence incomplete")
    if lines.count(EXPECTED.rstrip(b"\n"))!=1 or lines.index(EXPECTED.rstrip(b"\n"))>=lines.index(MARKERS[0]):
        raise ValueError("Invalid guest startup order")
    if any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(MARKERS[-1])]):
        raise ValueError("Heartbeat before ARM32 child completion")
    return {"arm32_child_executed":True,"binder_protocol":8,"binder_wire_bits":64,
            "binder_roundtrip_reported":True,"distinct_processes_reported":True,
            "original_android_runtime_tested":False,"service_manager_started":False,
            "host_binder_used":False,"safe_to_flash":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("init","compile-evidence","child","kernel","baseline","config-evidence","out-dir","report"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    digest=verify_baseline(a.baseline,a.kernel)
    cfg=read_bounded_json(a.config_evidence)
    if (cfg.get("status")!="VIRT_CONFIG_STATIC_ONLY" or cfg.get("profile")!="compat"
            or cfg.get("arm32_compat_configured") is not True
            or cfg.get("compiled_kernel_sha256")!=digest or cfg.get("safe_to_flash") is not False):
        raise ValueError("Matching COMPAT kernel required")
    raw=arm32_binary(a.child)
    if a.init.read_bytes().count(raw)!=1:
        raise ValueError("Exact ARM32 ELF not embedded in PID1")
    evidence=run(a.init,a.compile_evidence,a.kernel,a.out_dir)
    if evidence["generic_kernel_sha256"]!=digest or arm32_binary(a.child)!=raw:
        raise ValueError("Guest inputs changed")
    result={**evidence,**inspect_console((a.out_dir/"generic-console.log").read_bytes()),
            "status":"VIRT_ARM32_BINDER_COMPAT_ONLY","arm32_sha256":hashlib.sha256(raw).hexdigest(),
            "config_sha256":cfg["config_sha256"]}
    a.report.write_text(json.dumps(result,indent=2)+"\n")
    print(result["status"])

if __name__=="__main__":
    main()
