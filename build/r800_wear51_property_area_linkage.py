#!/usr/bin/env python3
"""Read-only, isolated QEMU-user linkage check; not a Property Area runtime test."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from r800_android_userspace_preflight import read_regular
from r800_graphics_donor_binding import checkout_sha
from r800_hal_dlopen_probe import check, runtime_dependencies, RUNTIME, SYSTEM_RUNTIME_LIBS, sha
from r800_wear51_sm_system import elf_interpreter
from r800_wear51_apex_runtime import SYSTEM_PIN

MARKER="r800-wear51-property-linkage: symbols=6 provider=original-libc"
GUEST_INTERP="/apex/com.android.runtime/bin/linker"
PROBE_PATH="/system/bin/property-area-probe"
CONFIG_PATH="/linkerconfig/ld.config.txt"
CONFIG=("dir.fixture = /system/bin\n[fixture]\n"
        "namespace.default.isolated = true\n"
        "namespace.default.search.paths = /apex/com.android.runtime/lib/bionic:/system/lib\n"
        "namespace.default.permitted.paths = /apex/com.android.runtime/lib/bionic:/system/lib\n")
def runtime_path(name):
    if name not in RUNTIME:
        raise ValueError("Unexpected runtime member")
    return (GUEST_INTERP if name=="linker" else "/system/lib/"+name
            if name in SYSTEM_RUNTIME_LIBS else "/apex/com.android.runtime/lib/bionic/"+name)

def runtime_binding(original,source):
    """Project only the required fields from the same donor audit, not a second extract."""
    if (original.get("source_sha")!=source or
            original.get("system_sha256")!=SYSTEM_PIN or
            original.get("status")!="WEAR51_MINIMAL_ARM32_RUNTIME_STATIC_ONLY"):
        raise ValueError("Original ARM32 runtime provenance mismatch")
    pins={k:v["sha256"] for k,v in original["minimal_runtime"]["files"].items()}
    if set(pins)!=set(RUNTIME) or any(not re.fullmatch(r"[a-f0-9]{64}",v) for v in pins.values()):
        raise ValueError("Invalid six-member runtime digest set")
    return {"status":"WEAR51_PROPERTY_RUNTIME_BINDING_ONLY","source_sha":source,
            "system_sha256":SYSTEM_PIN,"runtime_sha256":pins,"safe_to_flash":False}

def evidence_json(path,limit):
    try:
        return json.loads(read_regular(path,limit))
    except (OSError,ValueError) as exc:
        # Report size and file type without weakening the bounded reader.
        try:
            st=path.lstat()
            observed=" bytes="+str(st.st_size)+" mode="+oct(st.st_mode)
        except OSError:
            observed=" stat unavailable"
        raise ValueError("Invalid evidence "+path.name+observed+" limit="+str(limit)) from exc

def run(probe_dir,runtime,evidence,source):
    checkout_sha(source)
    if os.geteuid()==0:
        raise ValueError("Non-root execution required")
    qemu=shutil.which("qemu-arm-static")
    bwrap=shutil.which("bwrap")
    if not qemu or not bwrap:
        raise ValueError("Isolated QEMU runtime required")
    probe_dir,runtime,evidence=map(Path,(probe_dir,runtime,evidence))
    compiled=evidence_json(probe_dir/"property-area-compile.json",1024*1024)
    pins=evidence_json(runtime/"runtime-manifest.json",1024*1024)
    original=evidence_json(evidence/"property-runtime-binding.json",16384)
    intake=evidence_json(evidence/"wear51-property-intake.json",8*1024*1024)
    boot=evidence_json(evidence/"selinux-boot.json",16*1024*1024)
    storage=boot.get("property_storage_device_comparison",{})
    if (compiled.get("status")!="WEAR51_PROPERTY_AREA_PROBE_COMPILED_ONLY" or
        compiled.get("source_sha")!=source or compiled.get("safe_to_flash") is not False or
        original.get("source_sha")!=source or original.get("status")!="WEAR51_PROPERTY_RUNTIME_BINDING_ONLY" or
        original.get("system_sha256")!=SYSTEM_PIN or original.get("safe_to_flash") is not False or
        set(pins)!=set(RUNTIME) or any(not re.fullmatch(r"[a-f0-9]{64}",v) for v in pins.values()) or
        pins!=original.get("runtime_sha256")):
        raise ValueError("Original ARM32 runtime or compile provenance mismatch")
    if (storage.get("status")!="VIRT_WEAR51_PROPERTY_STORAGE_ONLY" or
        storage.get("source_sha")!=source or storage.get("property_storage_verified") is not True or
        storage.get("enforcing_verified") is not True or storage.get("property_info_sha256")!=intake["property_info"]["property_info_sha256"]):
        raise ValueError("Same-head live property storage prerequisite missing")
    probe,meta=check(probe_dir/"property-area-probe")
    if sha(probe)!=compiled["probe_sha256"] or elf_interpreter(probe)!=GUEST_INTERP:
        raise ValueError("Diagnostic ELF mismatch")
    linker,linker_meta=check(runtime/"linker")
    runtime_dependencies("property-area-probe",meta,linker_meta["soname"])
    with tempfile.TemporaryDirectory(prefix="wear51-property-linkage-") as tmp:
        root=Path(tmp)/"guest"
        for name in ("system/bin","system/lib","dev","proc","linkerconfig",
                     "apex/com.android.runtime/bin","apex/com.android.runtime/lib/bionic"):
            (root/name).mkdir(parents=True,exist_ok=True)
        (root/"qemu").touch()
        for name in RUNTIME:
            blob,info=check(runtime/name,name!="linker")
            if sha(blob)!=pins[name]:
                raise ValueError("Runtime digest mismatch: "+name)
            runtime_dependencies(name,info,linker_meta["soname"])
            rel=runtime_path(name).lstrip("/")
            target=root/rel
            target.write_bytes(blob)
            target.chmod(0o555 if name=="linker" else 0o444)
        target=root/"system/bin/property-area-probe"
        target.write_bytes(probe)
        target.chmod(0o555)
        (root/CONFIG_PATH.lstrip("/")).write_text(CONFIG)
        def snapshot():
            return {p.relative_to(root).as_posix():("symlink:"+os.readlink(p) if p.is_symlink() else sha(p.read_bytes()))
                    for p in root.rglob("*") if p.is_file() or p.is_symlink()}
        before=snapshot()
        cmd=[bwrap,"--unshare-all","--die-with-parent","--new-session","--clearenv",
             "--ro-bind",str(root),"/","--ro-bind",qemu,"/qemu","--dev","/dev",
             "--proc","/proc","--chdir","/","/qemu","-cpu","max","-L","/",
             "/system/bin/property-area-probe","--linkage-only"]
        proc=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        if snapshot()!=before:
            raise ValueError("Read-only runtime changed")
        if proc.returncode!=0 or proc.stdout.splitlines()!=[MARKER] or len(proc.stderr)>8192:
            raise ValueError("Original Bionic linkage failed: exit="+str(proc.returncode)+
                             " stderr="+proc.stderr[-2048:])
    checkout_sha(source)
    return {"status":"WEAR51_ORIGINAL_BIONIC_PROPERTY_LINKAGE_ONLY","source_sha":source,
            "probe_sha256":compiled["probe_sha256"],"runtime_sha256":pins,
            "system_sha256":SYSTEM_PIN,
            "property_info_sha256":storage["property_info_sha256"],
            "symbols_resolved":6,"synthetic_linker_namespace":True,
            "property_area_initialized":False,"property_service_ready_verified":False,
            "android_init_started":False,"hardware_tested":False,"safe_to_flash":False}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--probe-dir",required=True)
    p.add_argument("--runtime",required=True)
    p.add_argument("--evidence",required=True)
    p.add_argument("--source-sha",required=True)
    a=p.parse_args()
    result=run(a.probe_dir,a.runtime,a.evidence,a.source_sha)
    print("WEAR51_PROPERTY_LINKAGE",json.dumps(result,sort_keys=True))
    (Path(a.evidence)/"property-area-linkage.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
