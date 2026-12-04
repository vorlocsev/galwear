#!/usr/bin/env python3
"""Stage a bounded, labeled property diagnostic disk. No guest launch."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess

from r800_android_userspace_preflight import read_regular
from r800_graphics_donor_binding import checkout_sha
from r800_wear51_property_area_linkage import (
    CONFIG, CONFIG_PATH, GUEST_INTERP, PROBE_PATH, RUNTIME, SYSTEM_PIN,
    evidence_json, runtime_binding, runtime_path, sha, check, runtime_dependencies,
)
from r800_wear51_sm_system import elf_interpreter
from r800_wear51_sm_labeled_image import stream_sha256, inspect_ext4_features

WRITER_PATH="/system/bin/property-writer-entry"
SIZE=32*1024**2
CONTEXT=re.compile(r"u:object_r:[A-Za-z0-9_]+:s0")

def paths():
    files={runtime_path(name) for name in RUNTIME}|{PROBE_PATH,WRITER_PATH,CONFIG_PATH}
    return files|{str(parent) for path in files for parent in PurePosixPath(path).parents}

def label_binding(original,source):
    """Reuse exact already read-back labels, not inferred APEX type names."""
    binding=runtime_binding(original,source)
    audit=original["zygote_intake"]["service_manager_linker"]["system_experiment"]["labeled_ext4_intake"]
    if (audit.get("status")!="PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY" or
            not all(audit.get(k) is True for k in ("xattr_readback_verified","payload_readback_verified",
                                                  "original_apex_xattrs_readback_verified"))):
        raise ValueError("Matching original read-back label audit required")
    apex=original["minimal_runtime"]["apex_payload_sha256"]
    if not re.fullmatch(r"[a-f0-9]{64}",apex):
        raise ValueError("Invalid APEX payload digest")
    labels={}
    for path in sorted(paths()-{"/",PROBE_PATH,WRITER_PATH}):
        if path.startswith("/apex/"):
            row=audit["original_apex_labels"][path]
            if (row["provider"]!="runtime" or row["source_image_sha256"]!=apex or
                row["source_path"]!=(path.removeprefix("/apex/com.android.runtime") or "/")):
                raise ValueError("Original APEX label provenance mismatch: "+path)
            labels[path]=row["context"]
        else:
            labels[path]=audit["platform_labels"][path]
        if not CONTEXT.fullmatch(labels[path]):
            raise ValueError("Unexpected original label: "+path)
    if labels[GUEST_INTERP]!="u:object_r:system_linker_exec:s0":
        raise ValueError("Unexpected original linker label")
    return {**binding,"status":"WEAR51_PROPERTY_PAYLOAD_LABEL_BINDING_ONLY",
            "apex_payload_sha256":apex,"platform_file_contexts_sha256":audit["platform_file_contexts_sha256"],
            "labels":labels,"probe_label_bound":False,"safe_to_flash":False}

def stage(probe_dir,runtime,evidence,output,source):
    checkout_sha(source)
    if os.geteuid()==0:
        raise ValueError("Non-root staging required")
    probe_dir,runtime,evidence,output=map(Path,(probe_dir,runtime,evidence,output))
    label_report=evidence_json(evidence/"property-payload-labels.json",32768)
    linkage=evidence_json(evidence/"property-area-linkage.json",32768)
    boot=evidence_json(evidence/"selinux-boot.json",16*1024**2)
    compile_report=evidence_json(probe_dir/"property-area-compile.json",32768)
    storage=boot["property_storage_device_comparison"]
    pins=label_report["runtime_sha256"]
    if (label_report["status"]!="WEAR51_PROPERTY_PAYLOAD_LABEL_BINDING_ONLY" or
            label_report["source_sha"]!=source or label_report["system_sha256"]!=SYSTEM_PIN or
            label_report["safe_to_flash"] is not False or
            linkage["status"]!="WEAR51_ORIGINAL_BIONIC_PROPERTY_LINKAGE_ONLY" or linkage["source_sha"]!=source or
            linkage["symbols_resolved"]!=6 or linkage["runtime_sha256"]!=pins or
            storage["source_sha"]!=source or storage["status"]!="VIRT_WEAR51_PROPERTY_STORAGE_ONLY" or
            storage["enforcing_verified"] is not True or storage["property_storage_verified"] is not True or
            storage["property_info_sha256"]!=linkage["property_info_sha256"] or
            storage["platform_file_contexts_sha256"]!=label_report["platform_file_contexts_sha256"] or
            compile_report["source_sha"]!=source or compile_report["probe_sha256"]!=linkage["probe_sha256"] or
            storage["init_exec_context"]!="u:object_r:init_exec:s0" or set(pins)!=set(RUNTIME)):
        raise ValueError("Same-head linkage, original label and storage gates required")
    labels=dict(label_report["labels"])
    # These two labels identify synthetic diagnostic objects, not donor inodes.
    labels["/"]=labels["/system"]
    labels[PROBE_PATH]="u:object_r:shell_exec:s0"
    labels[WRITER_PATH]="u:object_r:init_exec:s0"
    if set(labels)!=paths() or not all(CONTEXT.fullmatch(x) for x in labels.values()):
        raise ValueError("Incomplete fixed diagnostic label set")
    payload={}
    linker,meta=check(runtime/"linker")
    for name in RUNTIME:
        raw,info=check(runtime/name,name!="linker")
        if sha(raw)!=pins[name]:
            raise ValueError("Runtime member changed: "+name)
        runtime_dependencies(name,info,meta["soname"])
        payload[runtime_path(name)]=raw
    probe,info=check(probe_dir/"property-area-probe")
    if sha(probe)!=linkage["probe_sha256"] or elf_interpreter(probe)!=GUEST_INTERP:
        raise ValueError("Unexpected direct interpreter probe")
    runtime_dependencies("property-area-probe",info,meta["soname"])
    payload[PROBE_PATH]=probe
    payload[WRITER_PATH]=probe
    payload[CONFIG_PATH]=CONFIG.encode("ascii")
    if sum(map(len,payload.values()))>16*1024**2:
        raise ValueError("Property payload exceeds fixed budget")
    tools={name:shutil.which(name) for name in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()) or re.search(r'[\s"\\]',str(output)):
        raise ValueError("Required tools and safe private workspace required")
    output.mkdir(mode=0o700,exist_ok=False)
    tree=output/"tree"
    tree.mkdir(mode=0o755)
    modes={path:(0o555 if path in (GUEST_INTERP,PROBE_PATH,WRITER_PATH) else 0o444)
           if path in payload else 0o755 for path in labels}
    for path in sorted(labels,key=lambda x:(x.count("/"),x)):
        target=tree/path.lstrip("/")
        if path in payload:
            target.write_bytes(payload[path])
        elif path!="/":
            target.mkdir()
        target.chmod(modes[path])
    image=output/"property-runtime.ext4"
    with image.open("xb") as out:
        out.truncate(SIZE)
    def call(name,*args):
        return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
    call("mke2fs","-q","-F","-t","ext4","-b","4096","-I","256","-m","0",
         "-O","none,extent,filetype,dir_index,ext_attr,sparse_super,large_file","-d",tree,image)
    features=inspect_ext4_features(call("dumpe2fs","-h",image).stdout.decode("ascii"))
    for idx,(path,context) in enumerate(sorted(labels.items())):
        raw=context.encode("ascii")+b"\0"
        label_file=output/f"context-{idx}"
        label_file.write_bytes(raw)
        script=output/f"label-{idx}"
        script.write_text("\n".join((f"ea_set -f {label_file} {path} security.selinux",
            f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))+"\n")
        call("debugfs","-w","-f",script,image)
        readback=output/f"readback-{idx}"
        call("debugfs","-R",f"ea_get -f {readback} {path} security.selinux",image)
        meta_text=call("debugfs","-R",f"stat {path}",image).stdout.decode("ascii")
        if (readback.read_bytes()!=raw or not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",meta_text) or
                not re.search(r"Mode:\s+0*"+format(modes[path],"o")+r"(?:\s|$)",meta_text)):
            raise ValueError("Inode metadata mismatch: "+path)
        if path in payload:
            dumped=output/f"member-{idx}"
            call("debugfs","-R",f"dump {path} {dumped}",image)
            if read_regular(dumped,16*1024**2)!=payload[path]:
                raise ValueError("Member readback mismatch: "+path)
    call("e2fsck","-f","-n",image)
    image.chmod(0o400)
    with image.open("rb") as stream:
        pin=stream_sha256(stream)
    if image.stat().st_size!=SIZE:
        raise ValueError("Unexpected private disk size")
    for path in output.iterdir():
        if path!=image:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
    checkout_sha(source)
    return {"status":"PRIVATE_WEAR51_PROPERTY_RUNTIME_EXT4_READBACK_ONLY",
            "source_sha":source,"system_sha256":SYSTEM_PIN,
            "policy_sha256":storage["policy_sha256"],"property_info_sha256":storage["property_info_sha256"],
            "image_sha256":pin,"image_bytes":SIZE,"ext4_features":features,
            "runtime_sha256":pins,"probe_sha256":linkage["probe_sha256"],
            "member_sha256":{path:sha(raw) for path,raw in sorted(payload.items())},
            "labels":labels,"direct_pt_interp":GUEST_INTERP,
            "xattr_readback_verified":True,"ownership_readback_verified":True,
            "payload_readback_verified":True,"synthetic_probe_label":True,"diagnostic_domain":"shell",
            "writer_entry_label":"u:object_r:init_exec:s0","writer_entry_sha256":sha(probe),
            "synthetic_linker_namespace":True,"guest_mounted":False,
            "property_area_initialized":False,"property_service_ready_verified":False,
            "android_init_started":False,"hardware_tested":False,"safe_to_flash":False}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("probe-dir","runtime","evidence","output","source-sha"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    result=stage(a.probe_dir,a.runtime,a.evidence,a.output,a.source_sha)
    print("WEAR51_PROPERTY_PAYLOAD",json.dumps(result,sort_keys=True))
    (Path(a.evidence)/"property-runtime-payload.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
