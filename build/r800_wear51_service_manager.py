#!/usr/bin/env python3
"""Read-only original Wear OS 5.1 ServiceManager intake, separate from ART."""
import hashlib
import re
import subprocess
from r800_extract_ext4 import locate
from r800_framework_inventory import ext4_member, MAX_MEMBER
from r800_wear51_art_dependencies import audit as dependency_audit

ROOT="system:/system/bin/servicemanager"
PATH="/system/bin/servicemanager"
CONFIGS=("/system/etc/init/servicemanager.rc",
         "/system/etc/selinux/plat_service_contexts",
         "/system/etc/selinux/plat_sepolicy.cil",
         "/system/etc/selinux/plat_file_contexts",
         "/system/etc/selinux/plat_property_contexts",
         "/system/etc/selinux/mapping/35.0.cil")
MAX_CONFIG=16*1024**2
ERRORS=(OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError)

def config_evidence(source,path):
    if path not in CONFIGS:
        raise ValueError("Unexpected ServiceManager metadata path")
    tool,image,scratch=source
    raw=ext4_member(tool,image,path,MAX_CONFIG,scratch)
    if raw is None:
        return {"status":"NOT_FOUND"}
    if not raw:
        raise ValueError("Empty original metadata")
    row={"status":"ORIGINAL_METADATA_ONLY","bytes":len(raw),
         "sha256":hashlib.sha256(raw).hexdigest()}
    if path.endswith(".rc"):
        text=raw.decode("utf-8")
        lines=[l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        declarations=[l.split() for l in lines if l.startswith("service ")]
        matched=[l for l in declarations if len(l)>=3 and l[1]=="servicemanager"]
        row["service_declarations"]=matched
        row["expected_entrypoint"]=len(matched)==1 and matched[0][2]==PATH
        row["options"]=[l for l in lines if re.match(r"^(?:class|user|group|seclabel|critical|onrestart|task_profiles|shutdown)(?:\s|$)",l)][:32]
    elif path.endswith("plat_service_contexts"):
        text=raw.decode("utf-8")
        row["entries"]=sum(bool(l.strip()) and not l.lstrip().startswith("#") for l in text.splitlines())
        row["contains_default_service_label"]=any(l.split()==["*","u:object_r:default_android_service:s0"] for l in text.splitlines())
    return row

def audit(sources):
    result={"status":"REVIEW_REQUIRED","root":ROOT,"entry":{},"configs":{},
            "unresolved":[],"service_manager_started":False,"context_manager_registered":False,
            "namespace_resolution_verified":False,"selinux_policy_loaded":False,
            "service_lookup_verified":False,"safe_to_flash":False}
    try:
        tool,image,scratch=sources["system"]
        for path in CONFIGS:
            try:
                result["configs"][path]=config_evidence(sources["system"],path)
            except ERRORS as exc:
                result["configs"][path]={"status":"REVIEW_REQUIRED","reason":str(exc)}
        found=locate(tool,image,PATH,MAX_MEMBER)
        if found is None:
            raise ValueError("Original regular ServiceManager ELF not observed")
        inode,size=found
        result["entry"]={"type":"regular","inode":inode,"bytes":size}
        # Existing default bounded graph, independent of ART and Zygote roots.
        graph=dependency_audit(sources,roots=(ROOT,))
        result["graph"]=graph
        result["unresolved"]=[e for e in graph["edges"] if not e["eligible_candidates"]]
        root=graph["objects"].get(ROOT)
        result["root_elf"]=root
        result["counts"]=graph["counts"]
        result["review"]=graph["review"]
        if root is None or root["bytes"]!=size:
            raise ValueError("ServiceManager ELF missing or size mismatch")
        rc=result["configs"][CONFIGS[0]]
        if not graph["review"] and not result["unresolved"] and rc.get("expected_entrypoint") is True:
            result["status"]="ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY"
    except ERRORS as exc:
        result["reason"]=str(exc)
    return result
